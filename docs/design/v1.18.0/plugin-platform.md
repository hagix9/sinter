# v1.18.0 design: Resource Plugin platform, configuration-file management and the five first-party plugins

Status: **DESIGN, 2026-12-02 (Track A), revision R1 2026-12-03 after the
independent audit `AUDIT-PLUGIN-PLATFORM.md` (CONDITIONAL GO; conditions
C-1…C-4 and the LOW items answered in §14). P0 (F-1) implemented and
audited; P1 implemented and independently audited (CONDITIONAL GO, findings
remediated in R1, §15.3), not released (§15). P2 implemented on
`work/v1.18.0-p2` (2026-12-04, self-reviewed, not independently audited,
not released; §15.4). P3 (Nginx) implemented on `work/v1.18.0-p3`
(2026-12-05, self-reviewed, not independently audited, not released; §15.5;
Owner decisions OD-P4 and OD-C9 approved 2026-12-05 and implemented there,
§6.9).
Phases P4 and later are not implemented.** Base: main
`729164f` (v1.17.0 + post-release fix). Decision record: ADR 0008. Threat
model: `plugin-threat-model.md`. Builds on
`docs/design/v1.17.0/resource-plugin-foundation.md` (Owner decision A-03,
audit R2 H-1), which stays in force except where this document narrows it.
Evidence of the limited PoC: `audit-artifacts/v1.18.0-design-2026-12-02/plugin-poc/`
(controller-local, not in the repository).

Reading order: §1 what exists, §2 what changes, §3 the platform, §4
distribution, §5 security summary, §6 configuration files (with the PoC),
§7 the five plugins, §8 MCP/Skills/approval, §9 interface for KVM/AWS, §10
tests, §11 order and estimates, §12 relation to the v1.17.0 residual ledger
and to the Ansible comparison, §13 Owner decisions and findings (§13.1:
the P0 fix of F-1), §14 where each finding of the independent audit is
answered.

---

## 1. Current state (verified against the code at `729164f`)

| Area | What exists | Where |
|---|---|---|
| Plugin model | Data-only format 1: capability catalog (program, argv template, typed slots, timeout, closed exit map, optional closed stdout map, class observe/mutate, `role = "handler"`), plugin definition (types, fields `ident`/`port_spec`/`port_single`/`enum`, prechecks, facets, `deny`), trust file (pins, `attested_observe`, `allowed_mutate`) | DESIGN §38.2–§38.6, §44; `src/plugin/format.rs`, `verify.rs` |
| Registry | Compiled-in first-party catalog list (firewalld 0.1.0, 0.2.0, 0.3.0) by SHA-256; a third-party catalog is refused even when pinned | `src/plugin/mod.rs` `FIRST_PARTY_CATALOGS`; DESIGN §38.4 |
| Embedded files | Exact bytes of first-party plugins and catalogs with digests; bundle self-check against the registry | `src/plugin/bundle.rs`; DESIGN §38.15 |
| Management CLI | `sinter plugin list/verify` (read-only), `install/remove` (embedded bytes only, confirmation = Owner attestation, `--allow-mutate[-for]`, flock, hard-link publication) | `src/plugin/manage.rs`, `install.rs`; DESIGN §38.15–§38.16 |
| Plugin root protection | fd walk from `/`, owner/mode checks, stable stat around the read, 64 KiB cap, CLI-only root | `src/plugin/protect.rs`; DESIGN §38.5, §38.7 |
| Execution | Observe channel and mutate channel (with `MutationPermit`), no generic channel; C1 gate refuses plan/apply before contact when a needed mutate op is not allowed; plugin handler type | `src/plugin/exec.rs`, `run.rs`; DESIGN §38.8, §38.11, §44.2 |
| Results | Existing statuses and exit codes; provenance line in `notes`/`reason`; plugin handler results carry a JSON `provenance` key | DESIGN §38.11; `src/result.rs`, `src/output.rs` |
| MCP / tunnel | `sinter mcp` refuses manifests with `plugins:`; the operate policy refuses every non-built-in type and `command`/`plugin` handlers | `src/mcp.rs` `check_mcp_manifest_authority`; `src/operate/policy.rs` `refusals`; ADR 0005 §11 M-8 |
| Built-in config resources | `file`/`template` (whole file, staging in the destination directory, optional **free** `validate {program, args, timeout_seconds}` with `{{ staged }}`), `file_merge` (`line`, `block` with `BEGIN/END SINTER MANAGED BLOCK`, `key_value`; 256 KiB, LF/UTF-8, no sections, no validate), `dnf_repository` (closed one-section INI editor), `service` (state, enabled; handlers restart/reload), `package` | DESIGN §23.5, §24, §26, §50, §51, §18; `src/resources.rs`, `src/filemerge*.rs`, `src/inifile.rs`, `src/fsstage.rs` |
| Metadata | Owner/group/mode preserved when omitted; `user.*` xattrs and `security.selinux` preserved on replacement; refuse when security metadata cannot be preserved | DESIGN §24; `src/targetfs.rs` |
| Backups | Declared backups (§4.12); no automatic restore (§36) | DESIGN §4.12, §36, §49.6 |
| Skills | Built-in `sinter-plugin-development` (EN/JA) describing format 1 and "foundation planned" | `skills/builtin/sinter-plugin-development/` |
| Foundation design | Core capabilities (`config.ini`, `config.directive`, `config.block`, managed publication + validate hook, include-aware read, typed SQL, OS profiles, slot types, format 2), A-03 execution boundary, R2 H-1 content boundary, 4 proof plugins + Squid | `docs/design/v1.17.0/resource-plugin-foundation.md` |

Not present: format 2, any config editor except `file_merge`/`inifile`,
validation of a staged *tree*, reload effect verification, SQL channel for
MariaDB, OS profiles, third-party trust flow, `sinter plugin test`,
`sinter plugin describe`.

## 2. Differences: existing implementation → v1.18.0 (Owner item 1)

Legend: **keep** (unchanged), **extend** (new keys/capabilities, old files
still valid), **new**.

| Item | Existing | v1.18.0 design | Kind |
|---|---|---|---|
| Identifier | `[a-z][a-z0-9_]*` ≤32 B; type `<id>.<name>`, never a built-in name | same | keep |
| Version | exact `MAJOR.MINOR.PATCH`; each version its own trust entry | same; plugin also declares `format = 2` | keep/extend |
| Compatibility with Core | implicit (catalog class names unknown to an older Sinter fail closed) | `requires_core = ["publish@1", "config.block.nginx@1", "probe.worker_generation@1", ...]`; Core exposes its capability set; missing or newer → refused before contact (exit 2); `sinter plugin verify` reports it | new |
| Supported OS / arch | none (catalog programs absolute under `/usr/bin`/`/usr/sbin`) | `[os.<profile>]` tables in first-party registry data: `family`, required `os_id` allow list (os-release `ID`; P1 audit M-2), `version` range, optional `arch` list; selects paths, units, packages, validator and probe templates; chosen from facts; no match → resource refused before contact | new |
| Resource registration | `[[type]]` with fields, prechecks, facets (observe/want/ensure) | format 2 adds `[[type.config]]` (renderer/editor facet), `[[type.sql]]` (typed SQL facet), `validator`, `handler`, `probe` references; format-1 facets still allowed | extend |
| Input schema | field kinds `ident`, `port_spec`, `port_single`, `enum`; all fields required | adds `name`, `int(range)`, `size`, `bool`, `path_under(root)`, `list<scalar>` (bounded), `secret`, `optional` + `default`; each field has `doc` (EN/JA) for generated Skills and `describe` | extend |
| Dependencies | none between plugins; resources use `depends_on`/`notify` | unchanged for resources; a plugin references registry data **by digest** (profiles, schemas); no plugin-to-plugin dependency in v1.18.0 | keep/extend |
| plan | observe ops; summary diff `facet=state`; opaque change | config facets: unified diff of the rendered/edited file (redacted per §31), list of validator/handler/probe templates apply would run, "validated at apply"; SQL facets: statement **kinds** and object names, never values | extend |
| apply | facet mutate op when observed ≠ wanted | managed publication pipeline (§6.3): stage → validate tree → publish → handler → effect probe | extend |
| audit | observe ops only | renderers/editors compare live bytes; SQL observe templates; no validators, no handlers, no probes that change anything | extend |
| backup | declared backups (§4.12) | unchanged + per-resource pre-image kept in the controller's memory for the run, never written on the target (§6.3 step 7, §6.8 rule 4) | extend |
| rollback | none (§36) | config types only: the pre-images of one failed handler notification are restored (OD-P4, approved 2026-12-05, mandatory for the first-party web-server plugins; §6.3 step 11, §6.9). Never for database data, schemas, users or credentials | O |
| Error classification | exit codes 2/4/5/6/7; reasons free text | same exit codes; stable reason codes in `notes`/`reason` (§2.1) | extend |
| Enable / disable | recipe `plugins:` (top-level only); install/remove | unchanged; `remove` is the disable path; no global switch | keep |
| List | `sinter plugin list` (status, ops attested/allowed) | adds `format`, `requires_core` satisfied?, OS profiles, types | extend |
| Description / examples | none | `sinter plugin describe ID@VERSION [TYPE] [--json]`: fields with docs, OS profiles, templates, examples; examples are data in the plugin file and are validated by tests (an example that does not validate fails the build) | new |

### 2.1 Error classification (stable reason codes)

All map to existing exit codes (§33); codes appear as the first token of
the reason (`reason=<code>: …`) so that no JSON key changes (FR-052 may
add a structured key later).

| Code | When | Exit |
|---|---|---|
| `plugin_refused` | verification, trust, digest, registry, `requires_core` | 2 |
| `os_unsupported` | no OS profile matches the facts | 2 (before contact when facts are known from inventory) / 5 (at the resource, no change) |
| `schema_refused` | unknown directive, exec-class without capability, value out of domain | 2 |
| `path_refused` | `path_under` violation, symlink, include outside roots | 2 or 5 (no change) |
| `observe_failed` | live file unreadable/unclassifiable, SQL observe failed | 4 (plan) / 5 (apply, no change) / 6 (audit error) |
| `validation_failed` | validator non-zero exit (staged tree), nothing published | 5, change none |
| `validation_unknown` | validator timeout/lost | 6, change none |
| `publish_failed` / `publish_unknown` | staging/publication script results (§23.5) | 5 / 6 |
| `reload_failed` | handler non-zero exit, or the service is no longer active after the handler (§7.3: an Apache graceful restart can stop the server) | 5, change changed |
| `reload_not_effective` | handler exit 0 but the effect probe shows the old configuration still serving | 5, change changed |
| `reload_unknown` | probe unreadable or timeout | 6 |
| `restored` | (OD-P4) after `reload_failed`/`reload_not_effective`/`reload_unknown` or a publication that failed partway: the pre-images were restored and verified and, after a handler, one more reload was confirmed by the effect probe; the original failure stands | 5, change `changed` (the run changed the host twice; the reason lists the files restored) |
| `restore_impossible` | (OD-P4, v1.18.0 P3) refused before any live write: a file no longer has the state Sinter published (a third-party change is never overwritten), the previous configuration does not validate, a leftover, the plans of one notification cannot be merged, or the published files came from an earlier run | 5, change `changed` |
| `restore_failed` | (OD-P4, v1.18.0 P3) attempted and proven failed: a restore write refused, the restored file does not match, or the service did not come back on the previous configuration (or is not running, and Sinter has no start operation for it) | 5, change `changed` |
| `restore_unknown` | (OD-P4) indeterminate: a restore write or its validation did not finish, or the reload after the restore could not be confirmed | 6, change `possible` |
| `sql_refused` / `sql_failed` | typed SQL policy refusal / statement error | 2 / 5 |

## 3. The platform (format 2 over Core capabilities)

### 3.1 Layers (extends §38.2)

1. **Core (code)**: editors/renderers per dialect family, managed
   publication, validator/handler/probe channels, typed SQL, secret channel,
   slot and field types, OS profile selection, verification rules.
2. **First-party registry data (embedded, digest-pinned)**: program
   profiles (programs + closed templates per OS profile), directive schemas
   per dialect with the exec-capable class list, per-OS root tables and unit
   lists, probe definitions. Third-party data may only narrow it.
3. **Plugin (data)**: types composed of the above.
4. **Trust file (Owner)**: pins plugin + referenced registry files;
   attestations; granted capabilities (`exec-directive`, `sql.mysql`,
   `secret:<field>`) per plugin.
5. **Recipe**: enables plugins and uses their types.

### 3.2 Format 2 sketch (Nginx type)

```toml
format = 2
id = "nginx"
version = "0.1.0"
requires_core = ["publish@1", "render.nginx@1", "probe.worker_generation@1"]
registry = [
  { file = "profiles/nginx-0.1.0.profile.toml", sha256 = "<hex>" },
  { file = "schemas/nginx-0.1.0.schema.toml",   sha256 = "<hex>" },
]

[[type]]
name = "nginx.site"
doc = { en = "One Sinter-owned server file in the conf.d directory.", ja = "conf.d に置く Sinter 管理の server ファイル 1 つ。" }
fields.name        = { kind = "name", max_len = 64 }          # file stem: sinter-<name>.conf
fields.listen      = { kind = "list", of = "port_single", max = 4 }
fields.server_name = { kind = "list", of = "dns_name", max = 16 }
fields.root        = { kind = "path_under", root = "web_root", optional = true }
fields.locations   = { kind = "list", of = "nginx.location", max = 32, optional = true }
fields.state       = { kind = "enum", values = ["present", "absent"], default = "present" }

[[type.config]]
render   = "nginx.server"            # Core renderer, schema-checked directives only
file     = "{os.paths.confd}/sinter-{name}.conf"   # Core joins; path_under(conf_root)
owner    = "root"; group = "root"; mode = "0644"
validate = "nginx.check_tree"        # profile template; tree built by Core (§6.4)
notify   = "nginx.reload"            # handler template + probe

[[type.example]]
title = "static site"
with  = { name = "docs", listen = ["80/tcp"], server_name = ["docs.example.org"], root = "/srv/www/docs" }
```

Rules: no key may hold a program, argv, SQL, environment, working
directory or stdin; `file` templates are joined by Core from OS-profile
paths and validated names only; `validate`/`notify` name registry
templates, which the trust file must attest. Classes (audit D-1): format 2
adds a third class **`validator`** beside `observe` and `mutate`. A
validator is attested like an observe operation (`attested_validator` in
the trust file, the residual risk of §38.13 shown at install), but it runs
**only in apply, under the `MutationPermit`, against a staged tree**, never
in plan, audit or MCP; an `observe` operation can never be named as a
validator and a validator can never be named as an observe or precheck
operation. Probes are Core-fixed reads (§3.3), not catalog operations.
Handlers are `mutate` (C1 applies). The C1 gate and the mode checks have
one test per class (§10).

### 3.3 Program profiles (registry data, closed templates)

Exactly the A-03 model (v1.17.0 foundation §2.1), with these v1.18.0
additions measured by the PoC: the Nginx validator template is
`["-t", "-q", "-c", {staged_root_conf}]` (never `-g`, never `-p` from
input); a template may declare `requires_root = true`.

Effect probes are **not** plugin data and add no program to any
plugin-visible allow-list: each probe kind (`probe.worker_generation`, …)
is Core code that runs **Core-fixed, read-only argv commands** on the
target under DESIGN §20 (absolute program, no shell, `env -i`, every value
one argv element), exactly like the existing fixed observation commands.
Which commands each probe uses is listed in §6.7. Plugin data only selects
a probe kind and its typed parameters (for example the pidfile, from the
OS profile and the rendered `pid` directive).

### 3.4 Enabling, listing, describing

Unchanged activation (§38.7). `sinter plugin describe` is read-only, reads
only embedded data (and the plugin root when `--plugin-root` is given),
contacts nothing, and is the source of the generated Skill pages (§8.1).

## 4. Distribution and execution models (Owner item 2)

The comparison of the six models (embedded first-party, separately
distributed first-party, third-party, declarative definitions,
external-process execution, WASM, plus dylib and compiled-in crates) is in
**ADR 0008 §2**; the decision in ADR 0008 §3. Summary:

- **Adopted**: declarative data plugins (D4) distributed **embedded** in the
  Sinter binary (D1); target-side external programs only through
  first-party program profiles (D5').
- **Later phase (Owner OD-P3)**: third-party data plugins that narrow
  first-party schemas and reference first-party profiles (D3); never
  through MCP/tunnel.
- **Deferred**: separately distributed first-party plugins until a signing
  design exists (FR-019); WASM for pure computation (FR-028).
- **Rejected**: external-process plugins on the controller (FR-015), Rust
  dylib (unstable ABI, in-process code), per-product crates as an extension
  model (FR-016), third-party program profiles in v1.18.0 (stricter than
  A-03).

## 5. Security (Owner item 3) — summary

Full threat model: `plugin-threat-model.md` (TP-01…TP-52). The design rules
that keep existing approval and permission mechanisms un-bypassable:

1. **Fail closed for anything unknown** (ADR 0008 §3.6): unknown plugin,
   version, digest, format, key, capability, slot type, directive, dialect,
   OS profile, unit, include target → refused before contact or before any
   mutation of that resource.
2. **Plugin permissions = capabilities granted in the trust file**:
   observe and validator templates attested, mutate templates (handlers) allowed by name
   (C1 unchanged), plus `exec-directive`, `sql.mysql:<kinds>`,
   `secret:<field>` grants; a plugin cannot use an ungranted capability.
3. **No arbitrary shell**: no shell, interpreter or general file tool in
   any profile; templates are exact argv; slot values typed and one argv
   element each; `env -i`; free-form directive/SQL types do not exist
   (TP-01…TP-07).
4. **Input validation, traversal, symlinks, TOCTOU, injection**: typed
   fields, `path_under`, fd walk, held-descriptor reads, stat re-check
   before publish, Core-generated staging paths, Core SQL quoting
   (TP-10…TP-17, TP-33).
5. **Secrets and log masking**: §31 for sensitive fields, stdin-only
   secret channel, validator/handler output captured and redacted, diffs of
   secret-bearing files withheld (TP-30…TP-34).
6. **Integrity, version pinning, dependency verification**: §38.4/§38.5
   unchanged; registry-data references by digest; `requires_core`
   (TP-40…TP-44).
7. **Timeouts, cancellation, abnormal termination**: per-template timeouts
   with Core caps; validator timeout = nothing published; handler/probe
   timeout = indeterminate; multi-file publication order and indeterminate
   reporting; the runner never re-executes (TP-20…TP-26).
8. **Signed approvals**: plugin components in the approval digest (§8.4);
   plugin applies stay refused through the tunnel in v1.18.0.

Finding F-1 (outside the plugin code, confirmed by the independent audit):
the free `file`/`template` `validate.program` is command-equivalent and is
neither refused nor classified high-risk by the operate policy today. Its
fix is P0 of this plan (§13.1).

## 6. Safe configuration-file management (Owner item 5)

### 6.1 Principle

Configuration is changed by **typed, product-aware Core code composed with
the existing built-in resources**, never by a general string-replace
facility. A plugin type expands, at load time, into an internal plan built
from: `package` (install the product), the managed-publication pipeline
(files), `file_merge` (one include line where a product needs it),
`service` (enabled/started), `firewalld.*` (ports, through the firewalld
plugin and §43), and plugin handlers. Built-in resources are **reused as
the user would write them**, so their existing safety rules apply
unchanged; the plugin adds only what they cannot express (rendering a
product dialect, validating a staged tree, probing a reload).

Users keep the option of writing these built-ins directly; the plugin is a
convenience and a safety layer, not a replacement.

#### 6.1.1 Provenance survives expansion (audit B-2, condition C-3)

Every internal resource produced by expanding a plugin resource carries a
Core-set, read-only **origin** record: `{plugin_resource_id, plugin_id,
plugin_version, plugin_sha256, plugin_type}`. A recipe cannot write it
(the key is not part of any user schema; a recipe that names it is refused
at load). The expanded resources get ids `<plugin_resource_id>/<part>`,
inherit the plugin resource's `when`, `depends_on` and `notify`, and are
shown in plan and audit under their plugin resource, with the provenance
line of §38.11.

Every boundary decides on **both** the model before expansion and the
expanded model, and refuses when either shows a plugin:

| Boundary | Before expansion | After expansion (defence in depth) |
|---|---|---|
| `sinter mcp` (`check_mcp_manifest_authority`) | `plugins:` refused (existing); MCP's loader has no plugin root, so expansion cannot happen there | any resource with an origin record → refused (`invalid_manifest`) |
| operate policy (`refusals`, request, approver prepare, runner claim) | `model.plugins.is_some()` and non-built-in types refused (existing) | any resource with an origin record → refused, whatever its built-in type |
| `class_of` | — | origin record → `high` |
| approval digest (§8.4) | — | origin record is part of the resource's digest entry; expanded resources are grouped under one `plugin` component |
| provenance output | — | every result line of an expanded resource names its plugin resource |

So a future path that drops `plugins` from a model (a bundle, an include,
a library caller) still cannot pass expanded built-ins through the tunnel.
Tests: §10 row "Expansion boundary".

### 6.2 Four management modes (in order of preference)

| Mode | Use | What Sinter owns | Existing content |
|---|---|---|---|
| M1 **Sinter-owned file** in an include directory (`conf.d/sinter-<name>.conf`) | Nginx, Apache (EL `conf.d`, Debian `sites-available` + enable link), MariaDB (`my.cnf.d/sinter-*.cnf`), Samba include file | the whole file (rendered from typed fields) | untouched; the product's main file is not edited |
| M2 **One include line** in the main file | products whose default main file has no include directory (Samba `include =`, Squid `include`) | one line, via `file_merge merge: line` (existing) | preserved byte-for-byte |
| M3 **Structured section edit** of an existing file | Samba `[share]` sections and `[global]` keys in `smb.conf` | the declared sections/keys (schema-checked) | preserved byte-for-byte, comments kept, order kept |
| M4 **Whole main file** (Sinter renders the product's main file) | Squid when ordering of `http_access` makes M1/M2 unsafe | the whole file | **replaced only with explicit `exclusive: true`**; the plan shows the full diff and lists the unmanaged lines that would be removed |

Never: regex/substring replacement, deleting unmanaged settings,
uncommenting lines, or replacing a whole existing file without
`exclusive: true`. Removing a managed part removes only that part (M1:
the Sinter-owned file; M2: the line; M3: the declared keys/sections).

### 6.3 Managed-publication pipeline (apply)

For one plugin resource (which may own several files):

1. **Observe** every target file through the held-descriptor reader (fd
   walk, final-symlink refusal, size cap, UTF-8/LF rules, stable stat);
   record (dev, ino, size, mtime, ctime, sha256), owner/group/mode, xattrs
   incl. `security.selinux`.
2. **Compute** candidates in memory (renderer or editor); equal bytes and
   metadata → unchanged, nothing else runs.
3. **Plan diff**: unified diff per file; sensitive files withheld (§31).
4. **Stage** each candidate with the §23.5 script **in the destination
   directory** (same filesystem, inherits the directory's default SELinux
   context; final metadata set on the staged object before publication).
   The staging location must pass the include rules of §6.8 first.
5. **Build the validation tree** (§6.4, with the operations of §6.7) and
   run the validator template; non-zero exit, signal, transport failure →
   discard all staged objects and the tree, nothing published
   (`validation_failed`, change none); timeout/lost → `validation_unknown`,
   change none, no cleanup that destroys evidence (leftovers are handled by
   §6.8).
6. **Re-check** each live file's (dev, ino, size, mtime, ctime) against
   step 1; any difference → discard, `observe_failed` (someone changed it).
7. **Keep the pre-image** of every file that will be replaced (the bytes
   read in step 1 from the held descriptor, plus owner, group, mode and the
   full xattr set including the whole `security.selinux` label; for a file
   the publication creates, the record "absent") **in the controller's
   memory for the run**. Nothing is written on the target for
   it, so no pre-image can be picked up by a product include (§6.8). It is
   not persisted (a controller crash loses it); a durable copy exists only
   when a §4.12 backup is declared, which keeps its existing store and
   rules.
8. **Publish** in a fixed order: files that are included first, the file
   that includes them last (so the product never sees a reference to a
   missing file); each publication atomic (`rename`), `new` publications
   never replace (`ln -T`).
9. **Verify** published bytes and metadata (existing re-observation).
10. **Handler** (deduplicated, after all resources, §18) runs the reload or
    restart template, then the **effect probe** (§6.7; §6.6 T6 shows why).
    Exit non-zero, or the service no longer active → `reload_failed`; exit 0
    but the probe shows the old configuration → `reload_not_effective`;
    probe unreadable or inconsistent → `reload_unknown`.
11. **On reload failure** (`reload_failed`, `reload_not_effective`,
    `reload_unknown`; OD-P4 approved 2026-12-05): the scope is **every
    publication of this run that notified the failed handler** (the handler
    runs once for all of them, Caddy design recheck R3-M1), merged into one
    restore plan. If every file still has exactly the state step 9 verified
    (re-read through the held-descriptor reader), the previous configuration
    is validated as a whole on a staged tree (the pre-image bytes, without
    the files the publication created), the pre-images are published
    through steps 4–9 with the §23.5 script (re-checked just before), the
    created files are removed (re-checked just before), the result is
    verified, and then the service is reloaded once more and probed — or,
    when it stopped, `restore_failed` (§7.3 start is not in any catalog yet:
    no operation is added, approval scope is not widened). The handler
    result stays `failed` (or indeterminate) with the restore code of §2.1
    after the original code: `restored`, `restore_impossible` (nothing
    written), `restore_failed` or `restore_unknown`; never a partial success
    (one member that cannot be restored makes the whole restore impossible).
    A publication that fails partway (step 8 or 9) restores the files
    published so far at once (no handler ran). The second reload happens
    only when every file is back and verified (`restored` so far); after
    `restore_failed` / `restore_unknown` the master is only read, never
    reloaded, so an unvalidated mix is never loaded, and the text lists the
    files restored before the failure and states the running state only as
    far as the first reload's verdict proves it (AUDIT-P3 M-1).
    **When the handler does not reload** (the run stopped after a resource
    failed, an earlier handler failed, a cancellation skipped the handlers,
    or the handler stopped before its reload), the publications waiting for
    it are restored **without** a reload under the same rules (the service
    never loaded them); when a handler of the same plugin asked the service
    to reload in this run, or any step ran after the first publication that
    is not on the allow-list below, nothing is restored and the divergence
    is reported (fail closed). Allow-list (steps known not to start,
    restart or reload a service): a resource that was not dispatched
    (skipped, blocked, never reached); a config resource of the same
    plugin; a `file` resource without `validate`; a `directory` resource; a
    handler that did not run; the plugin's own probe handler (whether it
    asked for a reload is tracked separately). Every other resource or
    handler that was dispatched or attempted blocks the restore, whatever
    its outcome (a failed one included): `command`, `service`, `template`,
    `package`, plugin resources other than the config types, `link`, every
    other built-in type, and service, command, CA-trust and other plugins'
    handlers. Restore plans wait only under the type's
    own probe handler (plugin of the type, operation = the config handler),
    never under another handler the resource notifies. The outcome is a note
    on every contributing resource and makes the run `apply_failed`
    (`indeterminate` for `restore_unknown`) (AUDIT-P3 M-2, RECHECK-P3 R-M1,
    RECHECK2-P3 R2-M1).

Idempotency: step 2 makes a second apply a no-op; the handler is notified
only when a file definitely changed (§18 unchanged).

### 6.4 Validation of a staged tree

Validating the changed file alone is wrong for include-based products: the
PoC shows that `nginx -t -c <conf.d snippet>` fails with "directive is not
allowed here" because the snippet has no `http` context, and that a
relative include in a staged main file resolves against the staging
directory (§6.6, T2/T3). Core therefore builds a **staged tree** with the
operations of §6.7.

**Contents.**

- a private 0700 directory under the product's conf root
  (`.sinter-vtree.XXXXXXXX`, same filesystem), at a place the include rules
  of §6.8 allow;
- a copy of the main config whose include of the managed directory is
  rewritten **by Core's dialect code** (not by a regex on user text) to the
  staged directory;
- the staged directory holds the unmanaged files of that include directory
  (read through the held-descriptor reader, inside declared roots only)
  plus the candidates;
- the validator template receives `{staged_root_conf}` (Core-generated).

**Per-dialect base directory for relative includes** (audit B-4; OS
profile data, each value measured before registration):

| Dialect | Relative include base | Status |
|---|---|---|
| Nginx | directory of the `-c` file; `-p` does not change it | measured (PoC T2) |
| Apache | `ServerRoot` (`-d`), not the directory of `-f` | NOT VERIFIED; the tree passes `-d <tree root>` only if measured to be needed |
| Samba, Squid, MariaDB | to be measured per OS | NOT VERIFIED |

**Minimal include scanner** (the only parsing of the main file the first
phases need, audit B-4). Per dialect, Core recognises include directives
only at the contexts the dialect allows them (Nginx: main and `http`
level; Apache: server config level) with comments, quoting and nesting
handled by the dialect tokenizer; arguments must be literal paths or
literal globs. The rewrite target is the one include whose argument
matches the managed directory exactly. **Refused** (`path_refused`, no
validation, nothing published): no such include; more than one include
naming the managed directory; an include of that directory in another
context than expected; a variable, `$`-expansion or `Define`d name in an
include argument; an include whose argument cannot be tokenised with
certainty.

**Live include roots** (audit B-4). Includes outside the declared editable
roots refuse validation (TP-14) unless the OS profile lists their
directory as a **live-read include root**: package-owned, root-owned,
not editable by any plugin, read by the validator in place (not mirrored).
Example: EL `nginx.conf` includes `/usr/share/nginx/modules/*.conf`
(run1 log line 11); those files contain `load_module` lines owned by the
package. Listing such a root is a first-party registry decision; a
third-party plugin cannot add one.

Includes are never followed to build the tree. The tree is removed after
validation (also on failure); a tree left by a timeout follows §6.8.
Measured on Rocky Linux 10 with nginx: valid candidate → exit 0, syntax
error → exit 1 with the error located in the staged tree (§6.6 T4/T5).

### 6.5 Metadata, SELinux, ownership

Existing file contract (§24) applies unchanged: omitted owner/group/mode
preserved; explicit values managed; the **whole** SELinux label and
`user.*` xattrs preserved on replacement; content replacement refused when
security metadata cannot be preserved. New files get the destination
directory's default context because staging happens in that directory.

The PoC staged with plain `cp`/`mv`, not with Sinter's xattr copy, and in
T5 the type `httpd_config_t` was kept but the SELinux **user** changed
from `system_u` to `unconfined_u` (audit C-4). The product copies the full
label of the replaced file; the real-host measurement checks equality of
the full label, not only the type.

What T7 shows (audit C-3): a file created in `/var/tmp` and renamed into
`conf.d` kept `user_tmp_t`; the validator, run as root from an
unconfined shell, still passed, so **a validator does not run in the
daemon's SELinux domain and cannot detect a wrong label**. (The failure
itself was visible: `systemctl reload` returned 1, so T7 is not an example
for the effect probe. That the reload failed because the confined reload
command could not open the file is an inference from the error log; no AVC
record was found.) Therefore, after publication (step 9) Core checks the
label: for a replaced file the full label must equal the pre-image's; for
a new file the type must equal the policy default for the path, obtained
with a Core-fixed read-only argv command (`/usr/sbin/matchpathcon -n --
<path>`; availability per OS to be measured). A mismatch fails the
resource before any handler runs (`publish_failed`, change changed); when
the check cannot be made on an SELinux-enforcing host, the result says so
(NOT VERIFIED for that file) and does not claim the label is correct.

### 6.6 Limited PoC: Nginx validate → publish → reload → restore

> Filled in from the evidence in
> `audit-artifacts/v1.18.0-design-2026-12-02/plugin-poc/` (see that
> directory's `SHA256SUMS`). PoC code is not product code.

Environment: a disposable Rocky Linux 10.3 aarch64 test VM (native
virtualization on a LAN development machine), SELinux enforcing, nginx
1.26.3 from the distribution (installed for the PoC and removed after it;
the package set and account files were verified identical to the state
before). Unit: `ExecReload=/usr/sbin/nginx -s reload`. Two sessions: the
first ran T1–T7 but its cleanup did not run because the script was fed on
standard input and `ausearch` consumed it; the second session repeated T2
correctly (the first T2 had not rewritten the include line), finished T7 and
cleaned up. Stage directories were created by the PoC in the destination
directory, as Core's §23.5 script does.

| Id | Step | Measured |
|---|---|---|
| T1 | staged copy of `nginx.conf` (absolute includes) checked with `nginx -t -c <stage>/nginx.conf` | exit 0; `nginx -t` did not grow the error log |
| T2 | staged main file with a relative `include mime.types;` | exit 1, nginx opened `<stage>/mime.types`; adding `-p /etc/nginx/` gave the same exit 1; with `mime.types` mirrored into the stage, exit 0. Relative includes resolve against the directory of the `-c` file, so a staged tree must mirror the root layout (§6.4) |
| T3 | a `conf.d` snippet checked alone with `-c` | exit 1, "server directive is not allowed here": a snippet cannot be validated alone |
| T4 | syntax-error candidate validated in a staged tree | exit 1 with the error located in the staged tree; nothing published; live bytes, workers and the served response unchanged |
| T5 | valid candidate | tree validation exit 0 → pre-image kept → same-directory `rename` → `systemctl reload nginx` exit 0 → worker set changed within 1 s → new response served; SELinux **type** `httpd_config_t` kept, but the SELinux **user** changed from `system_u` to `unconfined_u` (the PoC used `cp`/`mv`, not Sinter's label copy; §6.5) |
| T6 | candidate that passes `nginx -t` but cannot be applied (listen on a loopback address at port 22) | validation exit 0; `systemctl reload nginx` **exit 0**, unit still `active`, worker set **unchanged** for 6 s, error log `bind() … failed (13: Permission denied)`. The error is EACCES: the cause is the **SELinux port label** of port 22 (the daemon's domain may not bind it), not a port in use (which gives EADDRINUSE and was **not measured**). Exit status and `is-active` do not reveal the failed reload; the unchanged worker generation does. The pre-image was restored through the same staging, reload → workers changed, previous response served, live SHA-256 equal to the pre-image |
| T7 | file created in `/var/tmp` and renamed into `conf.d` (same filesystem) | label stayed `user_tmp_t`; `nginx -t` as root exit 0; `systemctl reload` **exit 1** (detected by the exit status alone), error log `open() … failed (13: Permission denied)`, workers unchanged, old configuration kept serving. Cause inferred (the reload command runs confined); no AVC record was found with `ausearch`, so this is not proven (dontaudit or audit settings not excluded) |

Conclusions used by this design: validate a staged **tree**, never the
snippet alone (T2, T3); stage in the destination directory and copy the
full label (T5, T7); a root validator does not see SELinux label errors,
so labels are checked after publication (T7); validation is necessary but
not sufficient, so reload handlers need an effect probe (T6; OD-P5); a
pre-image restore after a failed reload is mechanically simple and was
verified once (T6; whether Sinter may do it is OD-P4). Not covered:
Apache, Samba, MariaDB, Squid; other OS labels; x86_64; a port already in
use; concurrent edits by another account; the multi-file order; Apache
directory includes (§6.8).

### 6.7 Target-side operations for tree, probe, pre-image and restore (audit B-1, condition C-2)

Core runs on the controller; everything it does on the target is one of
the operation kinds DESIGN §20 allows. No step uses a shell string built
at run time, and the PoC's `cp`/`sed`/`mktemp`/`pgrep` sequence is **not**
the product design.

| Step | Target-side operation | Contract |
|---|---|---|
| Observe live files (step 1), re-check (step 6), verify (step 9) | existing held-descriptor reader and re-observation of `file`/`file_merge` | existing (§23, §24) |
| Stage candidates (step 4) | existing fixed script `src/fsstage.sh`, operation `stage` | §23.5, unchanged |
| Build the staged tree (step 5) | **new fixed script `src/fsvtree.sh`** with three operations: `make <conf_root> <dir-id>` creates `.sinter-vtree.XXXXXXXX` (0700, random group G as in §23.5, only in a `trusted_dir` conf root, answers `<name> <G> <dir-id>`); `put <conf_root> <dir-id> <name> <G> <tree-dir-id> <relpath> <mode>` writes one file whose bytes arrive on standard input (relpath: Core-built, `[A-Za-z0-9._-]` components, no `..`, at most 4 levels, no symlink created); `discard <conf_root> <dir-id> <name> <G> <tree-dir-id>` removes the tree by descriptor like §23.5 cleanup. It never renames anything to a live name, never publishes, never follows a symlink, never reads a file (the bytes of unmanaged files are read by the existing reader and sent by Core). Constant text, SHA-256 pinned by a test, every value an argument | **amendment of the §20 limited exception** (a third fixed script after `fsstage.sh` and `fsbackup.sh`, DESIGN §40.7); Owner decision OD-P11 |
| Run the validator (step 5) | argv template of the program profile, `{staged_root_conf}` = `<conf_root>/<tree name>/<main file>` from the `make` answer | §20 argv, existing exec path |
| Publish (step 8) | `fsstage.sh publish` (`new` = `ln -T`, `replace` = `mv -T -f`) | §23.5, unchanged |
| Pre-image keep (step 7) | none on the target (controller memory); §4.12 backups keep their existing path | — |
| Restore (step 11, OD-P4) | `fsstage.sh stage` + `publish replace` with the pre-image bytes and recorded metadata; a file the publication created is removed with the existing fixed `rm -f -- <path>` argv after its identity was re-checked | §23.5, unchanged; DESIGN §20 argv |
| Handler | argv template (`systemctl reload|restart -- <unit>`) | §20, existing plugin handler (§44.2) |
| Effect probe (step 10) | Core-fixed read-only argv commands, below | §20 argv |

**Effect probe `worker_generation`** (Nginx; audit C-1). Before the
handler, Core records the master PID, the worker PIDs with their elapsed
times and the error-log size; after it, within the profile's deadline:

1. master PID from the pidfile, read with the held-descriptor reader (the
   pidfile path comes from the rendered/observed `pid` directive **and** the
   OS profile; if they differ, or the pidfile's parent is not a trusted
   directory → `reload_unknown`);
2. `/usr/bin/ps -o pid=,ppid=,etimes= -p <master>` and
   `/usr/bin/ps -o pid=,ppid=,etimes= --ppid <master>` (fixed argv, numeric
   values only, strict parse);
3. success requires **all** of: the master PID unchanged and alive; at
   least one worker whose elapsed time is shorter than the time since the
   handler ran (started after the reload); no worker left that predates the
   handler after the deadline (old generation drained), or the profile's
   drain allowance;
4. when the error log's parent directory passes the trusted-parent walk,
   the bytes written since the recorded size, read with
   `/usr/bin/tail -c +<size+1> -- <log>` (from the recorded offset to the
   end, so appends during the read cannot shift the window), must contain
   no `[emerg]`/`[alert]` line; if the log could not be read safely before
   the handler, or nothing new was written, this criterion is skipped and
   noted, and it never decides success alone. The log's size and identity
   (device, inode, not following a final link) are checked before and after
   the read: a rotated, replaced or truncated log, more than 64 KiB of new
   text, or a failed, truncated or short read leaves the criterion
   **undecided** (noted), and an undecided criterion turns a poll that the
   process criteria would make a success into `reload_unknown`, never
   success (audit P2 M-3).

A changed master PID, a missing master (service stopped) → `reload_failed`;
old generation only → `reload_not_effective`; anything not parseable →
`reload_unknown`. Probes for Apache, Samba, Squid and MariaDB are defined
the same way (Core-fixed argv reads) and measured per OS before their
plugin is registered.

### 6.9 Common restore base and published-but-not-loaded detection (OD-P4, OD-C9, WA-08; v1.18.0 P3)

Owner decision 2026-12-05: both are mandatory for the first-party
web-server plugins (P3 Nginx; P4 Apache and P4b Caddy reuse them). The
development plan §2.6 lists the common acceptance items WA-01…WA-10 and the
twelve WA-08 scenarios.

**Restore base** (`src/plugin/publish.rs`, the P2 layer, no product code):
`RestorePlan` (per published file: the verified post-publication state, the
pre-image or "absent", the place in the staged tree; plus the tree plan,
the attested validator and the managed roots), `RestorePlan::merge` (one
plan per failed handler notification; different trees or a file in two
plans → `restore_impossible`), `restore()` (step 11 above) and
`RestoreOutcome` (`Restored`, `Impossible`, `Failed`, `Unknown`). The
handler side (`run.rs`) restores the merged plan, reads the master again
and, when it runs, reloads once more under the effect probe. Safety rules
kept: held-descriptor reads, no final symlink, trusted parents, owner, mode
and the full xattr set (SELinux label) of the pre-image, unmanaged files
read for the tree and never written, leftovers block, mutation permit
(plan, audit and MCP cannot restore).

**Where the pre-images are kept.** In controller memory for the run only
(step 7): never on the target (§6.8 rule 4), never in a log, an audit
record, the provenance or a `Debug` output (the plan's `Debug` shows paths
only). No persistent state was added: a controller crash loses the
pre-images, and the next run then sees the state through the detection
below or through the file diff, never as success. A durable copy exists
only with a declared §4.12 backup.

**Detection (OD-C9, Nginx).** The read-only load check of DESIGN §38.19
compares the published file's modification time with the start of the
master's oldest current worker, both on the target clock. Disk state and
running state are reported separately. Covered states, none healthy:

| State | plan | apply | audit |
|---|---|---|---|
| published, reload failed / not effective (no restore, or restore impossible/failed) | change `reload pending` | re-validate, no write, reload + probe; failed until it takes effect | drift `runtime` |
| Sinter stopped after publication, before confirmation | same (the workers predate the file) | same | same |
| Sinter stopped during a restore | the file differs (previous bytes) or a leftover | normal change, or refused (leftover) | drift `content`, or leftover |
| file matches, running configuration older | as the first row | as the first row | drift `runtime` |
| undecidable (no worker, unparseable answers) | treated as not loaded | as the first row | drift `runtime` (`unknown`) |
| no running master | not checked (reload pointless; the service reads the file at start) | no change, verification `not_performed` with the reason (never verified; AUDIT-P3 M-3) | drift `runtime` (never compliant) |

A past success record is never used. Limits (DESIGN §38.19): all workers
respawned after crashes look loaded; a modification time set back by hand
can hide a pending reload; publication and reload less than about 2 s apart
cannot be separated. With nginx stopped, the validator (`nginx -t`) creates an
empty pidfile, so the stopped service reads as `unknown` (`reload_unknown`,
`restore_unknown`), never as running (P3 real-host finding P3-RF-3). A step
of the target's wall clock after the publication (NTP correction, VM resume)
moves the computed worker start: a step forward can make an unloaded file
look loaded (a step back is fail-safe). A stale pidfile whose process id was
reused by another process after a crash is read as that process (the
`ps` shape has no command name); re-evaluated with the Apache child
generation probe in P4 (AUDIT-P3 L-2). The removal of a file the
publication created re-checks its state and then runs `rm -f --`; a
replacement in between would be removed (no inode check at unlink time;
AUDIT-P3 L-5, re-evaluated in P4). `PreImage` and `FileState` print no
bytes or attribute values in `Debug` (AUDIT-P3 L-3).

**Reuse.** Samba, MariaDB and Squid configuration types can use the same
plan, merge and restore with their own validator and probe. Database
data, schemas, users and credentials are never restored like configuration
files (the SQL channel has no pre-image restore).

### 6.8 Leftovers and product includes (audit B-3, condition C-4)

Sinter's staging directories, validation trees and (never on the target)
pre-images must not be read by the product, also when a validator timeout
or a lost connection leaves them behind on purpose.

1. **Names.** Every entry Sinter creates under a product config root is a
   directory named `.sinter-stage.XXXXXXXX` (§23.5) or
   `.sinter-vtree.XXXXXXXX`, mode 0700, never ending in a product suffix
   (`.conf`, `.cnf`, `.load`, …); payloads inside keep Core-chosen names.
2. **Include matcher (OS profile data + Core code).** Per dialect the OS
   profile states how includes match: glob form (files directly in the
   directory, by pattern) or directory form (Apache `Include <dir>` /
   `IncludeOptional <dir>` reads the directory and, per the Apache
   documentation, its subdirectories — NOT VERIFIED, to be measured). Core
   applies the matcher to every include of the **live** main config and of
   the **candidate** config (§6.4 scanner).
3. **Placement rule.** A staging directory or tree may be created only
   where no include of either config matches it or anything inside it. If
   the destination directory is included in directory form (or by a glob
   that could match a `.sinter-*` entry or a file below it), the resource
   is refused before anything is written (`path_refused`), with the
   include that causes it. Default layouts are expected to use glob form
   (EL `IncludeOptional conf.d/*.conf`, Debian `sites-enabled/*.conf`);
   this is measured per OS before registration.
4. **Pre-images** are never written on the target (§6.3 step 7).
5. **Leftovers after abnormal termination.** The result lists every
   staging directory or tree left (path, reason). On a later run, observe
   lists `.sinter-stage.*`/`.sinter-vtree.*` entries found in the managed
   roots; apply of a plugin resource whose roots contain one is refused
   (`path_refused: leftover`) until the operator has looked at it and
   removed it. Nothing is swept automatically (§23.5 rule: a left staging
   directory is never removed by a later run). Because of rules 1–3 a
   leftover is not read by a reload made meanwhile by someone else.
6. Tests: an Apache fixture with `Include conf.d/` (directory form) →
   refused before staging; a glob that matches `.sinter-*` → refused; a
   leftover tree → later apply refused, plan reports it.

## 7. The five first-party plugins (Owner item 4)

### 7.1 Order and why

| # | Plugin | Why in this position |
|---|---|---|
| 1 | **Nginx** (reference) | M1 only (Sinter-owned `conf.d` file), one validator with clear semantics (`nginx -t`), measured reload behaviour (PoC); exercises the whole pipeline (render → tree validation → publish → handler → probe) with the least new Core code |
| 2 | **Apache httpd** | same M1 pipeline with a second block dialect and the strongest OS split (EL `httpd` + `conf.d` vs Debian `apache2` + `sites-available` + enable links + `envvars` wrapper); proves OS profiles |
| 3 | **Samba** | first M3 editor on an existing file (`smb.conf` sections/keys, comments and order preserved); `testparm` validator |
| 4 | **MariaDB** | M1 drop-in for server keys (simple) plus the typed SQL and secret channels (largest new risk; own independent audit) |
| 5 | **Squid** (extensibility proof) | data only on top of `config.directive` (built and fixture-tested in the foundation phase); ordered rules and open-proxy lint; the commit adding Squid must not touch `src/` |

Alternative considered: MariaDB second (the SQL channel is the longest
item). Rejected for v1.18.0 ordering because Apache reuses most of the
Nginx pipeline and surfaces the OS-profile design early, while the SQL
channel can be developed in parallel (it shares nothing with the file
pipeline) and merged when its audit is done.

### 7.2 Nginx

| | Initial (v1.18.0) | Future |
|---|---|---|
| Types | `nginx.site` (M1: one `server {}` per file from typed fields: `listen` (port_single, ≤4; `ssl` flag), `server_name`, `root` (path_under `web_root`), `index`, `locations` with a closed set: `return`, `proxy_pass` to `http://<name|ip>:<port>` only, `try_files` from a closed pattern set, `autoindex` (high-risk lint)), `nginx.upstream` (M1 file) | editing existing `nginx.conf` blocks (`config.block` editor with fuzzed round-trip), `stream {}`, rate limits, TLS policy sets |
| Reused built-ins | `package nginx`, `service nginx` (enabled/started), `firewalld.service http/https` (plugin), TLS key/cert as `file` (sensitive, 0600) | — |
| Validator | `nginx -t -q -c {staged_root_conf}` on the staged tree (§6.4); real binary checked as ELF | — |
| Handler / probe | `systemctl reload nginx` + `probe.worker_generation` (§6.7: master PID unchanged, a worker started after the handler, old generation drained, no `[emerg]` in the new error-log bytes; pidfile from the rendered `pid` and the OS profile, which must agree) | `nginx -s reload` not used directly |
| Refused | `load_module`, `perl_*`, `js_*`, free `include`, log paths outside the log root, `root /` or roots outside declared document roots, `alias` outside roots; third-party/tunnel: every exec-class directive | `load_module` for package-owned modules with `exec-directive` |
| Notes | `nginx -t` does not bind ports: a `listen` on a port whose SELinux label the daemon may not bind passed validation and failed at reload (PoC T6, EACCES). A port already in use is expected to behave the same way but was **not measured**. Adding or changing a `listen` therefore runs a precheck of the port's SELinux label (Core-fixed read) where SELinux is enforcing; the probe stays mandatory | port-in-use precheck after measurement |

### 7.3 Apache HTTP Server

| | Initial | Future |
|---|---|---|
| Types | `apache.vhost` (M1 file with one `<VirtualHost>`: `ServerName`, `ServerAlias`, `DocumentRoot` (path_under), `<Directory>` with a closed option set, `Redirect`, `ProxyPass` to http(s) URL from typed parts), `apache.site` (Debian: enable link through built-in `link`; EL: file presence) | `apache.module` (EL LoadModule drop-in / Debian `mods-enabled` links — exec-class, `exec-directive` only), editing `httpd.conf` |
| OS profiles | EL: `/etc/httpd/conf.d`, unit `httpd`, validator `/usr/sbin/httpd -t -f {staged_root_conf}`; Debian/Ubuntu: `/etc/apache2/sites-available`, unit `apache2`, validator `/usr/sbin/apache2 -t -f {staged_root_conf}` with the variables `apache2ctl` would source **set by Core from data** (`APACHE_RUN_USER`, …); `/etc/apache2/envvars`, `/etc/sysconfig/httpd`, `/etc/default/*` never editable | — |
| Configtest | always on the staged tree; `apachectl configtest` is not used (wrapper); relative includes resolve against `ServerRoot`, not the `-f` directory (to be measured, §6.4); a directory-form `Include` of a managed directory refuses the layout (§6.8) | — |
| Handler / probe | `systemctl reload httpd|apache2` (graceful); probe = child generation change of the parent PID (measure per OS before registration). **NOT VERIFIED, blocks Apache registration (audit C-2):** when a graceful restart cannot bind a new `Listen`, the parent may exit ("no listening sockets available, shutting down") instead of keeping the old configuration as nginx does. Measurement item before registration: parent behaviour on bind failure (SELinux label and port in use). Design consequence now: a stopped service after the handler is `reload_failed`; the OD-P4 restore then **starts** the unit instead of reloading it; adding or changing `Listen` requires the SELinux port-label precheck and, once measured, a port-in-use precheck | — |
| Refused | `LoadModule`, `LoadFile`, piped logs, `RewriteMap prg:`, `ScriptAlias`, CGI options, `Options Indexes FollowSymLinks` outside high-risk lint, `<Directory />` grants | — |

#### 7.3.1 As implemented in P4 (apache 0.1.0, 2026-12-05)

Measured before registration on Rocky Linux 10.2 aarch64 (native
virtualization), httpd 2.4.63 (event MPM), SELinux enforcing (M0, no
Sinter): `HTTPD_ROOT=/etc/httpd`, `SERVER_CONFIG_FILE=conf/httpd.conf`,
`ServerRoot "/etc/httpd"` in the package's file, no `PidFile` directive
(pidfile `/run/httpd/httpd.pid`), `ExecReload=httpd -k graceful`,
`Restart=no`. A graceful restart keeps the parent process id, replaces every
child (servers and the cgid daemon) within one second and rewrites the
pidfile; the error log gets `AH00493: SIGUSR1 received.` and levels in the
form `[module:level]`. `httpd -t -f <file>` resolves relative includes
against `ServerRoot` (the directive in effect at that line, else the
compiled default; `-d` replaces only the compiled default), never against
the directory of `-f`. A directory-form `Include` reads subdirectories
recursively; `*` does not match dot files. **Audit C-2 measured:** a
graceful restart whose new `Listen` cannot be bound (port in use, or a port
without the `http_port_t` label) makes `systemctl reload` exit 0, then the
parent logs `no listening sockets available, shutting down` and exits
(status 1, unit `failed`, `Restart=no`), leaving a stale pidfile; a reload
of the stopped unit is refused and only a start brings it back.

| Item | P4 decision | Why |
|---|---|---|
| Types | `apache.install` (package + unit from the profile) and `apache.vhost` with `name`, `port` (`<VirtualHost *:p>`, ≤4), `server_name` (first = `ServerName`, rest = `ServerAlias`), `document_root` (path_under `web_root`), `indexes` (`Options Indexes` / `None`); `<Directory>` always `AllowOverride None`, `Require all granted` | a subset of the row above; `Redirect`, `ProxyPass` and `apache.site` are not in 0.1.0 (no feature beyond the design) |
| `Listen` | never rendered or managed; a vhost names ports the package's configuration already listens on | the measured parent exit comes from `Listen`; without it the port prechecks of the row above have nothing to check |
| Profiles | `el10` only (Rocky Linux 10 aarch64); Debian/Ubuntu `os_unsupported` | not measured (OD-P10); the Debian main file takes `PidFile` and users from the envvars wrapper (refused: `$`), enabled sites are symbolic links the staged-tree mirror refuses, and the validator would need the wrapper's variables, which the catalog has no contract for. FakeTarget tests show these fail closed |
| Validator | `/usr/sbin/httpd -t -f {staged_root_conf}`, the staged main at `<tree>/conf/httpd.conf` | measured exit 0/1; the main file may now be below the root (`verify_config`) |
| Includes (R-L1) | dialect: line family, `Include`/`IncludeOptional`, server config level, base = profile `server_root`, literal may be a directory, relative includes read in place (`relative_in_tree = false`); the main file's every `ServerRoot` must be literal, absolute, at server level and equal to `server_root`, and a `PidFile` must equal the profile's pidfile | otherwise the scanner could not tell which files an include reads, or the probe would read another pidfile |
| Probe | `child_generation` (`probe.child_generation@1`): the `worker_generation` criteria, the master named by `ps -o comm=` (`process = "httpd"`), Apache's notice and levels, an `emerg`/`alert` line decides only after 3 s or at the last poll | a stale pidfile naming a reused process id is not the master; a parent that exits after the alert is `reload_failed`, not `reload_not_effective` |
| Load check | also not loaded when the pidfile was last written before the file | httpd rewrites the pidfile for each generation, while children can be replaced without a restart |
| Restore after the parent exited | files restored, no second reload, `restore_failed` with `restore_class=needs_start`; Sinter does **not** start the unit | the row above says the restore starts the unit; starting is a mutate operation outside the approved catalog (`check`, `reload`), so P4 stops at the explicit class and the text "start the service by hand"; adding a start operation is an Owner decision |

#### 7.3.2 P4-R1 (apache 0.2.0, 2026-12-05)

Owner instruction 2026-12-05-3 §2 (OD-A1 to OD-A4) replaced several P4
decisions of §7.3.1; the full design, the measured per-OS facts and the
acceptance criteria are in `apache-p4r1.md`. In short:

| Item | P4-R1 decision |
|---|---|
| Profiles (OD-A2) | `el9`, `el10` (Rocky Linux and AlmaLinux x86_64; RHEL maps to them, acceptance exception kept), `el10a` (Rocky Linux 10 aarch64, the P4 `el10`), `ubuntu2404`, `ubuntu2604` (x86_64); each with measured paths, unit digest, `ExecStart`/`ExecReload`, pidfile, `ss`, `http_port_t` (EL), Ubuntu `envvars` values and `Define` prelude, and an `ops` map to catalog variants (`*_apache2` on Ubuntu) verified at load; Debian out of scope; unregistered systems `os_unsupported` |
| Start after a restore (OD-A1) | catalog `start`/`start_apache2` (optional in the trust file); one start only when every safe-start condition holds (§4 of `apache-p4r1.md`), confirmed within 30 s, never retried; otherwise `needs_start`; handler and run stay failed |
| `Listen` (OD-A3) | `listen: true` renders `Listen <port>`; plan and apply refuse a new port outside the profile's `http_port_t` list or already listened on (`ss`); audit skips these checks; a later race is WA-10, handled by the restore and the one start |
| `Redirect`, `ProxyPass` (OD-A3) | typed `redirect` and `proxy` tables, one token per value, injection refused, ambiguous prefixes refused; Ubuntu needs the package's `mods-enabled` links for proxy (Sinter never runs `a2enmod`) |
| Site enable (OD-A3) | `enabled: false` renders a comment-only file in the managed directory (`conf.d` or `sites-enabled`) |
| Runtime checks (OD-A4) | `src/plugin/apache_runtime.rs`: fixed `systemctl show`, sysconfig `OPTIONS`, drop-ins, `EnvironmentFile`, `ExecStart`/`ExecReload`, `RootDirectory`/`RootImage`, Ubuntu `envvars` and `apachectl`, pidfile = `MainPID`; no shell, nothing sourced |

### 7.4 Samba

> Status 2026-12-06 (series D, design only, not approved for implementation): detailed design in
> [`samba-plugin.md`](samba-plugin.md). It supersedes the table below where they differ (notably: `interfaces` /
> `bind interfaces only` are moved out of the initial `samba.global` pending OD-S5, because a reload did not rebind in M0;
> the probe is `probe.smb_share_list@1`). Revision R1 (2026-12-06) addresses the independent design review
> (publication of several shares through one main file, effective-configuration check by allow-list). Open decisions
> OD-S1..OD-S18 (R2 after the targeted recheck; Samba's management mode is OD-S18, not OD-P7).

| | Initial | Future |
|---|---|---|
| Types | `samba.share` (M3: one `[name]` section; keys `path` (path_under `share_root`), `comment`, `read only`, `browseable`, `valid users`/`write list` (names), `create mask`/`directory mask` (octal domain), `guest ok` (high-risk lint)), `samba.global` (closed key set: `workgroup`, `server string`, `server min protocol` (≥ SMB2), `map to guest`, `interfaces`/`bind interfaces only`) | `samba.user` (`smbpasswd -a -s` with the password on stdin from age, sensitive), AD membership (separate design), `include` files per share (M1+M2) |
| Editor | `config.ini` generalised from `src/inifile.rs`: Samba dialect (case-insensitive keys, synonyms normalised for comparison only, `;`/`#` comments, continuation lines refused in managed sections); unmanaged sections byte-for-byte | — |
| Validator | `testparm -s {staged_path}` (flags and exit-code semantics measured per OS before registration) | — |
| Handler / probe | `smbcontrol smbd reload-config` or `systemctl reload smb|smbd` (OS profile); probe defined and measured per OS before registration (NOT VERIFIED) | — |
| Refused | `root preexec`, `preexec`, `postexec`, `*script`, `*command`, `include` outside roots, `path = /`, `force user = root`, writable share with `guest ok = yes` (refused unless `allow_guest_write: true` high-risk) | — |

### 7.5 MariaDB

| | Initial | Future |
|---|---|---|
| Types | `mariadb.server` (M1: `/etc/my.cnf.d/sinter-server.cnf` (EL) or `/etc/mysql/mariadb.conf.d/90-sinter.cnf` (Debian), `[mysqld]` keys from a closed schema with `restart_required` flags), `mariadb.database` (name, charset, collation), `mariadb.user` (name@host, auth `unix_socket` or password from age secret), `mariadb.grant` (exact privilege set on `db.*` for a recipe-owned user) | table-level grants, roles, replication users, TLS requirements, `mariadb.user` password rotation policies (OD-P6) |
| SQL channel | Core statement templates only: `CREATE DATABASE IF NOT EXISTS`, `CREATE USER IF NOT EXISTS`, `ALTER USER … IDENTIFIED VIA unix_socket` / `… BY <stdin>`, `GRANT <closed privilege list> ON <db>.* TO`, `REVOKE`, `DROP USER` / `DROP DATABASE` (state absent, high-risk, `allow_drop: true` required for databases); observe through fixed `SELECT` on `information_schema`/`mysql.global_priv` with closed result parsing; connection as the DB admin over the unix socket via a fixed client profile, statement text on **stdin** | — |
| Idempotency | every statement preceded by observation; grants compared as sets; `exact: true` revokes unlisted privileges for that user only; root/system users refused | — |
| Secrets | never in argv, plan, records, logs; plan shows "password: set (not compared)" (OD-P6). Server-side logging, checked before every credential statement and refused when it could record a plaintext password (audit D-2): general log (`general_log`, `log_output`), slow query log (`slow_query_log`, `log_slow_*`), binary log (`log_bin`, `binlog_format`; MariaDB writes `ALTER USER`/`CREATE USER` statements to the binlog — what it writes for `IDENTIFIED BY` is to be measured per version), and the audit plugin (`server_audit_*`). Preferred form, to be confirmed in P6: Core computes the authentication string on the controller (`mysql_native_password` hash, or the `ed25519` plugin form) and sends `IDENTIFIED BY PASSWORD '<hash>'` / `IDENTIFIED VIA … USING '<hash>'`, so the plaintext never reaches the server or its logs; the hash itself is still treated as a secret | — |
| Validator | `mariadbd --validate-config` is not available on every version → `my_print_defaults`-based syntax check of the staged drop-in, measured; if no reliable validator exists for an OS profile, `mariadb.server` is refused there | — |
| Handler | restart only when a `restart_required` key changed; reload otherwise not applicable; probe = `is-active` + SQL ping through the observe template | — |
| Client hardening (audit D-2, **MEDIUM, carried to the P6 independent audit**) | The `mariadb`/`mysql` command-line client interprets client commands in its input (`\!` / `system` runs a shell on some versions, `\.`/`source` reads files, `pager`, `tee`, `connect`), also when the input arrives on stdin. Rules: (1) the client profile always passes `--no-defaults` (no `~/.my.cnf`, no `init-command`, no pager from option files), `--batch`, `--skip-column-names`, the unix socket path from the OS profile, and **`--sandbox`** (client option added in the 2024 maintenance releases, which refuses client commands that touch files or run programs; exact versions to be confirmed per OS); a client version without `--sandbox` makes the MariaDB profile refuse that OS (measured per version, NOT VERIFIED); (2) exactly one Core-built statement per client invocation, terminated by Core, never a statement list; (3) every value — identifiers and literals — refuses NUL, CR, LF, every other control character and backslash-letter sequences outside the literal escaping Core applies; identifiers are `[A-Za-z0-9_]{1,64}` (database) and the MariaDB user/host grammar subset Core quotes; (4) passwords reach the statement only in the hashed form above where available; if a plaintext form is unavoidable, it is escaped by Core as an SQL string literal and the same character rules apply; (5) client stdout/stderr are captured, size-limited and never shown except through closed result parsing. A typed native protocol client (no command-line client) is the alternative if (1) cannot be met on a supported OS; it is a P6 decision | — |
| Why not a built-in like `postgresql_role` (audit D-3) | `postgresql_role` (DESIGN §30, built-in Rust resource) manages roles of one product. Doing the same for MariaDB would add product-specific code to Core for each database (DESIGN §66.1). The SQL channel is generic for the MySQL/MariaDB dialect and the plugin supplies only typed objects; it reuses from `postgresql_role`: observation before change with closed result parsing, the secret never in argv, refusal when server-side statement logging could capture a password, and sensitivity rules for results. It does not reuse its connection method (psql over the socket as `postgres`); the PostgreSQL resource stays as it is | — |
| Refused | `init_file`, `plugin_load*`, `general_log_file`/`slow_query_log_file` outside the log root, `!include*`, `secure_file_priv` widening, grants on `*.*`, `GRANT OPTION`, `SUPER`/`FILE` privileges for third-party/tunnel | — |

### 7.6 Squid

> Status 2026-12-06 (series D, design only, not approved for implementation): detailed design of P7a (`config.directive`
> generic capabilities C-1..C-9) and P7b (data-only Squid plugin) in
> [`squid-config-directive.md`](squid-config-directive.md). It supersedes the table below where they differ (notably:
> `cache_dir` / `cache_mem` are not in the initial scope; `cache_dir` is refused in the effective configuration per Owner
> §6.2). Revision R1 (2026-12-06) addresses the independent design review (built-in condition names, embedded IPv4
> ranges, required M4 head rules); R2 after the targeted recheck. Open decisions OD-P7, OD-P10, OD-Q1..OD-Q14.

| | Initial | Future |
|---|---|---|
| Types | `squid.proxy` (M4 with `exclusive: true`, or M2 include into a default file when the measured default allows correct ordering): `http_port` (port_single + bind address), `acl` (`src` networks as cidr, `dstdomain` names, `port` lists), ordered `http_access` rules from typed `{action, acls}`, `cache_dir` (path_under `cache_root`, size), `cache_mem` | auth (`auth_param`, exec-class), SSL bump, parent proxies |
| **Open-proxy prevention (mandatory lint, not configurable off)** | the rendered rule list always ends with `http_access deny all`; `http_access allow all` refused; every `allow` must reference at least one `src` ACL that is not `all`/`0.0.0.0/0`/`::/0`; a non-loopback `http_port` requires such an ACL; `CONNECT` allowed only to declared SSL ports; `Safe_ports` deny rule rendered first | — |
| Where the lint lives (audit E-1) | Core, as a **generic ordered-access-list capability** of `config.directive` built and tested in the foundation phase (P7a): an ordered rule list with invariants chosen from a closed set of Core predicates (`must_end_with(rule)`, `forbid(rule)`, `allow_requires_acl(kind, not_any)`, `listener_requires_acl(non_loopback)`, `first_rule(rule)`). The Squid registry data selects the predicates and their arguments. Narrowing by later data (third-party plugins) can only **add** predicates; removing or weakening a first-party predicate is refused by the verifier. No Squid-specific Rust code exists | — |
| Validator | `squid -k parse -f {staged_root_conf}` (exit semantics measured per OS) | — |
| Handler / probe | `systemctl reload squid` (`squid -k reconfigure`); probe measured before registration | — |
| Refused | `*_program`, `auth_param … program`, `external_acl_type`, quoted file parameters outside roots, `include` outside roots | — |
| Extensibility criterion | P7a (Core: `config.directive` + ordered-access-list predicates, product-neutral fixtures) is a separate commit before P7b; the P7b commit that adds Squid changes only `plugins/`, registry data, fixtures and docs, and `git diff --stat -- src/` for it is empty | — |

## 8. MCP, Skills and signed apply (Owner item 6)

### 8.1 Skills (EN/JA)

- Generated from embedded plugin data: one page per plugin
  (`sinter-plugin-<id>`) with types, fields and docs, OS profiles,
  validators, handlers and probes, constraints (refused directives, lint
  rules), **examples** (the validated examples of §3.2) and an error table
  from §2.1 with the corrective action for each code.
- Built at build time like the existing built-in Skills (ADR 0004 §3.2),
  English `SKILL.md` + `references/ja.md`; a test fails when a Skill
  mentions a type or field the embedded plugin does not have.
- Each page states the MCP and tunnel position plainly: plugin types are
  not available through `sinter mcp` or the tunnel in v1.18.0; use the CLI.
- The existing `sinter-plugin-development` Skill is updated for format 2.

### 8.2 plan and audit display

- plan: per plugin resource, the provenance line (§38.11) plus `format=2`,
  OS profile chosen, files with unified diff (redacted per §31), validator
  / handler / probe template ids, "validated at apply"; SQL facets list
  statement kinds and object names only.
- audit: drift per facet (file content, metadata, SQL object/grant set);
  validators and probes never run.

### 8.3 MCP and multi-tunnel separation

- v1.18.0 keeps `check_mcp_manifest_authority` and the operate policy
  refusals unchanged (plugin types, `plugin` handlers). Plan/audit of
  plugin types through MCP is **not** enabled (it would need an
  administrator-configured plugin root per MCP profile and observe ops on
  targets through the tunnel's read identity; Owner decision OD-P8).
- If a later version enables plugins through the runner, each tunnel
  profile (ADR 0007) gets its own root-owned plugin root under its store
  (`<store>/plugins/`), its trust file digest enters the policy digest, the
  per-target allow-list gains `plugin_types`, and MCP can never select or
  read another profile's root.

### 8.4 Binding approvals to plugin execution (designed, not enabled)

The ADR 0005 canonical digest gains, per plugin resource of the plan:

```json
{"id": "...", "type": "nginx.site", "class": "high",
 "plugin": {"id": "nginx", "version": "0.1.0", "sha256": "<plugin file>",
            "registry": [{"file": "...", "sha256": "..."}], "format": 2},
 "os_profile": "el10",
 "inputs_sha256": "<normalized typed inputs>",
 "files": [{"path": "/etc/nginx/conf.d/sinter-docs.conf", "candidate_sha256": "...", "observed_sha256": "..."}],
 "validator": "nginx.check_tree", "handler": "nginx.reload", "probe": "worker_generation",
 "restore_on_reload_failure": false,
 "expanded": [{"id": "web/docs/file", "type": "<internal>", "origin": "web/docs"}],
 "change_digest": "..."}
```

`restore_on_reload_failure` (audit E-2) records whether the run may make
the second change of §6.3 step 11 (true only when OD-P4 is approved and the
recipe or policy enables it); the approver sees it, the runner re-checks
it, and a restore is never performed when the approved value is `false`.
`expanded` lists every internal resource with its origin record (§6.1.1),
so the approval covers the built-in operations a plugin resource expands
into.

The runner's re-plan recomputes every field; any difference → `mismatch`
(ADR 0005 §4.3 step 5). Plugin resources would be high-risk by default
(FIDO2 `sk` signature, optional two-person). Enabling this needs an Owner
decision and an update of ADR 0003 §5.3 / ADR 0005 §10 M-4, §11 M-8; this
design does not lift the refusal.

## 9. Interface needed by the KVM/libvirt and AWS designs (Owner item 7)

ADR 0006's `Provider` trait and provider engine are taken as given;
providers are not plugins. What the plugin platform must expose so the
three designs share one model (owned jointly; the AWS and KVM designs
decide their side):

| Interface | Plugin side | Provider side (ADR 0006) | Needed for |
|---|---|---|---|
| Typed field schema + generic diff | format-2 field kinds (§2) | `ProviderSchema` | one diff engine, one Skill generator, one `describe` |
| Outcome model | statuses, change none/changed/possible, Indeterminate, reason codes (§2.1) | same (`Outcome`, `ProviderError`) | consistent exit codes and runner results |
| Output values | a plugin type may **consume** typed values from `{{ outputs.<recipe>.<id>.<field> }}` (e.g. an upstream address from an instance); values are validated by the receiving field kind exactly like literals; plugins never see credentials | provider resources **produce** outputs after apply/observe | Nginx upstream from a VM/EC2 address |
| Dependencies | `depends_on` across recipes only through bundle order (ADR 0006 §3.6); no new graph in plugins | same | provider → host ordering |
| Approval components | `{kind: "plugin", ...}` component (§8.4) | `{kind: "provider", profile, mode, account, region, endpoint digest, ...}` | one canonical digest with typed components |
| Secret channel | age → stdin of a program template | age/credential files → SDK | no secret in argv/records |
| Fixture harness | `sinter plugin test` (recorded outputs, golden files) | emulator/recorded responses | CI without real hosts/clouds |
| OS/arch facts | facts → OS profile | instance/domain metadata → host facts after creation | first host run after provisioning |

Non-shared (deliberately): transport (SSH templates vs API/libvirt
calls), trust (registry digests vs provider profiles/credentials),
packaging (data vs Rust crates behind features).

## 10. Test plan

| Level | What | Where |
|---|---|---|
| Unit | field kinds, `path_under`, slot classes, `requires_core`, OS profile selection, reason codes | `cargo test` (macOS + Linux) |
| Editors | fuzzed round-trip per dialect (parse → serialize = identity for unmanaged bytes), property tests (idempotency: render twice = same bytes), malformed inputs refused | `cargo test`, fuzz corpus in repo |
| Negative (threat model) | one test per D control of TP-01…TP-52 (exec directives, includes outside roots, wrapper files, `#!` validator, validator in plan/audit/MCP, unit outside list, traversal, symlink swap, stat change before publish, secrets in argv/logs, unknown OS, version skew) | fake target + scripted executor |
| Pipeline | validator failure leaves live bytes; timeout → nothing published; publication order; `reload_not_effective` path; (OD-P4) restore path and "live changed by someone else" refusal | fake target with fault injection |
| Fixtures | `sinter plugin test <plugin> --fixtures` per first-party plugin: golden configs per OS profile, recorded validator/probe outputs | separate CI job |
| MCP/tunnel boundary | plugin manifests refused by every MCP tool and the operate policy (existing tests kept); Skills mention no unavailable type | `tests/mcp_*`, `src/operate/tests.rs` |
| Expansion boundary (C-3) | (a) a model whose `plugins` field was cleared but whose resources carry origin records → refused by `refusals`, by the MCP check and at runner claim; (b) `class_of` of an expanded resource = `high`; (c) a recipe that writes the origin key → load error; (d) approval digest changes when an origin record changes | unit + `src/operate/tests.rs` |
| F-1 regression (C-1, P0) | the specification in §13.1 | `src/operate/tests.rs` |
| Fixed script `fsvtree.sh` (C-2) | digest pinned by a test; arguments with spaces, quotes, newline, `$()`, `;`, leading `-`, Unicode (the §20 list); `put` refuses `..`, absolute or deep relpaths and an existing entry; `make` refuses a conf root that is not a `trusted_dir`; `discard` removes only the tree identified by G and inode; run under `sh`, `dash` and `bash` like `tests/obsbatch_shell.rs` | `cargo test`, shell tests |
| Leftovers and includes (C-4) | §6.8 rule 6 fixtures | fake target |
| Labels (C-3 of the audit) | replaced file keeps the full label; new file whose type differs from the policy default → `publish_failed` before the handler; check unavailable → noted, not claimed | fake target; real host with SELinux enforcing |
| Probe (C-1 of the audit) | master PID changed → `reload_failed`; only old workers → `reload_not_effective`; worker restarted by a crash without reload (new PID but elapsed time older than the handler) is not counted as success; pidfile mismatch → `reload_unknown`; unreadable log → criterion skipped, never success alone | fake target |
| Validator class (D-1) | a `validator` op never runs in plan, audit or MCP; cannot be named as observe/precheck; C1 gate and install output treat it separately | unit |
| MariaDB client (D-2) | `--no-defaults`/`--sandbox` always in argv; values with NUL, CR, LF, control characters refused before contact; one statement per invocation; a version without `--sandbox` → profile refused; logging checks per log channel | fake target; P6 real-host measurement |
| Real host | per OS label with the product package: validator exit codes, handler + probe behaviour, SELinux labels, OS paths/units; native aarch64 on a local Rocky 10 VM, x86_64 on the local Windows-hosted Hyper-V or emulation (recorded as such); Debian/Ubuntu for Apache/Samba/MariaDB layouts | local VMs first (AGENTS local-first) |
| Mutation (bounded) | ≤5 mutants: validator gate skipped, staged-tree include rewrite to live path, `path_under` symlink check, probe treated as success on read error, exec-class check | only if ordinary negative tests leave a concrete gap |

Acceptance-impact: new areas (`plugins/registry/**`, editors, SQL channel)
must be added to `acceptance-impact.toml` in the same change (V117-L20).

## 11. Implementation order and estimates

Person-days, implementation + tests, excluding reviews and real-host
acceptance. v1.17.0 estimated 35–45 (foundation) + 13–18 (plugins); this
narrows the first slice (M1 render instead of a general block editor).

| Phase | Content | Depends | Estimate |
|---|---|---|---|
| P0 | F-1 fix (§13.1: tunnel refusal of `validate`, `class_of` high, regression tests, DESIGN §24.4 / ADR 0003 §5.3 / ADR 0005 §11 text) — **product change, not made in this design step**; ADR 0008 + design audit (done: CONDITIONAL GO, R1 answers it) | — | 2–3 |
| P1 | format 2 parser/verifier, field kinds, `requires_core`, OS profiles, registry data files, `describe` | P0 | 6–8 |
| P2 | managed-publication pipeline (stage, staged tree with `fsvtree.sh` after OD-P11, include scanner and §6.8 placement rules, validator class and channel, publish order, label check, effect probe framework, expansion provenance §6.1.1, reason codes) | P1, OD-P11 | 9–11 |
| P3 | Nginx renderer + profile + fixtures + Skill; real-host measurement on EL10 aarch64 | P2 | 4–6 |
| P4 | Apache renderer (EL + Debian), OS profile split, enable links via `link` | P3 | 5–7 |
| P5 | `config.ini` generalisation (Samba dialect) + Samba plugin | P2 | 5–7 |
| P6 | typed SQL channel + secret stdin channel + MariaDB plugin (**own independent audit**) | P1 (parallel) | 8–11 |
| P7a | `config.directive` + generic ordered-access-list predicates (Core, product-neutral fixtures) | P2 | 2–3 |
| P7b | Squid as data only (zero `src/` diff) | P7a | 1–2 |
| P8 | Skills generation (EN/JA), docs, plan/audit display | P3+ | 3–4 |
| P9 | (OD-P3) third-party data plugins (the OD-P4 restore moved to P3, 2026-12-05) | decisions | 4–6 |
| Total | without P9 | | **45–62** |

Real-host acceptance per OS label is separate and follows the release
model (`docs/design/v1.17.0/acceptance-model.md`).

## 12. Relation to other ledgers

### 12.1 V117-L01…L24 (register §18)

| Id | Topic | Handled here? |
|---|---|---|
| L01–L04 | acceptance sanitizer/checker tests | No (acceptance harness) |
| L05, L06, L08, L09, L10 | test-harness/SSH robustness | No |
| L07 | CHANGELOG gap | No |
| L11 | `check_key_file_as` lstat→open pattern | **Indirect**: this design requires held-descriptor reads everywhere (TP-11/TP-12); no change to `serve.rs` here |
| L12 | multi-tunnel N-2/N-3, SSH NB-2/NB-3 | **Indirect**: §8.3 keeps per-profile separation if plugins ever go through the runner; no change |
| L13 | host-alias key-type pin | No |
| L14, L15, L22, L23, L24 | environment/VM/Hyper-V items | No (L23 noted for the test plan: release builds in the small VM need `CARGO_BUILD_JOBS=1`) |
| L16, L17, L18 | age deprecation scope, strictness tests, scrypt cross-test | **Indirect**: the MariaDB/Samba secret channel uses age; no change to `secrets.rs` here |
| L19 | `record_scripts` silently skips missing files | **Indirect**: plugin acceptance scripts must fail on missing files |
| L20 | `acceptance-impact.toml` missing areas | **Yes**: new plugin areas registered in the same change (§10) |
| L21 | tier assessment timing | No (process) |

L25–L29 are handled by another track.

### 12.2 Ansible comparison (seven classes)

No verified daily Ansible comparison case for Samba, Apache, Nginx,
MariaDB or Squid was found in the project records (searched:
`SINTER_ANSIBLE_CORE_RESOURCE_GAP_BACKLOG_2026-11-22.md`,
`docs/ansible-core-resource-gap-backlog.md`, `project-records/`). No feature
in this design is justified by an unverified case. Classification of the
Ansible patterns these products typically use, from Sinter's own code:

| Ansible pattern | Class | Basis |
|---|---|---|
| `template` + `validate: nginx -t -c %s` | Existing feature can do it (whole file) / **extension needed** for include-based snippets (staged tree) | `file`/`template` validate (§24.4); PoC T3 |
| `lineinfile`/`blockinfile` for one setting | Existing feature can do it | `file_merge` (§50) |
| `ini_file` (Samba/MariaDB) | Extension of existing feature needed | `inifile.rs` is closed to `dnf_repository` |
| handler `reload` after change | Usability improvement needed (effect probe) | PoC T6 |
| `community.mysql.mysql_user`/`mysql_db` | New plugin needed (typed SQL) | no SQL channel for MariaDB |
| Squid/Samba roles from Galaxy | New plugin needed | — |
| Sinter simpler than Ansible | Not verified | no measured case |
| Documentation | Documentation improvement needed: how to combine `package` + `file` + `service` today | — |

## 13. Owner decisions and findings

| Id | Decision requested | Recommendation |
|---|---|---|
| OD-P1 | Adopt ADR 0008 (data plugins over Core capabilities; embedded first-party; no plugin code; dylib rejected; external-process plugins rejected; WASM deferred) | Adopt |
| OD-P2 | Separately distributed first-party plugins | Defer until a signing design (FR-019) |
| OD-P3 | Third-party data plugins in v1.18.0? Third-party program profiles? | Third-party data plugins as P9 only after P1–P8 pass audit; third-party program profiles refused in v1.18.0 (narrows A-03) |
| OD-P4 | Amend §36 for a pre-image restore after `reload_failed`/`reload_not_effective` (same run, exact bytes, result stays failed) | **Approved 2026-12-05 by the Owner**, mandatory for the first-party web-server plugins (P3 Nginx, P4 Apache, P4b Caddy). Scope widened from "same resource" to every publication of the run that notified the failed handler (R3-M1). Always on for config types, so there is no `restore_on_reload_failure` opt-in to bind into the approval. Implemented in P3 (§6.9) |
| OD-C9 | Per-product detection of "published but not loaded" (Caddy design §11.8) | **Approved 2026-12-05 by the Owner**, mandatory with OD-P4. Nginx: the load check of §6.9 (P3) |
| OD-P5 | Plugin reload handlers succeed only with a positive effect probe | Approve |
| OD-P6 | MariaDB password idempotency: set on create only + explicit rotation, or compare stored hashes | Set on create + explicit `rotate` field; the statement carries the authentication string computed by Core (§7.5), stored hashes are not compared |
| OD-P7 | Squid M4 whole-file management only with `exclusive: true` (Squid only; Samba's management mode is a separate decision, OD-S18 in `samba-plugin.md` §22) | Approve |
| OD-P8 | Plugin types through MCP (read-only plan/audit) in v1.18.0 | Keep refused in v1.18.0 |
| OD-P9 | Plugin order Nginx → Apache → Samba → MariaDB → Squid, SQL channel in parallel | Approve |
| OD-P10 | Real-host matrix per plugin (EL9/EL10 x86_64 and aarch64, Ubuntu 24.04/26.04; Debian layout for Apache/Samba/MariaDB) | Decide labels before P3 |
| OD-P11 | Amend the DESIGN §20 limited exception with a third fixed script, `src/fsvtree.sh` (staged validation tree: `make`, `put`, `discard`; §6.7) | Approve; alternative (no tree validation, i.e. only main files validated with `-c`) loses the include-based products' validation (PoC T3) |
| OD-P12 | Built-in `service` reload handler in v1.18.0 (F-2): (a) document the limit in DESIGN §18 only; (b) add an opt-in `verify` probe to `service` handlers; (c) no change | (a) in v1.18.0, with a register entry for (b); the plugin handlers get probes through OD-P5 |
| OD-P13 | F-1 fix in v1.18.0 P0 (§13.1), including the documentation changes to DESIGN §24.4, ADR 0003 §5.3 and ADR 0005 §11 | Approve as P0, before P2 starts |

### 13.1 F-1 (P0): `validate` through the tunnel — confirmed, designed fix

**Status:** MEDIUM, **reproduced by the independent audit on macOS**
(`audit-artifacts/v1.18.0-design-2026-12-02/independent-audit/f1-repro/`):
a published recipe with a `file` resource whose `validate` names
`/bin/sh -c …` was accepted by `sinter_request_apply`, classified `low`,
signed by the approver and executed by the runner with the write identity
(fake target: `unmodeled program /bin/sh`), whereas the same command as a
`command` resource is refused. Reachable only from administrator-published
recipes (and published variables files they interpolate); inline proposals
are refused in v1.17.0.

**Fix (P0, product change — not made in this design step):**

1. `src/operate/policy.rs` `refusals`: a `file` or `template` resource whose
   `with` contains the key `validate` (any value, also one built from
   variables) is refused through the tunnel:
   "`validate` runs a program on the target and is refused through the
   tunnel like a `command` resource (ADR 0003 §5.3)". The check is on the
   key's presence, before and independent of evaluation.
2. `class_of`: a resource with `validate` is `high` (defence in depth: any
   later relaxation still gets the high-risk signature rules).
3. The refusal runs at every point the policy runs today: request
   (`sinter_request_apply`), approver prepare, runner claim.
4. Later (not v1.18.0 P0): a profile form `validate: { profile:
   "<first-party program profile id>" }` usable from the CLI, and accepted
   through the tunnel only after an Owner decision and a per-target
   allow-list of profile ids.
5. Documentation in the same change: DESIGN §24.4 (the validator is
   command-equivalent and refused through the tunnel), ADR 0003 §5.3 and
   ADR 0005 §10 M-4/§11 refusal lists, the `sinter-safe-apply` Skill and
   the tunnel apply guide.

**Regression tests (`src/operate/tests.rs`)**, the audit's reproduction
inverted:

| # | Case | Expected |
|---|---|---|
| R1 | published recipe, `file` with `validate: {program: /bin/sh, args: ["-c", "…", "{{ staged }}"]}` in an allowed path | `sinter_request_apply` returns an error naming `validate`; no request stored |
| R2 | same with `template` | refused |
| R3 | `validate` whose program and args come from `{{ vars.* }}` with a published variables file | refused (presence check, no evaluation needed) |
| R4 | an approval snapshot containing such a resource, created directly in the approvals directory (bypassing the request tool) | the runner refuses at claim; no contact; ledger `refused` |
| R5 | `class_of` of a `file` with `validate` | `high` |
| R6 | control: the same `file` without `validate` | accepted, class unchanged |
| R7 | control: the CLI (`sinter apply`) with the same recipe | unchanged behaviour (validate runs as today) |

### 13.2 F-2: reload verification of the built-in `service` handler

Confirmed by the audit (A-2) from the code (`handler_service` checks only
the action's exit status and `active` afterwards) and the PoC (T6:
`systemctl reload nginx` exit 0, unit active, configuration not loaded,
caused by an SELinux port label). Units whose `ExecReload` only signals
the main process are expected to behave alike (inference, only nginx
measured). The plugin handlers are covered by OD-P5. For the built-in
handler the decision is OD-P12; the recommended minimum for v1.18.0 is
a sentence in DESIGN §18 that a successful reload means the signal was
delivered, not that the new configuration took effect.

## 14. Answers to the independent audit (R1, 2026-12-03)

| Audit id | Severity | Where answered |
|---|---|---|
| A-1 (F-1) / C-1 | MEDIUM | §13.1 (P0 design, regression tests), §11 P0, OD-P13; threat model TP-06; ADR 0008 §3.9 |
| A-2 (F-2) | MEDIUM | §13.2, OD-P12 |
| B-1 / C-2 | MEDIUM | §6.7 (operation per step, new fixed script `fsvtree.sh`, probe commands), §3.3, OD-P11; ADR 0008 §3.10 |
| B-2 / C-3 | MEDIUM | §6.1.1 (origin record, two-stage checks), §8.4 `expanded`, §10 "Expansion boundary"; TP-53 |
| B-3 / C-4 | MEDIUM | §6.8 (names, include matcher, placement rule, leftovers), §6.3 step 7 (pre-images not on the target); TP-18 |
| B-4 | LOW | §6.4 (base directory per dialect, minimal include scanner and refusals, live-read include roots) |
| C-1 (probe) | LOW | §6.7 probe criteria, §7.2, §10 "Probe" |
| C-2 (Apache) | NOT VERIFIED | §7.3 (blocks Apache registration; stopped service = `reload_failed`, restore starts the unit; port prechecks), §2.1 |
| C-3 (T7) | LOW | §6.5 (validator domain vs daemon domain; post-publish label check), §6.6 T7 row (exit 1, cause inferred) |
| C-4 (T5) | LOW | §6.5, §6.6 T5 row (SELinux user changed; full label copied in the product) |
| C-5 (T6) | LOW | §6.6 T6 row, §7.2 Notes (SELinux port label; port in use not measured); TP-21 |
| D-1 | LOW | §3.2 rules (class `validator`), §10 "Validator class" |
| D-2 | MEDIUM (to P6 audit) | §7.5 "Client hardening" and "Secrets"; TP-34, TP-35 |
| D-3 | LOW | §7.5 "Why not a built-in like `postgresql_role`" |
| E-1 | LOW | §7.6 "Where the lint lives", P7a/P7b in §11 |
| E-2 | LOW | §2.1 (`restored` = changed, `restore_unknown`), §8.4 `restore_on_reload_failure` |
| L-2 (re-check) | LOW | §2 backup row corrected (pre-image in controller memory, §6.3 step 7), in the P1 change |

## 15. Implementation status

### 15.1 P1 (2026-12-03, branch `work/v1.18.0`, not released)

Implemented as specified in §2, §2.1, §3.1–§3.4 and §6.1.1, with these
P1 scopes (each is the narrower, fail-closed reading; the full feature is
a later phase):

| Item | P1 | Where |
|---|---|---|
| Format 2, `requires_core` (E-1), unknown keys refused | yes; Core provides `describe@1`, `expand@1`, `facet@1`, `fields@1`, `os_profile@1`; `describe@1` and `fields@1` always declared (R1); unknown name or newer version → `plugin_refused`, exit 2 | `src/plugin/v2.rs` |
| Registry data (E-5) | resolved only against the data registry compiled into Sinter (file + SHA-256); kind `os_profiles` only | `src/plugin/v2.rs`, `src/plugin/osprofile.rs` |
| First-party only (OD-P1, OD-P3) | a format-2 plugin must also be listed in the first-party format-2 registry; both release registries are **empty** (no product measured) | `src/plugin/v2.rs` |
| Field kinds (§2), pure check (E-3), `secret` (E-4) | `name`, `int`, `bool`, `size`, `path_under`, `list`, `secret`, `optional` + `default`, `doc` EN/JA; `path_under` must be below the root of **every** supported profile (per-host selection is P2) | `src/plugin/fields.rs` |
| OS profiles (§2), lookup by facts (E-2), per-resource error (E-6) | family + required `os_id` allow list (os-release `ID`, exact; no `ID` matches nothing) + major version range + arch; overlap refused; no match → `os_unsupported` at the resource, nothing observed (also not by prefetch); audit error; expansion types need profiles and an unresolvable origin fails closed (R1) | `src/plugin/osprofile.rs`, `src/engine.rs`, `src/audit.rs` |
| Facet types in format 2 | format-1 rules reused unchanged (C1 included); format-1 field kinds only | `src/plugin/verify.rs` `verify_type` |
| Expansion + origin record (§6.1, §6.1.1, C-3) | parts `package` / `service` only; values literal or `{field}`; `{os.*}` references, embedded braces and `{{ }}` refused (P2 adds OS-profile substitution with the publication pipeline); ids `<id>/<part>`, inheritance of `when`/`depends_on`/`notify`/`sensitive`, `depends_on` rewrite, collision refusal (units after `.service` completion), one id namespace for resources, plugin resources and parts (R1) | `src/plugin/expand.rs`, `src/model.rs` |
| Origin key not writable | the document parser refuses `plugin_origin` at resource level and in `with`, every type (also MCP) | `src/document.rs` |
| Boundaries (§6.1.1 table) | operate `refusals` and `class_of` (request, approver, runner claim share them); approval digest `desired.plugin_origin`; MCP model-level check; provenance note on every result | `src/operate/policy.rs`, `src/operate/plan.rs`, `src/mcp.rs`, `src/engine.rs`, `src/audit.rs` |
| Reason codes (§2.1) | closed set; P1 emits `plugin_refused`, `schema_refused`, `os_unsupported`; format-1 messages unchanged (R1: also for an unsupported format and invalid TOML) | `src/plugin/reason.rs` |
| `describe` (§3.4) | embedded first-party data only (no `--plugin-root` in P1); text EN labels, `--lang en|ja` for plugin docs, JSON both | `src/plugin/describe.rs`, `src/main.rs` |
| `list` (§2) | `plugin_format` and `types` added to the JSON of embedded plugins | `src/plugin/manage.rs` |

Not in P1: the `plugin` component of the approval digest (§8.4, designed,
not enabled), `sinter plugin verify` reporting of format-2 specifics,
`describe --plugin-root`, generated Skills (P8), registration of
`plugins/registry/**` in `release/acceptance-impact.toml` (V117-L20; the
file is outside this change's scope and is left to the lead).

### 15.2 P1 provisional constraints

The independent audit of P1 (`AUDIT-P1.md` §5) found the four P1 scopes
below safe (fail-closed) and correct for P1. They are **provisional
constraints of P1**, not the design's final form; each is lifted by a
later phase with its own design and audit, never by widening P1 code in
place.

| # | P1 constraint | Why in P1 | How it is lifted |
|---|---|---|---|
| 1 | Expansion parts are built-in `package` (`name`, `state`) and `service` (`name`, `state`, `enabled`) only; a part value is a literal or exactly `{field}`; `{os.*}` references and embedded braces are refused | the only parts whose built-in rules are complete without the publication pipeline | P2 adds OS-profile substitution and further part types under a **new capability version `expand@2`**. `expand@1` keeps exactly the P1 meaning, so a P1 Sinter refuses a plugin that needs more with `requires_core` (E-1), not with an unrelated "not a field of the type" message |
| 2 | The values of a plugin resource of an expansion type must be literals; `{{ }}` is refused (`schema_refused`) | expansion runs at load, so collision detection, the origin record and the approval digest need static values | **Conflicts with §9** (consuming `{{ outputs.<recipe>.<id>.<field> }}` from KVM/AWS resources). Lifting it needs a decision on when expansion runs (load or after evaluation) and a redesign of collision detection and the approval digest; reported to the Owner, decided with the outputs interface |
| 3 | A part that manages the same package or unit (after `.service` completion) as another resource of the recipe is refused; ids of resources, plugin resources and parts are one namespace | no silent co-management; a `depends_on` resolves to exactly one thing | stays for parts; a recipe that must also manage the plugin's package itself (for example to pin a version) needs a designed option in a later phase |
| 4 | `path_under` must be strictly below the named root of **every** OS profile the type supports | no per-host selection before P2 | P2 selects the root of the profile chosen for the host; the check moves from load (exit 2) to the resource (`path_refused`, exit 5), as §2.1 already allows |

### 15.3 P1 independent audit and remediation (R1)

Audit: `audit-artifacts/v1.18.0-impl/independent-audit/AUDIT-P1.md`
(CONDITIONAL GO; BLOCKER 0, HIGH 0, MEDIUM 2, LOW 6). Remediated on
`work/v1.18.0` after `00331bb`:

| Finding | Remediation | Tests |
|---|---|---|
| M-1 (condition C-1) id of a recipe resource equal to a plugin resource id accepted; `depends_on` silently retargeted | one namespace: a plugin resource id (and loop instance ids) may not equal any other resource, loop, part or handler id; checked when the plugin resource is expanded and again on the complete recipe (includes loaded) before `depends_on` is rewritten | `a_plugin_resource_id_is_in_one_namespace_with_every_other_id` (audit PROBE05 reproduction, before/after order, loop, empty loop, instance id, handler, include) |
| M-2 OS profiles matched by family and major version only | profiles require `os_id` (os-release `ID` allow list, exact); facts keep the `ID` from the same os-release read; no `ID` or an unlisted `ID` matches nothing; overlap needs a shared `ID` | `os_profile_selection_is_a_pure_lookup_by_facts` (no ID, Fedora, Amazon, CentOS Stream, case), `an_os_profile_matches_only_the_distributions_it_lists` (Debian vs Ubuntu), `a_distribution_the_family_admits_but_the_profile_does_not_list_is_unsupported` (engine, from os-release), profile verification negatives |
| L-1 `nginx` vs `nginx.service` | units compared after `.service` completion | `a_unit_name_without_suffix_collides_with_the_same_unit` |
| L-2 `fields@1`, `describe@1` optional | always required in format 2 | `format2_plugins_declare_fields_and_describe` |
| L-3 unresolvable origin or no profiles = no OS restriction | expansion types require an os_profiles file; an origin whose OS support cannot be resolved fails `os_unsupported` | `an_expansion_type_without_os_profiles_is_refused`, `an_origin_whose_os_support_cannot_be_resolved_is_refused` |
| L-4 format-1 messages changed for unsupported format / invalid TOML | only `format = 2` takes the format-2 path; everything else keeps the format-1 path and message | `unsupported_plugin_formats_are_refused` |
| L-5 list/describe/example checks not wired to the format-2 registry | open, P2-or-later LOW: the release registry is empty, so nothing is unlisted or unchecked today; wire `list`, `describe` and an example-validation test to one embedded list **before the first format-2 registration** (P3), together with that registration | — |
| L-6 `describe` labels English | open, record only: matches the CLI's English labels; Japanese text comes with the generated Skills (P8) | — |

### 15.4 P2 (2026-12-04, branch `work/v1.18.0-p2`, not released)

Implemented as specified in §6.3–§6.8 and the P2 row of §11 (DESIGN
§38.18), with the Owner rulings of the P2 task: the P1 trust boundary is
not relaxed, `{{ }}` stays refused inside plugin definitions, no product
plugin is added. Self-review only; an independent audit is still required.

| Item | P2 | Where |
|---|---|---|
| Staged tree, OD-P11 | `fsvtree.sh` `make`/`put`/`discard` (constant, SHA-256 pinned, logged by digest, every value an argument, never renames to a live name, never publishes, never follows a symlink, never reads a file; depth ≤ 4; tree identity owner + random group G as root + `device:inode`; discard by descriptor) | `src/fsvtree.sh`, `src/fsvtree.rs`, `TargetFs::vtree_*` |
| Pipeline steps 0–9 (§6.3) | leftovers and placement first; held-descriptor observation; unchanged = nothing written; staging with the preserved attribute set; staged tree + validator; re-check; pre-images in controller memory only; publish order included-first; byte/metadata/label verification before any handler | `src/plugin/publish.rs`, `src/plugin/publish_fs.rs` |
| Include scanner + §6.8 rules | block/line families, relative base, glob/file/directory forms; placement refused when any live or candidate include could read a staging place; single managed include in an expected context; argument-exact rewrite | `src/plugin/include.rs` |
| Validator class and channel | class `validator`, `{staged_root_conf}` exactly once, no slots, exit `ok` only, lint; enabled by the optional trust list `attested_validator`; own channel under the mutation permit; never observe/precheck/handler | `src/plugin/verify.rs`, `src/plugin/format.rs`, `src/plugin/exec.rs` (`ValidatorCall`), `TargetFs::plugin_validate` |
| Label check (§6.5) | replaced file keeps the full pre-image label; new file has the policy default type (`matchpathcon -n`); mismatch fails before handlers; undecidable = NOT VERIFIED note; no advice to disable SELinux | `src/plugin/publish.rs` `check_label` |
| Effect probe framework (OD-P5) | `worker_generation` decision + runner (before, handler, 1 s polls to deadline + drain) over fixed read-only `ps`/`tail -c +<offset>`/`matchpathcon` argv | `src/plugin/probe.rs`, `TargetFs::probe_observe` |
| Reason codes (§2.1) | P2 codes produced by the pipeline and the probe; `describe` keeps `emitted` for the three P1 codes only, because no resource reaches the pipeline before P3 | `src/plugin/reason.rs` (unchanged) |
| Expansion provenance (§6.1.1) | unchanged from P1 (every boundary already refuses origin records); P2 adds no new expansion path | — |

Deferred, with reasons (none relaxes a refusal):

| # | Item | Why not in P2 | Phase |
|---|---|---|---|
| D-1 | `expand@2` OS-profile substitution (`{os.*}`) — P1 constraint 1 | needs host-time substitution in the loader/engine with collision checks over substituted names; no P2 consumer exists (no product plugin), so it could only be tested against invented data; `expand@1` and the provided capabilities stay unchanged, so a plugin that needs `expand@2` is refused by `requires_core` | P3, with the Nginx profile |
| D-2 | per-host `path_under` roots — P1 constraint 4 | same consumer argument; the load-time check over every profile stays (fail-closed) | P3 |
| D-3 | recipe → pipeline wiring (renderer, plan display of staged trees, handler → probe integration in the engine) | the renderer is P3; the pipeline and probe runner are complete and tested against scripted targets | P3 |
| D-4 | `plugin` component of the approval digest (§8.4) | designed, not enabled; the tunnel and MCP refuse every plugin operation | v2.0 decision |
| D-5 | L-5 (list/describe/example wiring to the format-2 registry) | not needed: the registry is still empty | P3 with the first registration |

NOT VERIFIED: real hosts (no VM, no GCE in this phase): `fsvtree.sh` as
root with a real random group, SELinux labels on EL, `matchpathcon`, a
real validator and a real reload with the probe.

Independent audit P2 (2026-12-05): CONDITIONAL GO, BLOCKER 0, HIGH 0,
MEDIUM 3, LOW 7. Remediated in P2 (Owner rule: no open MEDIUM before the
next step):

| Finding | Handling |
|---|---|
| M-1 escaped quotes hid an include | the block tokenizer follows the Nginx backslash rules; a token it cannot classify is refused (`path_refused`), never "no include"; the audit's input is a regression test |
| M-2 Apache pattern matching the staging dir | with `literal_may_be_directory` (recursive reading), a pattern matching the staging directory or an ancestor reaches it; real httpd behaviour NOT VERIFIED |
| M-3 shifting / truncated log window | `tail -c +<size+1>` to the end; size and identity checked before and after the read; rotated, truncated, over 64 KiB, failed or short reads leave criterion 4 undecided, which turns a would-be success into `reload_unknown` (§6.7 item 4) |
| L-1 mirror matched dot files | mirror uses the products' dot-file rule; placement keeps the stricter match |
| L-2 `run` trusts its include inputs | documented precondition; the P3 wiring derives and checks them in one place and tests it end to end |
| L-3 tree left after success only noted | listed in leftovers (also an empty staging directory left after publication) |
| L-4…L-8 | recorded for P3 (see the P2 implementation report) |

### 15.5 P3 (2026-12-05, branch `work/v1.18.0-p3`, not released)

Implemented as in §7.2 and the P3 row of §11 (DESIGN §38.19). Self-review
only; an independent audit is still required.

| Item | P3 | Where |
|---|---|---|
| D-1 `expand@2` | `{os.packages.*}`/`{os.units.*}` part values, substituted after facts in `Engine::connect`; collisions over every profile entry | `src/plugin/v2.rs`, `src/plugin/expand.rs`, `src/engine.rs`, `src/model.rs` |
| D-2 per-host `path_under` | load: under some supported profile's root; run: under the selected profile's root (`path_refused`) | `src/plugin/fields.rs`, `src/plugin/v2.rs` |
| D-3 recipe → pipeline wiring | `[type.config]` (`publish@1`), renderer `nginx.server` (`render.nginx@1`), plan/apply/audit of config types, include facts derived in one place (L-2), handler → `worker_generation` | `src/plugin/config_run.rs`, `src/plugin/nginx.rs`, `src/plugin/run.rs`, `src/audit.rs` |
| D-5 / P1 L-5 | `list` shows format 2 and type names; `describe` reads embedded format-2 files; example-validation test covers the registered plugin; `install` refuses format 2 | `src/plugin/manage.rs`, `src/plugin/describe.rs`, `src/plugin/install.rs` |
| Hard links (coordinator note) | a managed file with nlink > 1 is refused in the view and in pipeline step 1 (the shared-directory reader already refuses it) | `src/plugin/config_run.rs`, `src/plugin/publish.rs` |
| F-C1 / H-1 | failed/ineffective reload after publication = failure with the divergence text; read-only load check (file mtime vs oldest worker start, target clock) makes later plan/apply/audit report `reload pending`; apply re-validates without writing and reloads; undecidable = not loaded | `src/plugin/probe.rs` (`load_state`, `date -u +%s`), `src/plugin/config_run.rs`, `src/plugin/publish.rs` (`revalidate`) |
| Registration (OD-P10) | nginx 0.1.0, profile `el10` = Rocky Linux 10 aarch64 only | `plugins/first-party/`, `src/plugin/mod.rs`, `src/plugin/v2.rs`, `src/plugin/bundle.rs` |
| Reason codes | every code except the SQL codes is emitted; `restore_impossible` and `restore_failed` added (OD-P4) | `src/plugin/reason.rs` |
| OD-P4 restore base | §6.3 step 11, §6.9: merged per failed handler notification, validated, re-checked, verified, one more reload + probe; partial publication restored at once | `src/plugin/publish.rs` (`RestorePlan`, `restore`), `src/plugin/run.rs`, `src/plugin/config_run.rs` |
| OD-C9 detection | load check (§6.9 table); audit drift `runtime` also when no master runs | `src/plugin/probe.rs`, `src/plugin/config_run.rs` |
| §6.7 criterion 3 rounding (real-host finding) | "started after the reload" is decided with whole-second values rounded down: a new process id whose `etimes` is not larger than the time since the handler, that time read after the listing returned. The P2 strict "shorter than" reported real reloads in the same rounded second as `reload_not_effective` at every poll | `src/plugin/probe.rs` |
| §6.7 criterion 4 scope (real-host finding) | When the new error-log bytes hold the master's `reconfiguring` notice (the whole message), only the `[emerg]`/`[alert]` lines after the last one count. nginx retries `bind()` 5 times 500 ms apart and keeps writing `[emerg]` lines after the first probe decided; the OD-P4 restore reload was reported `reload_not_effective` from those late lines although its new generation ran. Without the notice an `[emerg]`/`[alert]` line keeps the poll pending until the last poll, then decides `reload_not_effective` (it may be an earlier reconfiguration's late retry: AUDIT-P3 L-1); never success before; the criterion never decides success alone | `src/plugin/probe.rs` |
| AUDIT-P3 remediation | M-1: second reload only after `restored`; M-2: restore without reload when the handler never reloads (none when the same plugin reloaded); M-3: no running master → `not_performed`; L-1: notice-less `[emerg]` pending until the last poll; L-3: redacted `Debug`; L-4: reload-pending publication keeps its restore plan; L-2 / L-5 recorded as limits (§6.9) | `src/plugin/run.rs`, `src/engine.rs`, `src/plugin/config_run.rs`, `src/plugin/probe.rs`, `src/plugin/publish.rs` |
| RECHECK-P3 remediation | R-M1: restore plans only under the type's probe handler; no restore without a reload after any service, command, other-plugin or other-operation handler ran in the run (divergence reported). R-L1 (`changed` row of a reverted resource) recorded for P4 | `src/plugin/config_run.rs`, `src/plugin/run.rs` |
| RECHECK2-P3 remediation | R2-M1: the restore without a reload is fail closed: allowed only when every step dispatched after the first publication (resources) and every handler that ran is on the allow-list of step 11; otherwise divergence | `src/plugin/run.rs` (`steps_not_known_safe`), `src/engine.rs` (`dispatched`) |

Owner decisions: OD-P4 and OD-C9 approved 2026-12-05 and implemented
(§6.9). Recorded, not implemented: install support for format-2 plugins
with `attested_validator` (P3 refuses and documents the manual steps).

### 15.6 P4 (2026-12-05, branch `work/v1.18.0-p4`, not released)

Implemented as in §7.3.1 (DESIGN §38.20). Self-review only; an independent
audit is still required.

| Item | P4 | Where |
|---|---|---|
| Apache 0.1.0 | `apache.install`, `apache.vhost`, profile `el10` (Rocky Linux 10 aarch64); catalog `check` (`httpd -t -f`), `reload` (graceful) | `plugins/first-party/`, `src/plugin/mod.rs`, `src/plugin/v2.rs`, `src/plugin/bundle.rs` |
| Renderer | `render.apache@1`, `apache.vhost`; never `Listen`/`Include`/`LoadModule`/`ServerRoot`/`PidFile` | `src/plugin/apache.rs` |
| RECHECK-P2 R-L1 (includes) | `server_root` in `[type.config]` and the profile; relative includes against it, read in place (`relative_in_tree`); main-file `ServerRoot`/`PidFile` must match the profile; main file may be below the root | `src/plugin/include.rs` (`check_server_root`, `line_values`), `src/plugin/apache.rs` (`check_main`), `src/plugin/config_run.rs`, `src/plugin/v2.rs` |
| Probe `child_generation` | named master (`ps ... comm=`), Apache log dialect, 3 s settle for `emerg`/`alert`, pidfile-mtime load criterion, stale pidfile = not running | `src/plugin/probe.rs`, `src/plugin/publish_fs.rs` |
| Restore classes (Owner §5.2) | `restore_class=` reload, needs_start, impossible, failed, unknown on the handler; `no_reload`/`no_reload_blocked` in the resource reason; needs_start = files back, service stopped, never effective, not started | `src/plugin/run.rs` (`restore_class`, `restore_after_reload`) |
| RECHECK-P3 R-L1 (output) | resource reason prefixes `reverted: `, `reverted on disk: `, `reverted without a reload: `, `not reverted: ` applied after the handler phase; JSON keys, enums, statuses and exit codes unchanged | `src/plugin/run.rs` (`resource_mark`), `src/engine.rs` (`restore_marks`) |
| RECHECK3-P3 R3-L1 | the restore without a reload states what Sinter observes (its own run) and that a reload or restart by someone else in between is outside it; recommendation 1 (a load check before the restore) not implemented (LOW) | `src/plugin/run.rs` |

Measured on the real host (Rocky Linux 10.2 aarch64, httpd 2.4.63, SELinux
enforcing; implementer evidence `audit-artifacts/v1.18.0-impl/p4/`): first
publication and change effective; idempotent apply; plan/audit without side
effects (loaded, change, reload pending); unmanaged syntax error and a
relative include against `ServerRoot` (`validation_failed`); `ServerRoot`
moved away refused; WA-10 with a busy port and with a port outside
`http_port_t` (`reload_failed`, `restore_class=needs_start`, unit stays
failed until the operator starts it); a third-party edit before and after the
reload (`publish_failed`/`restore_impossible`, edit kept); an old child kept
past the drain window (`reload_not_effective`, `restored`, second graceful
restart effective); later file / command / validated-file resource failures
(M-2, R2-M1, R3-L2); the controller killed after publication (reload pending,
re-validating apply); a stopped service (M-3, `needs_start`).

Owner decisions open: a start operation for `needs_start` (the §7.3 row);
Debian/Ubuntu registration; `Redirect`/`ProxyPass`.

AUDIT-P4 remediation (CONDITIONAL GO): M-1 the restore without a reload
reports a refused restore as `restore_class=impossible` (was `failed`); L-1
the master is read after every restore class (no second reload unless every
file is back) and the provenance names `service_after_restore=`; L-2 the
start advice says the cause must be fixed first; L-3 a mixed nginx + apache
product test of the no-reload allow-list; L-4 `OPTIONS` of
`/etc/sysconfig/httpd` documented as a limitation (refusing a non-empty value
would be a new check: Owner decision); L-5 the docs no longer say reason
values are unchanged. Where: `src/plugin/run.rs`, `src/plugin/apache_tests.rs`,
the guides.

RECHECK-P4 (GO) N-1: when the reload after a restore is not confirmed, the
master is read again (read-only), so `service_after_restore` reflects the
state after that reload; RI-1: a test of the third-party-change variant of
the restore without a reload (`impossible`).

### 15.7 P4-R1 (2026-12-05, branch `work/v1.18.0-p4r1`, not released)

Implemented as in §7.3.2 and `apache-p4r1.md` (DESIGN §38.20). Self-review
only; an independent audit is still required.

| Item | P4-R1 | Where |
|---|---|---|
| Apache 0.2.0 | profiles `el9`, `el10`, `el10a`, `ubuntu2404`, `ubuntu2604`; catalog variants `check`/`check_apache2`, `reload`/`reload_apache2`, `start`/`start_apache2` | `plugins/first-party/`, `src/plugin/osprofile.rs`, `src/plugin/v2.rs`, `src/plugin/bundle.rs` |
| OD-A1 safe start | `safe_start`, `restore_class=started`, `safe_start=attempted/confirmed`, unmet condition named | `src/plugin/run.rs` |
| OD-A3 typed inputs | `redirect`, `proxy`, `listen`, `enabled`; port and module prechecks (plan and apply only) | `src/plugin/apache.rs`, `src/plugin/config_run.rs` |
| OD-A4 runtime checks | static unit, sysconfig, envvars and pidfile checks | `src/plugin/apache_runtime.rs` |
| Ubuntu layout | `sites-enabled`, link mirror (`link_source`), `Define` prelude, `/var/run` and `apachectl` link checks | `src/plugin/apache.rs`, `src/plugin/publish.rs`, `src/plugin/config_run.rs`, `src/plugin/v2.rs` |

Real-host findings fixed during P4-R1: `systemctl show` leaves out
`EnvironmentFiles` when it is empty (every target was refused; such
properties now read as empty, state properties must be present); audit ran
the publication prechecks (a busy port turned drift into an audit error);
the resource reason after a failed one-time start said that Sinter did not
start the service. Implementer evidence: `audit-artifacts/v1.18.0-impl/p4r1/`.

AUDIT-P4R1 remediation (CONDITIONAL GO, MEDIUM 2): the systemd manager
environment is read (`systemctl show-environment`, a sensitive read-only
probe) and a variable the service would read refuses (M-1); the condition-5
read before the one start runs every OD-A4 check again (M-2); the state
"running before the apply" is refused when an earlier acting resource of
the run may have touched the service (L-1); the Ubuntu profiles match the
measured `VERSION_ID` only (generic profile key `version_id`, L-4); an
unreadable error log after the start is recorded (L-3). Tests added for
the auditor's four surviving mutants (L-2).
