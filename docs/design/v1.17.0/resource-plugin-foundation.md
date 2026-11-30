# v1.17.0 design: Resource Plugin foundation and the four proof plugins

Status: DESIGN, 2026-11-30. Extends DESIGN §38 (plugin contract), §44,
§50 (`file_merge`), §66 (foundation idea, register §15). Nothing implemented.
Evidence: `audit-artifacts/v1.17.0-design-2026-11-30/research/C-architecture.md` §3.

## 1. Why the current plugin contract cannot express Samba/Apache/Nginx/MariaDB

The contract (§38) was designed for command-style products (firewalld): a
compiled-in catalog of fixed programs with tiny typed operands, observation
as closed states, no file content, no stdin, no secrets. Fourteen concrete
blockers were found (C-architecture §3.3); the important ones:

1. Plugins cannot read or write configuration files at all (no file channel;
   `cat`/`cp`/`sed`/`tee` are forbidden programs by design).
2. Observation returns a closed state, not data; no value comparison.
3. Operands ≤64 bytes of five token classes: no paths, names with `:`/`*`,
   integers, lists.
4. No section-aware INI, no block/directive editor, no include awareness.
5. No configtest of a staged candidate before publication; reload cannot
   depend on validation.
6. No SQL channel (only the native `postgresql_role` does SQL safely).
7. No secret channel (argv only).
8. No per-OS paths/units/packages in catalogs.
9. Third-party catalogs refused → every product needs a Sinter release.

Making the command channel more powerful (e.g. allowing `sh -c`) is
rejected: it would turn plugins into arbitrary root execution, which §38,
ADR 0003 T2 and the Owner's instruction forbid.

## 2. Decision: put generic, typed capabilities in Core; keep plugins as data

The foundation adds a small number of **Core capabilities**, each written once
in Rust with its own tests, that plugins compose declaratively. A plugin
remains data (TOML, verified, trusted by the Owner) and never supplies code.

| Core capability | What it does | Reuses |
|---|---|---|
| `config.ini` editor | section-aware INI (Samba `[global]`, `[share]`; MariaDB `[mysqld]`), repeated-key policy per schema, preserves unmanaged lines/comments/order, quoting rules per dialect | `src/inifile.rs` generalised (today closed to `dnf_repository`) |
| `config.directive` editor | line-based `directive args…` files with repeated directives and include lines (Squid, Postfix-style, Samba includes) | `file_merge key_value` semantics, extended |
| `config.block` editor | hierarchical blocks: Apache `<Tag arg>…</Tag>` and Nginx `name args { … }` dialects; addresses a block by path (`VirtualHost *:443 / ServerName=example`), edits directives inside, preserves everything unmanaged byte-for-byte | new parser/serializer pair per dialect, fuzz-tested round-trip |
| managed-file publication | all editors write through the existing `file` staging → **validate hook** → atomic publish → backup path (`partial_observe`/`partial_publish`, resources.rs:440/530) | existing `file` engine |
| validate hook | a catalog op of new role `validator` receives the **staged candidate path** through a new Core-generated slot class `staged_path` (never user-supplied) and runs e.g. `testparm -s {staged}`, `apache2 -t -f {staged}` / `httpd -t -f {staged}`, `nginx -t -c {staged}`; publish only on its success exit; failure leaves the live file untouched | catalog op model |
| include-aware read | editors resolve `include`/`Include`/`conf.d/*.conf` read-only **only inside the declared roots** (an include outside them is reported, never read) to report which file defines a directive; Sinter edits only files the recipe names; editing a directive defined in another file is refused with a pointer | new |
| typed SQL channel (MySQL/MariaDB dialect) | fixed statement templates (`CREATE DATABASE`, `CREATE USER`, `ALTER USER … IDENTIFIED VIA`, `GRANT … ON db.* TO`, `REVOKE`), identifier and literal escaping in Rust, values from typed fields, secrets via stdin from age, connection through unix socket as the DB admin account via `setpriv`, server-side statement logging checked before changes (like `postgresql_role`) | `src/pgrole.rs` pattern |
| OS profiles in catalogs | `[os.<family>]` tables: package names, service units, config paths, validator programs per OS family/version, selected by facts | facts module |
| semantic slot types | `staged_path`, `staged_root_conf`, `unit`, `path_under(root_id)`, `name`, `int(range)`, `enum` (Core code, §2.1) | verify.rs |
| reload/restart handlers bound to validation | handler ops run only if the validator passed for the last change of that file in this run | §44.2 handler model |

Plugin format 2 (`format = 2`): types declare `config` facets that map fields
to editor operations, e.g. `samba.share` → editor `config.ini`, file
`os.paths.smb_conf`, section `{name}`, keys `path`, `read only`, `valid
users`… Format 1 plugins keep working unchanged.

### 2.1 Execution boundary for first- and third-party plugins (Owner decision A-03)

Directory restrictions (`/usr/bin`, `/usr/sbin`) and deny-lists are **not**
the safety argument. Safety comes from an allow-list by construction: a
plugin can only cause the commands that Core-defined, typed operation
templates can produce.

1. **Program registry (data, curated, versioned)**: every program a plugin
   may run is registered as a *program profile*: program id
   (`testparm`, `nginx`, `squid`, `systemctl`, `mariadb-sql`,
   …), absolute path per OS profile, and a closed set of **operation
   templates**, each an exact argv with typed slots, e.g.
   `testparm.check = ["-s", {staged_path}]`,
   `nginx.check = ["-t", "-q", "-c", {staged_root_conf}]`,
   `squid.check = ["-k", "parse", "-f", {staged_path}]`,
   `systemctl.reload = ["reload", "--", {unit}]`. Nothing outside a template
   can be produced: no extra options, no option reordering, no free text.
2. **Semantic slot types (Core code, not data)**: `staged_path` and
   `staged_root_conf` (generated by Core for the staged candidate; a plugin
   cannot supply a path value), `unit` (must match the plugin's declared
   service units for the OS profile, `^[a-zA-Z0-9@._-]+\.service$`),
   `path_under(root_id)` (canonicalised, no `..`, no symlink component, inside
   a root the plugin declares *and* that Core's per-OS root table allows,
   e.g. `/etc/samba`, `/etc/httpd`, `/etc/nginx`, `/etc/squid`), `name`
   (printable, ≤128, no leading `-`), `int(range)`, `enum`. Every value is
   passed as its own argv element (no shell, no expansion, no command
   substitution; execution stays `env -i` + direct exec as today).
3. **Class checks on profiles**: Core refuses to register a profile whose
   program is an interpreter, shell, editor, pager, privilege or transfer
   tool, or a program known to execute sub-commands (`sh`, `bash`, `python*`,
   `perl`, `ruby`, `env`, `xargs`, `find`, `awk`, `sed`, `vi`, `less`,
   `sudo`, `su`, `curl`, `wget`, `tar`, `rsync`, `ssh`, …) — this list is a
   *second* line of defence behind the template allow-list, not the primary
   one. Templates whose program options can read or write arbitrary files or
   execute code (e.g. `nginx -g`, `apachectl -k` with `-C/-c` directives,
   `squid -f` outside the staged path, `systemctl` verbs other than
   `reload/restart/is-active/show` with a declared unit) are rejected by the
   profile verifier.
4. **No file I/O by plugins**: plugins never read or write files through
   programs; all configuration content goes through Core editors on files the
   plugin declares (`path_under` roots), with staging, validation, atomic
   publish and backup. Read access for observation uses the same Core
   readers.
5. **Capabilities per plugin**: a plugin declares the capabilities it needs
   (`config.ini:/etc/samba/smb.conf`, `validator:testparm.check`,
   `handler:systemctl.reload[smb]`, `sql.mysql:database|user|grant`,
   `secret:mariadb.user.password`); the Owner's trust entry lists exactly the
   granted capabilities; anything not granted is refused before contact.
6. **Role separation**: `validator` templates (observe class, run against the
   staged candidate, cannot reload), `observe` templates (read-only state),
   `handler` templates (reload/restart, run only after a successful validator
   for that file in the same run), `mutate` templates (rare; Owner opt-in per
   op as today, C1).
7. **Secrets**: plugins never see secret values. A secret field is bound to a
   Core channel: the typed SQL channel (`ALTER USER … IDENTIFIED BY` composed
   by Core with the value on stdin) or a profile template that declares
   `stdin: secret(<field>)` for a program known to read a password from
   stdin; values never appear in argv, logs, plans or records.
8. **Typed SQL**: MariaDB state only through Core statement templates;
   identifiers validated and quoted by Core; no raw SQL field exists.
9. **No external scripts**: profiles cannot reference scripts, relative
   paths, or files outside system program directories; plugins contain no
   executable content; the registry refuses profiles whose path is writable
   by non-root on the target (checked at run time with the trusted-parent
   walk).

### 2.2 Configuration content boundary (audit R2 H-1)

Closing argv is not enough: the validator (root on the target) and the
reloaded daemon interpret the configuration Core writes. Several directives in
every proof product are `command`-equivalent (load code, spawn processes, open
arbitrary paths). Rules:

1. **Closed directive schemas.** Every editable directive/key is listed in a
   per-dialect directive schema with a typed value. Schemas are **data** in
   the first-party registry (embedded, digest-pinned, verified by Core), so a
   fifth product needs no `src/` change; the value types and the exec-capable
   classification rules are Core code: the exec-capable classification of each dialect is first-party,
   digest-pinned registry data (not `src/` code), and Core refuses any dialect
   that has no first-party exec-class list (fail closed for unknown
   dialects); third-party schemas may only **narrow** a first-party schema,
   never add directives. Values are typed (`path_under(root_id)`, `int(range)`, `enum`, `name`,
   `size`, `bool`). Unknown directives are refused; plugins cannot extend the
   schema. There are no free-form `apache.directive`, `nginx.directive`,
   `samba.global` or `mariadb.server` keys: those types accept only schema
   entries.
2. **Exec-capable class.** The schema marks every directive that loads code,
   spawns a process, or opens a path not confined to a declared root, e.g.
   Apache `LoadModule`, `LoadFile`, piped `ErrorLog`/`CustomLog "|…"`,
   `RewriteMap prg:`, CGI/`ScriptAlias`; Nginx `load_module`, `perl_*`,
   `error_log`/`access_log` paths; Samba `root preexec`, `preexec`,
   `postexec`, `*script`, `*command`, and `include` pointing outside the
   declared roots (an `include` inside the roots follows rule 4); MariaDB `init_file`,
   `plugin_load*`, `general_log_file`, `slow_query_log_file`, `!include*`;
   Squid `*_program`, `auth_param … program`, `external_acl_type`, quoted file
   parameters. These are treated like a `command` resource: **refused for
   third-party plugins and for every tunnel request**; first-party plugins may
   offer them only as dedicated typed fields with fixed value domains (e.g.
   `LoadModule` only for a module file of the OS package's module directory;
   log paths only under the product's log root), and only with an explicit
   high-risk Owner capability `exec-directive`.
3. **Share/DB/web semantics that grant access** (Samba `path = /` with
   `force user = root`, writable; MariaDB grants on `*.*` or to users not owned
   by the recipe; web server publication paths — Apache `DocumentRoot`,
   `Alias`, `<Directory>` options such as `Options Indexes`/`FollowSymLinks`,
   Nginx `root`, `alias`, `autoindex` — which must stay under declared
   document roots) are high-risk class with their own lint (path must be under
   declared share roots; `force user` must not be root; global grants refused
   for third-party plugins and the tunnel).
4. **Includes.** Editors write include directives only to targets inside the
   declared roots. The staged tree for validation is built from Core's own
   list of managed files plus unmanaged files read inside the declared roots;
   includes are **never followed** to build it; a live include pointing
   outside the roots makes the validation refuse (no read, no copy).
5. **Validators name the real binary**, never a wrapper script: e.g. Debian
   `apache2 -t -f <staged root>` with the environment variables that
   `apache2ctl` would source set by Core from data (`APACHE_RUN_USER`, …),
   EL `httpd -t -f`, `nginx -t -c`, `testparm -s`, `squid -k parse -f`. The
   runner checks at run time that the program is an ELF executable (not
   `#!`). Files that wrappers source (`/etc/apache2/envvars`,
   `/etc/sysconfig/httpd`, `/etc/default/*`) are excluded from every editable
   root.
6. **Validator output** is captured, size-limited and redacted; only the exit
   status and a Core-generated summary reach plan/run/MCP output; raw stderr is
   kept only in the controller's full view.
7. **Mode.** Validators and handlers never run in `Mode::Plan`, `audit` or
   `sinter mcp`; plan reports "validated at apply". A boundary test with the
   fake executor proves it.
8. **Units.** Units a plugin may reload must be in Core's per-OS unit list for
   that product; connection-risk and controller units (`sshd`,
   `NetworkManager`, `systemd-networkd`, `sinter-runner`, …) are never
   allowed for plugins.
9. `path_under` is resolved on the target at operation time with the existing
   trusted-parent fd walk, not only canonicalised on the controller.
10. Third-party program profiles are an **Owner attestation** (Sinter cannot
    verify what a new program's options do) and are refused through the
    tunnel.

Phase 3 done condition includes negative tests for each rule above (exec
directives, includes outside roots, wrapper-sourced files, `#!` validator,
validator in plan/MCP, unit outside the list), and the Squid criterion
includes them for Squid's `*_program` directives.

Who can add profiles:

- First-party profiles ship with Sinter as data (`plugins/registry/*.toml`,
  embedded and digest-pinned). Adding Squid's `squid.check`/`systemctl.reload`
  profiles is a **data** change (registry + catalog + plugin + fixtures), so
  the "no Rust change for a fifth product" criterion is measured as: no
  change under `src/`.
- Third-party plugins may reference registered profiles only. A third-party
  *profile* (new program) is allowed only as an Owner-attested local registry
  entry, verified by the same verifier (templates + semantic types + class
  check), shown in full at `sinter plugin install`, recorded in the trust file
  with its digest. It can never add a slot type or a channel.
- Plugin versions: `id` + semver; plugins pin `requires_core` capabilities
  (`config.ini@1`, `sql.mysql@1`, registry format) and are refused before
  contact when missing.

Test foundation: `sinter plugin test <plugin> --fixtures <dir>` runs the
plugin's types against Sinter's fake target with recorded command outputs and
golden config files (round-trip, idempotency, unmanaged-content preservation,
validator failure, OS-profile selection). First-party plugins ship fixtures;
CI runs them in a separate job.

MCP: plugin types become plan/audit-capable on MCP (read-only, validators
never run there, §2.2 rule 7) once the foundation lands (closing §38.12 for
observe); plugin mutate ops and plugin handlers stay refused through the
tunnel (ADR 0005 §10, ADR 0003 §5.3).

## 3. Proof plugins

| Plugin | Types | Capabilities used | Validator | Handler |
|---|---|---|---|---|
| `samba` | `samba.global` (keys), `samba.share` (section with path, ACL keys), `samba.user`? (deferred: needs `smbpasswd` secret via stdin — design in Phase 3) | `config.ini`, OS profiles (`smb.conf` path, `smb`/`smbd` unit) | `testparm -s {staged}` | `systemctl reload smb|smbd` |
| `apache` | `apache.vhost` (block by ServerName/port), `apache.directive` (schema directives only, §2.2, in server or vhost scope), `apache.module` (Debian: a2enmod-equivalent via native `link`; EL: LoadModule directive file), `apache.site` enable/disable (Debian layout: `link` in sites-enabled) | `config.block` (Apache dialect), native `link`, OS profiles (`apache2` vs `httpd`) | real binary `apache2 -t -f <staged root>` / `httpd -t -f <staged root>` with Core-set environment (§2.2 rule 5) | `systemctl reload apache2|httpd` |
| `nginx` | `nginx.server` (block by server_name+listen), `nginx.location` (nested), `nginx.upstream`, `nginx.directive` | `config.block` (Nginx dialect), OS profiles | `nginx -t -c {staged_root_conf}` (staged tree built from Core's managed-file list inside declared roots, §2.2 rule 4) | `systemctl reload nginx` |
| `mariadb` | `mariadb.server` (`[mysqld]` keys in a Sinter-owned drop-in), `mariadb.database`, `mariadb.user` (auth via unix_socket or password from age secret), `mariadb.grant` (exact privilege set on db.*) | `config.ini`, typed SQL channel, secrets via stdin | `mariadbd --validate-config`? (if available; else `my_print_defaults` sanity) | `systemctl restart mariadb` only when a restart-requiring key changed (schema flag) |

Change-scope control for MariaDB: grants are managed only for users the
recipe owns (`managed_by` comment or a Sinter metadata table is **not**
created; ownership = listed in the recipe); `exact: true` on a user's grants
removes unlisted privileges only for that user; root/system users are refused.

Fifth-plugin test (extensibility criterion): **Squid** (`squid.conf`
directives, `squid -k parse` validator, `systemctl reload squid`) must be
addable as catalog + plugin data + fixtures only, with no Rust change. This
is a Phase 4 exit criterion.

## 4. What is shared with the AWS provider (and what is not)

Shared (Core, already generic or made generic): typed field schemas and diff,
plan/apply/audit result model, approvals and ledger, ownership/adoption
concepts (`import`), handler ordering, fixtures-based test harness pattern.
Not shared: transport and execution (SSH command catalogs vs SDK API calls),
trust (catalog attestation vs provider profiles/credentials), packaging
(plugins are data; providers are Rust crates behind features). Forcing both
into one plugin mechanism was considered and rejected.

## 5. Estimates (person-days, implementation + tests, excluding reviews)

| Item | Estimate |
|---|---|
| `config.ini` generalisation + validate hook + managed publication | 6–8 |
| `config.directive` | 3–4 |
| `config.block` (Apache + Nginx dialects, fuzzed round-trip) | 10–14 |
| typed SQL channel (MariaDB) | 6–8 |
| OS profiles, slot classes, format 2, third-party trust flow | 6–8 |
| plugin test harness | 4–5 |
| 4 plugins incl. fixtures | 12–16 |
| Squid extensibility proof | 1–2 |
| real-host measurement per OS (later, with acceptance) | separate |
