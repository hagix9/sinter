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
| validate hook | a catalog op of new role `validator` receives the **staged candidate path** through a new Core-generated slot class `staged_path` (never user-supplied) and runs e.g. `testparm -s {staged}`, `apachectl -t -f {staged}`, `nginx -t -c {staged}`; publish only on its success exit; failure leaves the live file untouched | catalog op model |
| include-aware read | editors resolve `include`/`Include`/`conf.d/*.conf` read-only to report which file defines a directive; Sinter edits only files the recipe names; editing a directive defined in another file is refused with a pointer | new |
| typed SQL channel (MySQL/MariaDB dialect) | fixed statement templates (`CREATE DATABASE`, `CREATE USER`, `ALTER USER … IDENTIFIED VIA`, `GRANT … ON db.* TO`, `REVOKE`), identifier and literal escaping in Rust, values from typed fields, secrets via stdin from age, connection through unix socket as the DB admin account via `setpriv`, server-side statement logging checked before changes (like `postgresql_role`) | `src/pgrole.rs` pattern |
| OS profiles in catalogs | `[os.<family>]` tables: package names, service units, config paths, validator programs per OS family/version, selected by facts | facts module |
| richer slot classes | `path_under(<root list>)`, `name(printable, ≤128)`, `int(range)`, `enum` | verify.rs |
| reload/restart handlers bound to validation | handler ops run only if the validator passed for the last change of that file in this run | §44.2 handler model |

Plugin format 2 (`format = 2`): types declare `config` facets that map fields
to editor operations, e.g. `samba.share` → editor `config.ini`, file
`os.paths.smb_conf`, section `{name}`, keys `path`, `read only`, `valid
users`… Format 1 plugins keep working unchanged.

Trust model changes:

- **Third-party catalogs become possible** but only through the existing trust
  file with sha256 pin + Owner attestation (`sinter plugin install --file …`
  shows every op, program, slot and validator; Owner types `yes`). Programs
  stay restricted to `/usr/bin`/`/usr/sbin` with the existing deny-list; the
  new capabilities add no generic exec.
- First-party plugins remain embedded in the binary.
- Plugin versions: `id` + semver; catalogs pin a `requires_core` capability
  set (`config.ini@1`, `sql.mysql@1`, …); a plugin needing a capability the
  binary lacks is refused before contact.

Test foundation: `sinter plugin test <plugin> --fixtures <dir>` runs the
plugin's types against Sinter's fake target with recorded command outputs and
golden config files (round-trip, idempotency, unmanaged-content preservation,
validator failure, OS-profile selection). First-party plugins ship fixtures;
CI runs them in a separate job.

MCP: plugin types become plan/audit-capable on MCP (read-only) once the
foundation lands (closing §38.12 for observe); plugin mutate ops through the
tunnel only per ADR 0005 §5 allow-lists.

## 3. Proof plugins

| Plugin | Types | Capabilities used | Validator | Handler |
|---|---|---|---|---|
| `samba` | `samba.global` (keys), `samba.share` (section with path, ACL keys), `samba.user`? (deferred: needs `smbpasswd` secret via stdin — design in Phase 3) | `config.ini`, OS profiles (`smb.conf` path, `smb`/`smbd` unit) | `testparm -s {staged}` | `systemctl reload smb|smbd` |
| `apache` | `apache.vhost` (block by ServerName/port), `apache.directive` (in server or vhost scope), `apache.module` (Debian: a2enmod-equivalent via native `link`; EL: LoadModule directive file), `apache.site` enable/disable (Debian layout: `link` in sites-enabled) | `config.block` (Apache dialect), native `link`, OS profiles (`apache2` vs `httpd`) | `apachectl -t` with the candidate (`-f` for whole config; include check) | `systemctl reload apache2|httpd` |
| `nginx` | `nginx.server` (block by server_name+listen), `nginx.location` (nested), `nginx.upstream`, `nginx.directive` | `config.block` (Nginx dialect), OS profiles | `nginx -t -c {staged-root}` (staged copy of the include tree) | `systemctl reload nginx` |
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
