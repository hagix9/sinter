# v1.19.0 batch 1, stream B2: generic INI editing and dnf_repository coverage

Status: implemented on branch `work/v1.19.0-b1-b2` (local commits), scripted
target only. Items: V19-UX-09a (`ini_file`), V19-UX-09b (`dnf_repository`
options). Source: the Owner request "DNF repository and common configuration
editing" (2026-12-09, HIGH priority at the v1.19.0 inventory).

## 1. Architecture choice

Compared: extending `file_merge` with an INI mode, or a new type.

- `file_merge` manages one part per resource (one line, one block, one key),
  identified across resources by that part. Several keys in several sections
  per resource, section creation and strict section parsing do not fit its
  identity model without a second ownership scheme.
- A new type `ini_file` (the Owner note's own name) reuses the shared pieces
  instead: the strict reader/editor `src/inifile.rs` (unchanged rules,
  extended by `Doc::edit_section`, see 2), the partial-edit observation and
  publication (`Engine::partial_observe` / `partial_publish`: parent gate,
  no symlink, one hard link, size bound, content re-check by SHA-256,
  staging, atomic replacement, metadata rules, verification), the audit read
  (`audit_partial_read`) and the path-ownership checks of the loader.
- `ini_file` owns its whole path (one resource per file, all keys in it), so
  it joins the ordinary path-owner map; conflicts with `file`, `template`,
  `directory`, `link`, `systemd_timer`, `sysctl`, `file_merge`, a second
  `ini_file`, and the native types' own files (`timezone`, `locale`,
  `kernel_module`) are load-time errors in either order.

Modules: `src/ini_file.rs` (pure: fields, values, decision),
`src/ini_file_engine.rs` (plan/apply/audit), `src/model/ini_file.rs`
(load-time shape and static path). Registration: `lib.rs`, `model.rs`
(shape, freeze, path owners, secret writes), `model/file_merge.rs`
(whole-path types), `engine.rs` (dispatch, planned paths), `audit.rs`,
`registers.rs`, `plugin/verify.rs`, `operate/policy.rs`, `mcp.rs`,
`skips.rs`.

## 2. inifile.rs extension

`Doc::edit_section(sec, sets, removes, keep_separator)` sets and removes keys
of one section in one pass. `set_keys` (used by `dnf_repository`) is now
`edit_section(sec, sets, &[], false)`: byte-identical output, covered by the
existing inifile tests. With `keep_separator` (only `ini_file`) a replaced key
keeps ` = ` when it was written that way, and an added key copies the
section's first key's separator (` = ` or `=`). No parsing rule changed.

## 3. ini_file semantics

```yaml
- id: app-ini
  type: ini_file
  with:
    path: /etc/app/app.ini          # static
    create: false                   # create a missing file
    create_sections: false          # add a missing section to an existing file
    owner/group/mode                # as file_merge: unset keeps the existing value
    settings:                       # 1-256 entries, declared order
      - { section: main, key: workers, value: "4" }     # present (default)
      - { section: main, key: legacy, state: absent }   # remove key + continuations
```

- `section`, `key`, `state`, `create`, `create_sections` are literal;
  `value` may use variables (checked once evaluated).
- Value rules: string, one line, may be empty, no leading/trailing space, no
  control character (tab included), no U+0085/U+2028/U+2029, no bidi
  controls, at most 4096 bytes. Section: `[A-Za-z0-9_.:@+ -]{1,64}`, no
  leading/trailing space. Key: `[A-Za-z0-9_.-]{1,128}`. A duplicate
  `(section, key)` in `settings` is a refusal (conflicting declarations).
- Decision (pure, `ini_file::decide`): read every managed section strictly
  (inifile rules plus a letter-case twin of a managed key); compute drift per
  managed key; refuse a missing file without `create` and a missing section
  of an existing file without `create_sections` (only when a present key
  needs it); edit section by section; read the new text back strictly and
  require every managed key in its declared state before anything is
  written. Unmanaged sections are not validated (as for dnf_repository).
- Audit (`ini_file::audit`) is the same comparison without the creation
  refusals; plan, apply and audit report the same drift keys (tested).
- Display: only managed keys (`[section] key: observed` / `desired`).
  Redacted as a whole when the resource is sensitive, when the file before
  or after holds credentials (`inifile::has_credentials`), or when a managed
  key name looks like a credential (`pass`, `secret`, `token`,
  `credential`, `apikey`, `api_key`, `private`, `auth`, `user`, `username`).
  Refusals name rules, line numbers, path, section and key, never content.
- Protected paths (load-time): DNF/RPM configuration (same trees as
  `file_merge`) and NetworkManager (`/etc/NetworkManager`,
  `/usr/lib/NetworkManager`; `nm_connection` judges the connection risk).
- Writable parents (`allow_writable_parents`): refused (default
  `writable_use_for`).
- MCP: refused (`MCP_REFUSED_TYPES`, like `file_merge`: audit would disclose
  current values). Tunnel: always refused in v1.19.0 (`ALWAYS_REFUSED`).

Not in batch 1 (explicitly deferred): sectionless/global keys, repeated
sections selected by key values (WireGuard `[Peer]`), repeated keys
(systemd), `append_values` / `remove_values` list edits, section removal,
indented keys (Samba style), valueless options and `!include` (MariaDB),
per-format quoting rules.

## 4. dnf_repository options (V19-UX-09b)

Added fields, each managed only when declared (a recipe without them behaves
exactly as before; the unconditional letter-case check still covers only the
v1.16.0 keys):

| field | value rule | compared |
|---|---|---|
| `excludepkgs`, `includepkgs` | string or list (≤256) of `[A-Za-z0-9_.+*?:~^@[]-]{1,256}`; empty list = `key=` | entries split at spaces/commas; written on one line |
| `priority` | integer 1-99 | by value |
| `cost` | integer 0-1000000 | by value |
| `timeout` | integer 1-86400 | by value |
| `retries` | integer 0-1000 | by value |
| `module_hotfixes`, `skip_if_unavailable`, `countme` | boolean | by meaning |
| `metadata_expire` | integer -1..2^31-1, `<n>[smhd]`, `never` | as seconds |
| `proxy` | `_none_` or http/https/socks4/socks4a/socks5/socks5h URL with host, no userinfo | as text |

- Credentials: `username`, `password`, `proxy_username`, `proxy_password`,
  `sslclientkey`, `sslclientcert` are refused with their own message; a
  proxy URL with userinfo is refused; nothing is ever echoed.
- Field `exclude` is refused (use `excludepkgs`); a declared `excludepkgs`
  is refused when the section uses DNF's alias `exclude` (two values for one
  option).
- `proxy` counts as a package-source change: writing it requires an explicit
  `gpgcheck=1` after the edit (existing rule).
- New section: the options follow the v1.16.0 keys in a fixed order.
- Not added (reasons): `sslverify` (only `false` would change anything, and
  that weakens TLS), `sslcacert`/client certificates (trust and
  credentials), `ip_resolve` (value spelling differs between DNF versions,
  NOT VERIFIED), bandwidth/throttle, deprecated YUM-only options,
  `remove_keys`/`append_values`/`remove_values` for repositories (needs the
  effective-default analysis the Owner note asks for).

## 5. Verification and limits

- Scripted target only (`tests/ini_file.rs`, `src/ini_file.rs`,
  `src/dnf_repository.rs`, `src/inifile.rs` unit tests).
- NOT VERIFIED on real hosts: SELinux label kept on replacement (the
  scripted stage ignores xattrs; the shared publication path preserves
  `security.selinux`), how MariaDB/Samba/applications parse the edited
  file, and how DNF 4 on Rocky/Alma/RHEL 9 and 10 reads the new options
  (`excludepkgs` with spaces, `metadata_expire` suffixes, `proxy=_none_`,
  `countme`, `module_hotfixes`).

## 6. Owner decisions requested

- OD-B2-1: type name `ini_file` and the `settings` list syntax.
- OD-B2-2: whether `ini_file` may later be offered through MCP/the tunnel
  (currently refused in both).
- OD-B2-3: the credential-name heuristic for redaction (wider/narrower).
- OD-B2-4: whether to add `sslverify: true`-only / `sslcacert` and
  `ip_resolve` to `dnf_repository` after real-host checks.
- OD-B2-5: priority of the deferred INI features (sectionless keys,
  repeated sections/keys, list edits, indented Samba keys).
