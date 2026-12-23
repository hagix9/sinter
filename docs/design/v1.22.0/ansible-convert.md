# v1.22.0 track F: `sinter convert ansible` (Ansible playbook to Sinter recipe, MVP)

Status: implemented on `work/v1.22.0-f-ansible` (local), self-reviewed, **not
independently audited**. Sources: Owner policy in
`SINTER_FUTURE_FEATURE_REGISTER.md` §62.2 (migration aid, not an Ansible
engine; never drop anything silently; never fall back to `command`), the
conversion principles of FR-067 (candidates only, provenance, unconverted items
listed with reasons), and the Phase 0 survey
`audit-artifacts/v1.22.0-phase0/work/E-competitive-ansible.md` §2.

## 1. Goal and non-goals

Goal: turn the common, declarative part of a small Ansible playbook into a
**candidate** Sinter recipe, and list everything else with a reason, so an
Ansible user can migrate step by step.

Non-goals (MVP and by policy):

- Not an Ansible-compatible engine. No Jinja2 is evaluated, no variable is
  resolved, no module is run, no Python, no `ansible-playbook`, no AI API.
- No host is contacted. `plan`, `apply` and `audit` stay with the user.
- Nothing is converted to `command` (or any generic resource). There is no
  option to do so in the MVP; such tasks are reported `unconverted`.
- No network access; no include, import, role or `vars_files` is followed.

## 2. Command line

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE.yaml> [--report <REPORT.json>]
```

- `convert` is a new top-level command with one subcommand `ansible`, so that
  other sources can be added later without a new top-level name. The output
  option is `--output` (short `-o`), as in `sinter discover --output` and
  `sinter snapshot render --output`; the Phase 0 proposal `-o recipe.yml`
  works unchanged.
- `--report` defaults to `<RECIPE.yaml>.convert.json` (like
  `<file>.discover.json`).
- Both outputs are **new files** with mode 0600. An existing file or symbolic
  link at either path, an output file name that is not printable ASCII or
  starts with a dot, or a directory that is not a real directory owned by
  this account and not writable by group or others, is refused (exit 2)
  before anything is written. Nothing is ever overwritten (the check of
  `snapshot render` is reused).
- Not an MCP tool, not reachable through `sinter serve`, the tunnel or Tunnel
  apply.

### 2.1 Exit codes (fit to the existing table)

| Exit | Meaning | Written |
|---|---|---|
| 0 | Every task and handler `converted`; the recipe passed Sinter's recipe loader | report, recipe |
| 2 | Usage error, unreadable / oversized / invalid input, input that is not a playbook, a limit exceeded, output path refused | nothing |
| 4 | Conversion **incomplete**: at least one item `partial` or `unconverted`. `INCOMPLETE CONVERSION: <n> of <m> items …` is printed on stderr | report, recipe |
| 5 | A file could not be written, or the generated recipe did not pass the recipe loader (a converter defect; nothing written) | see §7 |

Exit 4 follows the existing meaning "could not be completed safely" and the
`discover` precedent (exit 4 + `PARTIAL ARTIFACT` on stderr). Exit 5 is
"operation failed", as for `discover`/`snapshot render` write failures. A
generated recipe that does not load is a converter defect, so it is exit 5
(not 4, which here means "incomplete but valid").

## 3. Input and limits

- Local regular file only, opened without following a final symbolic link,
  at most **1 MiB**, valid UTF-8, no NUL.
- YAML is read with the existing `saphyr-parser` (no new dependency) into a
  converter-only tree that keeps line numbers, scalar style and tags. The
  recipe parser `src/yaml.rs` is not changed.
- Refused (exit 2, fixed message, no content shown): more than one YAML
  document, anchors and aliases (`&`, `*`, merge keys), duplicate mapping
  keys, non-scalar mapping keys, nesting deeper than **32**, more than
  **200,000** nodes, a scalar over **256 KiB**, more than **2,000** items
  (tasks, handlers, roles and imports of all plays together).
- The top level must be a non-empty list of plays; every entry must be a
  mapping with `hosts` or an `import_playbook`/`include` entry. A task list
  (for example a role's `tasks/main.yml`) is refused as "not a playbook".
- A tagged value (`!vault`, `!unsafe`, any explicit tag) is never read: the
  task or play keyword that holds it is reported (`yaml_tag`).
- YAML 1.1 scalar resolution, as Ansible (PyYAML) reads plain scalars, is
  applied where a type matters: booleans `yes/no/on/off/true/false` (with
  their capitalised forms), octal `0644`, decimal integers. A plain scalar
  that YAML 1.1 could read as something other than the expected type
  (timestamps, sexagesimal `1:30`, floats) makes the argument `unsupported_value`.

## 4. Play and construct handling

Only the **first play** is converted. Tasks, handlers and roles of every
further play are reported `unconverted` (`additional_play`); a recipe has no
per-play host scope, and merging plays would change where tasks run.

### 4.1 Play keywords

| Keyword | Handling |
|---|---|
| `name` | Comment in the recipe header. |
| `hosts` | Not converted to `targets` (a name may be a host or a group, patterns have no Sinter form). Play note `hosts_not_converted`; run with `--host` or add `targets` yourself. |
| `become: true` | Play note `run_with_sudo`: run `plan`/`apply`/`audit` with `--sudo` (Sinter has a run-level privilege only). |
| `become_user` | `root` accepted. Anything else: every task of the play `unconverted` (`become_user_not_root`). |
| `become_method` | `sudo` accepted (Sinter uses `sudo -n`). Anything else: every task `unconverted` (`play_keyword_unsupported`). |
| `gather_facts`, `remote_user`, `tags`, `vars`, `vars_files` | Play notes only (`*_not_converted`). Tasks that use variables contain Jinja2 and are unconverted on their own. A `vars` name starting with `ansible_` is fail-closed (it can change connection or privilege): every task `unconverted`. |
| `pre_tasks`, `tasks`, `post_tasks` | Converted in this order (Ansible's order; roles run between `pre_tasks` and `tasks` and are reported). |
| `handlers` | See §4.4. |
| `roles` | Each entry reported `unconverted` (`role_not_followed`). |
| any other keyword (`collections` (it changes how short module names resolve), `environment`, `module_defaults`, `connection`, `serial`, `strategy`, `any_errors_fatal`, `check_mode`, `ignore_errors`, `no_log`, …) | **Fail closed**: every task and handler of the play `unconverted` (`play_keyword_unsupported`, detail = keyword), because it can change what each task does. |

### 4.2 Task keywords

| Keyword | Handling |
|---|---|
| `name` | Recipe comment and report (control characters replaced, at most 200 characters). |
| module key | Exactly one; see §5. None: `no_module`; more than one: `multiple_modules`. |
| `notify` | Converted to `notify` when every named handler is converted; otherwise the resource is emitted without the unknown names and the task is `partial` (`notify_dropped`). Note `handler_runs_at_end_of_apply` (Ansible flushes handlers after `pre_tasks`, roles/`tasks` and `post_tasks`; Sinter runs them once at the end of apply). |
| `no_log: true` | `sensitive: true` (note `sensitive_from_no_log`). |
| `become: true` | Note `become_run_level`. `become: false` inside a `become: true` play: `unconverted` (`become_disabled`). |
| `become_user` | `root` only; otherwise `unconverted` (`become_user_not_root`). |
| `tags` | Note `tags_dropped` (Sinter has no tags; use `--skip-resource`). The special tag `never` (task does not run by default): `unconverted` (`tag_never`). |
| `register` | Resource emitted, task `partial` (`register_not_converted`): Ansible result fields have no Sinter equivalent; every consumer uses Jinja2 and is unconverted anyway. |
| `when` | `unconverted` (`conditional_not_converted`). |
| `loop`, `with_*`, `loop_control`, `until`/`retries`/`delay` | `unconverted` (`loop_not_converted`). |
| `block` / `rescue` / `always` | The block is `unconverted` (`block_not_converted`), and so is every task inside it (`inside_block`), recursively, so each is counted. When the whole play is unconverted for a play-level reason (for example `become_user_not_root`), nested tasks carry that reason instead. `rescue`/`always` without `block`: `unsupported_keyword`. |
| `include_tasks`, `import_tasks`, `include_role`, `import_role`, `include` | `unconverted` (`include_not_followed`). Nothing is read. |
| `import_playbook` (top level) | `unconverted` (`import_playbook_not_followed`). |
| `action`, `local_action`, `args` | `unconverted` (`unsupported_keyword`). |
| every other keyword (`delegate_to`, `run_once`, `environment`, `changed_when`, `failed_when`, `ignore_errors`, `check_mode`, `async`, `vars`, …) | `unconverted` (`unsupported_keyword`, detail = keyword). |

### 4.3 Jinja2 and variables

Any `{{`, `{%` or `{#` in a module argument or a converted keyword makes the
task `unconverted` (`jinja_template`, detail = argument name). Jinja2 is never
evaluated, rewritten or partly converted. The `template` module is
`unsupported_module` in the MVP.

### 4.4 Handlers

A handler converts to a Sinter handler only when it is `service`,
`systemd` or `systemd_service` (short or `ansible.builtin.` name) with `name`
and `state: restarted` (`action: restart`) or `state: reloaded`
(`action: reload`), and optionally `daemon_reload` (note: Sinter reloads the
manager itself before a handler when a unit input changed). Anything else
(another module, `listen`, `enabled`, a keyword other than `name`, the module
and `daemon_reload`) is `unconverted`. Two handlers with the same name:
both `unconverted` (`duplicate_handler_name`). The handler `name` is the key
`notify` uses (exact string match, as Ansible).

## 5. Module mapping (argument by argument)

Statuses: **converted** — the resource declares the same end state for every
argument of the task; it may only differ where Sinter refuses or fails a
precondition that Ansible would have accepted (listed as notes, never the
reverse). **partial** — a resource is emitted, but some effect of the task
is not reproduced (reason code per missing effect); never presented as
complete. **unconverted** — no resource; reason codes say why. An argument not
listed for a module is `unconverted` (`unsupported_argument`). Module names
are accepted short and as `ansible.builtin.*` (`ansible.posix.sysctl`,
`community.general.ini_file`, `community.general.timezone`,
`community.general.modprobe`, `community.general.kernel_blacklist` and
`ansible.posix.seboolean` for those). Phase 2-B (v1.22.0) added §5.11–§5.18
and changed §5.1–§5.3, §5.7 and §5.8 as marked there; the Phase 2-B
follow-up (§5.18) changed §5.1, §5.4, §5.5 and §5.8 as marked there.

### 5.1 `package`, `apt`, `dnf`, `yum` → `package`

| Argument | Rule |
|---|---|
| `name` / `pkg` | A string or a list of strings; one `package` resource per name (note `package_list_split`: Ansible installs a list in one transaction, Sinter one by one, fail-fast). A name containing anything but `[A-Za-z0-9._+-]` (version `=`, globs, `name:arch`, `@group`, paths, URLs) or starting with a non-alphanumeric: `unconverted` (`package_name_spec`). For `dnf`, `yum` and `package` (backend unknown) also a `-` followed by a digit (`nginx-1.20.1` is a NEVRA match to dnf, an exact name to Sinter) or a known architecture suffix (`.x86_64`, `.noarch`, …): `package_name_spec`. (Phase 2-B) The `-<digit>` rule looks only at the **last** `-`-separated part: `nginx-1.20.1`, `foo-1.2-3.el9` and `xorg-x11-fonts-75dpi` stay refused; `java-17-openjdk` and `java-1.8.0-openjdk-headless` are converted with note `package_name_exact` (Sinter's rpm check requires an installed package whose name is exactly that string, so a dnf NEVR reading of the name can only make Sinter fail, never pass). |
| `state` | `present`/`installed` → `present`; `absent`/`removed` → `absent`; `latest` → `unconverted` (`state_latest`); other → `unsupported_value`. Omitted: `present` for `apt`, `dnf`, `yum` (their documented default); for `package` `unconverted` (`missing_argument`). |
| `update_cache`, `cache_valid_time` (apt), `update_cache` (dnf/yum) | `true` → `partial` (`update_cache_not_converted`; Sinter never refreshes apt lists). `false` → nothing. |
| `install_weak_deps` (`dnf`, `yum`), `install_recommends` (`apt`) | (§5.18) Literal boolean → the `package` field of the same name. Only on its own module: `install_recommends` on `dnf`/`yum`, `install_weak_deps` on `apt`, either on `package` → `unsupported_argument` (never mapped onto the other). (OD-P2B-4) A `dnf`/`yum` install without `install_weak_deps` gets no field and note `package_weak_deps_host_default`. (OD-R1-3) A `package` install without either option gets no field and the conditional note `package_weak_deps_backend_unknown` (no claim about the target's backend). |
| everything else (`autoremove`, `purge`, `enablerepo`, `disable_gpg_check`, `exclude`, `allow_downgrade`, `use`, …) | `unconverted`. |

(Phase 2-B) `dnf` with exactly one name `@module:stream` and `state:
present` → `dnf_module { name, stream, state: enabled }`, `partial`
(`module_profile_not_installed`: Ansible also installs the default profile).
A profile (`@m:s/p`) or a removal (`module_spec_unsupported`), a list mixing
it with other names and a group `@name` (`package_name_spec`) stay
`unconverted`.

Notes: `package_backend_by_target` (Sinter picks apt or dnf from the target;
an `apt` task runs as dnf on a RHEL host instead of failing), and for `absent`
`package_absent_exact` (Sinter removes exactly the package and refuses when
others depend on it; Ansible may remove dependents).

### 5.2 `copy` → `file`

| Argument | Rule |
|---|---|
| `dest` | Required, absolute, no trailing `/` (`dest_is_directory`). |
| `content` | One of `content` and `src` (both: `unsupported_argument`). A string (a plain scalar that YAML 1.1 reads as non-string, a list or a map — which Ansible would serialise — is `unsupported_value`). Written verbatim. |
| `src` | (Phase 2-B) Looked up the way Ansible does for a play task: `<playbook dir>/files/<src>` (not added again when `src` starts with `files/`), then `<playbook dir>/<src>`; an absolute `src` as written. The first that exists must be a regular file, not a symbolic link (`copy_src_symlink`), directory (`copy_src_directory`, also for a trailing `/`) or other kind (`copy_src_not_regular`), and must not start with `$ANSIBLE_VAULT` (`copy_src_vault`: Ansible decrypts it). Emitted as `source`, relative to the recipe's directory (`../` where needed) or the absolute path as written; note `copy_src_resolved` (the file is read when Sinter runs, not now). Nothing found: `copy_src_not_found`; `.`/`..`/empty parts, `~`, braces, backslashes or control characters: `copy_src_path`; an unreadable candidate: `copy_src_unreadable`; the library entry without directories: `copy_src_not_resolved`. Only the file's kind and its first 14 bytes are read; no content reaches the recipe or report. |
| `owner`, `group` | Strings (a numeric id is `unsupported_value`). |
| `mode` | §5.9. |
| `force` | `true`/omitted: same as Sinter (replace when different). `false`: `unconverted` (`copy_force_no`; Sinter has no "create only"). |
| `backup: true` | `partial` (`backup_not_converted`: no timestamped copy; consider the recipe's `backup.paths`). |
| `validate` | (Phase 2-B) `validate: { program, args }` when the command is plain words separated by spaces (`[A-Za-z0-9_./=:,@+-]`; `validate_syntax` otherwise: quotes, tabs, shell characters), the program is absolute (`validate_program_not_absolute`: Ansible searches PATH) and `%s` is the last word and nowhere else (`validate_placeholder`); Sinter appends its staged file as the last argument, as Ansible substitutes `%s`. Note `validate_converted`. Never dropped. |
| others | `unconverted`. |

Notes: `parents_not_created` (Ansible's copy creates missing parent
directories, Sinter fails), `new_file_mode_default` when `mode` is omitted
(the mode of a new file is each tool's default).

### 5.3 `file` → `directory` / `link` / `file`

| `state` | Rule |
|---|---|
| `directory` | `directory` with `path`, `owner`, `group`, `mode`. `recurse: true` → `unconverted` (`recursive_not_supported`). Note `parents_not_created` (Ansible creates intermediate directories, Sinter does not by default and `parents: true` would give them other metadata). |
| `link` | `link` with `path` and `target` = `src` (required). `owner`/`group`/`mode` → `unconverted` (`link_attributes`, Ansible changes the target through `follow`). `force` → note `link_force` (Sinter never replaces a non-link). Note `link_src_not_checked` (Ansible refuses a missing `src` without `force`; Sinter creates the link). |
| `absent` | (Phase 2-B) `file { path, state: absent }` with only `path`/`state` (else `unsupported_argument`). Converted with note `file_regular_only`: Sinter removes a regular file and refuses any other kind, where Ansible would remove a directory tree or a link — a refusal, never a different removal. |
| `touch` | (Phase 2-B) `file { path, owner, group, mode }` without content: an absent file is created empty, an existing one keeps its content (as Ansible). `access_time` and `modification_time` must each be `preserve` for `converted`; omitted or `now` → `partial` (`touch_timestamps_not_updated`, one per timestamp: Ansible updates it on every run, Sinter never does); another value → `unsupported_value`. `src`, `force`, `recurse` → `unsupported_argument`. Notes `file_regular_only`, `new_file_mode_default` (no `mode`). |
| `file`, omitted | `unconverted` (`file_metadata_only`: Ansible fails on a missing file, Sinter would create it). |
| `hard`, other | `unconverted` (`file_state_unsupported`). |

`path` (aliases `dest`, `name`) must be absolute. `follow`, `attributes`,
`se*`, `unsafe_writes` → `unconverted`; `access_time`/`modification_time`
other than with `touch` → `unsupported_argument`.

### 5.4 `service`, `systemd`, `systemd_service` → `service`

| Argument | Rule |
|---|---|
| `name` | Required. |
| `state` | `started` → `running`, `stopped` → `stopped`; `restarted`/`reloaded` → `unconverted` (`state_not_declarative`; use a handler). |
| `enabled` | Boolean → `enabled`. |
| `daemon_reload` | Note `daemon_reload_automatic`. |
| `scope` | `system` accepted; other → `unconverted`. |
| `masked` | (§5.18) `systemd`/`systemd_service` only: literal boolean → `masked`. `service` has no `masked` (`unsupported_argument`). |
| others (`no_block`, `force`, `pattern`, `sleep`, `arguments`, `runlevel`, `use`, `daemon_reexec`) | `unconverted`. |

None of `state`, `enabled` and (`systemd`) `masked`: `unconverted`
(`nothing_to_declare`). Note `systemd_only`.

### 5.5 `user` → `user`

| Argument | Rule |
|---|---|
| `name` | Required. |
| `state` | `present`/`absent`. With `absent` only `name`, `remove`, `force` are accepted (others `unsupported_argument`). |
| `uid` | Integer 1–4294967294 (else `unsupported_value`). Note `uid_never_changed` (Ansible renumbers an existing user; Sinter refuses). |
| `group`, `shell`, `home`, `system` | Same meaning (create-time `system` in both). `home` sets the record only in both (no `move_home`). |
| `groups` + `append` | List or comma-separated string. `append: true` → `groups` (additive, same). `append` false/omitted → `groups` emitted, `partial` (`groups_exact_membership`: Ansible also removes other supplementary groups). |
| `create_home` / `createhome` | `false` → `create_home: false`. `true`/omitted → `create_home: true`, `partial` (`home_created_for_existing_user`: Ansible also creates a missing home of an existing user). |
| `password` | Never read or written. `partial` (`password_not_embedded`; use `password_hash: { secret: … }`). `update_password` is then ignored. |
| `comment` | (§5.18) A string Sinter accepts (printable ASCII `0x20`–`0x7e` without `:`, at most 255 bytes; empty allowed) → `comment`. Anything else (`:`, non-ASCII, too long) → `unconverted` (`comment_not_representable`); a non-string → `unsupported_value`. Until the follow-up: `partial` (`comment_not_supported`). |
| `remove: true` (absent) | `partial` (`home_not_removed`). `force: true` → `unconverted`. |
| others | `unconverted`. |

### 5.6 `group` → `group`

`name`, `gid` (1–4294967294), `system`, `state` present/absent. Note
`gid_never_renumbered`. Others (`local`, `non_unique`, `force`, `gid_min`,
`gid_max`) → `unconverted`.

### 5.7 `sysctl` (`ansible.posix.sysctl`) → `sysctl`

| Argument | Rule |
|---|---|
| `name` | Required. |
| `value` | String or integer (a boolean or float is `unsupported_value`). |
| `state` | `present`; (Phase 2-B) `absent` → `{ name, state: absent }`, `partial` (`sysctl_absent_file_differs`, detail the file: Ansible removes the line from `/etc/sysctl.conf` or `sysctl_file`, Sinter only its own drop-in). `value` or `sysctl_set` with `absent` → `unsupported_argument`. |
| `reload`, `sysctl_set` | Runtime value: Ansible sets it when `sysctl_set: true` or `reload: true` (default). Sinter `runtime: true` then, else `runtime: false`. |
| `sysctl_file` | (Phase 2-B) Accepted: the `partial` reason names `sysctl_file` instead of `/etc/sysctl.conf` as the file Sinter does not write. |
| `ignoreerrors` | `unconverted`. |

Always `partial` (`sysctl_persistent_file_differs`): Ansible writes
`/etc/sysctl.conf` (default), Sinter its own `/etc/sysctl.d/90-sinter-<name>.conf`;
a line Ansible left in `/etc/sysctl.conf` sorts later and wins at boot (Sinter
reports that file in plan and audit).

### 5.8 `ini_file` (`community.general.ini_file`) → `ini_file`

| Argument | Rule |
|---|---|
| `path` / `dest` | Required, absolute. |
| `section` | A string. (Phase 2-B) Omitted or null: an option outside any section → `file_merge { merge: key_value, key: option, value, separator: " = " (no_extra_spaces: "="), create }` (default `create: true`); `absent` → `state: absent`. Notes `ini_sectionless` (Sinter refuses a file with a section header and appends a missing option at the end), `ini_formatting`. |
| `option` + `value` | One setting. `value` a string or integer; empty allowed; omitted with `present` → `unconverted`. |
| `state` | `present` → `{ section, key, value }`; `absent` with `option` and without `value` → `{ section, key, state: absent }`; `absent` without `option` (whole section) or with `value` → `unconverted`. |
| `create` | Default `true` in Ansible → `create: true` and `create_sections: true` (Ansible adds missing sections too); `false` → `create: false`, `create_sections: true`. |
| `owner`, `group`, `mode` | As `file`. |
| `no_extra_spaces`, `exclusive`, `modify_inactive_option` | Notes (`ini_formatting`: separator and placement may differ; value semantics are the same). |
| `backup: true` | `partial` (`backup_not_converted`). |
| others (`values`, `allow_no_value`, `ignore_spaces`, `follow`, …) | `unconverted`. |

Note `ini_strict_reader` (Sinter refuses files it cannot read with certainty:
duplicate keys, valueless options, …).

(§5.18) A package trust file (`/etc/dnf/dnf.conf`, `*.repo`, …) is no longer
refused by path: the setting is checked with the content rule
`package-trust`; a weakening value or removal is `unconverted`
(`package_trust_allowance_required`), anything else gets note
`package_trust_rule`. The converter never declares `accept_risk`.

### 5.11 `lineinfile` → `file_merge` (Phase 2-B)

| Argument | Rule |
|---|---|
| `path` / `dest` / `destfile` / `name` | Required, absolute. |
| `line` / `value` without `regexp` | `merge: line`: the exact line, present (appended at the end when missing) or absent (every equal line removed), as Ansible does without `regexp`. One line, not empty or blank. Note `lineinfile_line_eol`. |
| `regexp` / `regex` | Only a regexp that names exactly the lines of one key: `^KEY\s*=`, `^KEY[ \t]*=`, `^KEY\s*:`, `^KEY[ \t]*:`, `^KEY\s`, `^KEY\s+` with `KEY` of `[A-Za-z0-9_-]` and `\.` → `merge: key_value`. Present: `line` must be `KEY`, one separator of that kind (`=`, ` = `, `:`, `: `, ` `) and a value without surrounding blanks (`lineinfile_line_not_key_value`). Absent: the key is removed (`line` is not used). Every other regexp (`^KEY` alone matches longer keys, `^KEY=` misses `KEY = v`, `^#?KEY` matches comments, …) → `lineinfile_regexp_unsupported`. Note `lineinfile_key_value` (Ansible replaces the last matching line; Sinter refuses a file that sets the key twice, an indented key, another letter case or another separator style). |
| `state` | `present` / `absent`. |
| `create` | `create` (default `false` in both). `true` → notes `parents_not_created`, `new_file_mode_default` (no `mode`). |
| `insertafter` | Only `EOF` (the default); else `insert_position_not_supported`. `insertbefore` → the same. |
| `backrefs: true` | `lineinfile_backrefs`. `search_string` → `lineinfile_search_string`. `firstmatch` accepted (Sinter refuses a repeated key). |
| `owner`, `group`, `mode`, `validate`, `backup` | As `copy`. |

Note `file_merge_strict_reader`. The claim is the path with the line or the
key, so two tasks for the same key are `duplicate_target` (also against a
sectionless `ini_file`).

### 5.12 `blockinfile` → `file_merge` (Phase 2-B)

| Argument | Rule |
|---|---|
| `block` / `content` | The block. Empty or omitted means `absent` (Ansible's rule). A block with a line break that Python splits on and Sinter does not (`\r`, `\v`, `\f`, `\x1c`–`\x1e`, `\x85`, `\u2028`, `\u2029`) → `unsupported_value`. |
| `marker` | Must contain `{mark}` once. Exactly `<prefix> {mark} SINTER MANAGED BLOCK <name>` with a Sinter prefix (`#`, `;`, `//`, `--`) and a valid name → `merge: block`, `marker: <name>`, `comment_prefix`: the same marker lines, `converted`. Any other marker (the default `# {mark} ANSIBLE MANAGED BLOCK` included): present → `partial` (`block_marker_differs`; OD-P2B-3, decided 2026-12-22: the detail states that Sinter adds its own marked block, that a block Ansible already wrote with its default marker, or with the task's marker, is left in the file and is neither managed nor removed by Sinter, and that the administrator must remove it or migrate it to Sinter's marker lines before the first apply; the detail names no argument value, the derived block name is only in the resource's `marker`); absent → `unconverted` (Sinter cannot remove Ansible's block). The block name is then derived from the marker's words. |
| `marker_begin` / `marker_end` | Only `BEGIN` / `END`; else `block_marker_differs` (unconverted). |
| `insertafter` / `insertbefore` | As `lineinfile`. `append_newline` / `prepend_newline: true` → `unsupported_value`. |
| `state`, `create`, `owner`, `group`, `mode`, `validate`, `backup` | As `lineinfile`. |

### 5.13 `cron` (Phase 2-B, unconverted)

`unconverted` (`cron_entry_not_exact`): Ansible edits one named entry
(`#Ansible: <name>`) of a crontab or of a `cron_file` and keeps the other
lines; no Sinter resource has that meaning, and writing the whole
`/etc/cron.d` file would remove what Ansible keeps.

### 5.14 `hostname` → `hostname` (Phase 2-B)

`name` (required), `use` (only `systemd`; others `unsupported_value`).
Always `partial` (`hostname_static_only`): Sinter declares the static name;
Ansible's systemd strategy also sets the transient and pretty names.

### 5.15 `timezone` (`community.general.timezone`) → `timezone` (Phase 2-B)

`name` → `name`, `converted`. `hwclock` → `unsupported_argument`.

### 5.16 `modprobe`, `kernel_blacklist` → `kernel_module` (Phase 2-B)

`modprobe`: `name`; `state: present` (default); `absent` →
`kernel_module_unload` (Sinter never unloads); non-empty `params` →
`kernel_module_params`. `persistent: disabled` (default) → `runtime: true,
persist: false`, `converted`, note `kernel_module_load_only`; `present` →
`persist: true`, `partial` (`kernel_module_file_differs`: Ansible writes
`/etc/modules-load.d/<name>.conf`, Sinter its own file); `absent` → `persist:
false`, `partial` (the same reason: Ansible removes its file).

`kernel_blacklist`: `state: present` → `{ name, state: blacklisted }`,
`partial` (`blacklist_file_differs`); `absent` → `kernel_blacklist_removal`.
`blacklist_file` must be absolute (it does not change the mapping).

### 5.17 `yum_repository` → `dnf_repository` (Phase 2-B)

`name`; `file` → `/etc/yum.repos.d/<file>.repo`; `reposdir` only
`/etc/yum.repos.d`. Present: `description` and one of `baseurl`,
`mirrorlist`, `metalink` are required (Ansible refuses otherwise:
`missing_argument`); `enabled`, `gpgcheck` / `repo_gpgcheck` (`true` only;
`false` → `unconverted`, `package_trust_allowance_required` (OD-P2B-5,
decided 2026-12-22; the code was `gpgcheck_disabled` before, never in a released
version), detail `<key> set to false <what Sinter's package-trust rule says
the key does>. <the allowance needed>`: since Phase 2-B Sinter accepts it
only with the administrator allowance `accept_risk: [package-trust]` plus
`--accept-risk package-trust`, which the converter never declares),
`gpgkey`, `baseurl`, `includepkgs`, `exclude` / `excludepkgs` (note
`repo_exclude_alias`), `priority`, `cost`, `timeout`, `retries`,
`module_hotfixes`, `skip_if_unavailable`, `metadata_expire`, `countme`,
`proxy` map to the field of the same name. Always `partial`
(`repo_section_not_replaced`: Ansible rewrites the whole section, Sinter
changes only declared keys); note `repo_gpgcheck_written` when `gpgcheck` is
not given. Absent: only `name`, `file`, `reposdir`; `converted`, note
`repo_empty_file_kept`. Other arguments → `unsupported_argument`.

### 5.18 Phase 2-B follow-up: weak dependencies, masks, comments, SELinux booleans, package trust

Mapped once the Sinter features of the parallel Phase 2-B tracks were
integrated (`package` `install_weak_deps`/`install_recommends`, `service`
`masked`, `user` `comment`, `selinux_boolean`, `accept_risk` and the content
rule `package-trust`).

| Ansible | Sinter | Result |
|---|---|---|
| `dnf`/`yum` `install_weak_deps: true\|false` (any YAML 1.1 / Ansible boolean spelling) | `package` `install_weak_deps` | converted, note `package_install_option_backend` (Sinter refuses it on an APT target, where the dnf module fails as well) |
| `apt` `install_recommends: true\|false` | `package` `install_recommends` | converted, the same note |
| either with `state: absent` | the option left out | converted, note `package_install_option_on_removal` (Sinter refuses it with `absent`; neither tool uses it for a removal) |
| the other module's option, or `package` with either | — | unconverted (`unsupported_argument`); never mapped onto the other |
| `dnf` `@module:stream` with `install_weak_deps` | — | unconverted (`unsupported_argument`, `install_weak_deps with a module spec`) |
| a non-boolean value | — | unconverted (`unsupported_value`) |
| `systemd`/`systemd_service` `masked: true\|false` | `service` `masked` | converted, note `service_mask_link_only` (only the link in `/etc/systemd/system`; a real file there is never replaced, runtime and vendor masks are refused) |
| `masked: true` with `state: started` or `enabled: true` | — | unconverted (`masked_conflict`; Ansible masks and then fails, Sinter refuses at load) |
| `masked: true` on `ssh`/`sshd` (`.service`, `.socket`, templates; no suffix = `.service`) | — | unconverted (`masked_ssh_unit`; `masked: false` is converted) |
| `masked` on a name that is not a plain unit file name | — | unconverted (`masked_unit_name`) |
| `masked` alone | `service { name, masked }` | converted (no `nothing_to_declare`) |
| `user` `comment` (Sinter's alphabet, ≤ 255 bytes) | `user` `comment` | converted |
| `comment` with `:`, non-ASCII or > 255 bytes | — | unconverted (`comment_not_representable`) |
| `ansible.posix.seboolean` / `seboolean` `{ name, state, persistent }` | `selinux_boolean { name, value: <state>, persist: <persistent> }` | converted; `persist` is always written (Ansible's `persistent` defaults to false, Sinter's `persist` to true); note `selinux_boolean_runtime_only` (false) or `selinux_boolean_local_customization` (true) |
| `seboolean` without `state` | — | unconverted (`missing_argument`) |
| `seboolean` `name` outside `[A-Za-z][A-Za-z0-9_]*` (≤ 128 bytes) | — | unconverted (`unsupported_value`) |
| `seboolean` `ignore_selinux_state: true` | — | unconverted (`unsupported_value`; Sinter always refuses a host without SELinux or with SELinux disabled) |
| `ini_file` (and `lineinfile`, `blockinfile`, `copy` `content`) on a package trust file (`/etc/dnf/dnf.conf`, `/etc/yum.conf`, `*.repo`, `libdnf5.conf.d`, RPM macros, APT sources and `apt.conf`; `safe-system-config-edit.md` §3.1) with no weakening | as §5.2/§5.8/§5.11/§5.12 | unchanged result, note `package_trust_rule` (no longer refused by path) |
| the same with a change that weakens package trust (`gpgcheck=0`, `sslverify=False`, removing `repo_gpgcheck`, `[trusted=yes]`, `%_pkgverify_level none`, an APT trust key Sinter cannot read with certainty, …) | — | unconverted (`package_trust_allowance_required`; detail: what the setting does, and that `accept_risk: [package-trust]` on the resource plus `--accept-risk package-trust` on plan and apply are needed) |

Package trust: the converter hands what the task declares to Sinter's own
rule (`pkgtrust::new_findings`), so the two read a value alike: an INI
setting as `[section] key = value`; a `file_merge` key, line or block of a
DNF INI file under a placeholder section (the section it lands in is not
known); a removed key or line as the same text before and nothing after (a
DNF trust key that is true and then gone is a finding); a `copy` `content`
as the whole file. What the converter cannot see (`copy src`, a removed
block, the current file) is left to Sinter's plan, which decides again on
the real file. **The converter never declares `accept_risk`**: an allowance
widens what Sinter does and is the administrator's decision (DESIGN §1.6),
not a tool's. `yum_repository` with `gpgcheck: false` or `repo_gpgcheck:
false` uses the same reason `package_trust_allowance_required` (§5.17,
OD-P2B-5); its detail text comes from the same rule
(`pkgtrust::new_findings` on the key set to `0` in a `.repo` section).

Weak dependencies by default (OD-P2B-4, decided 2026-12-22): Ansible's `dnf`
passes `install_weak_deps=True` when the argument is omitted, while a
`package` without the field lets the host's `dnf.conf` decide (DNF default
`True`). The converter does not add the field for an omitted argument (it
keeps respecting the host default) and states the difference in the
conversion result: a `dnf`/`yum` task with `state: present` (or no state)
and no `install_weak_deps` gets the per-task note
`package_weak_deps_host_default` ("install_weak_deps was not given: Ansible's
dnf module then passes install_weak_deps=True and installs weak dependencies,
while Sinter leaves the choice to the host's DNF configuration (dnf.conf).
The result differs only on a host whose dnf.conf sets
install_weak_deps=False; add install_weak_deps: true to the resource for
Ansible's behaviour."). Notes are per task and de-duplicated within a task,
like `package_backend_by_target`, so a list task carries it once. Not noted: a
removal, a task that gives `install_weak_deps` (a non-boolean value is
`unsupported_value`), `apt` (`install_recommends` has no such default
difference) and the generic `package` module, which gets its own note
instead (below).

Generic `package` module (OD-R1-3, decided 2026-12-22 by the Owner after the
Phase 2-B-R1 audit): the module does not name its backend and the converter
does not know the target, so a `package` task with `state: present` and
neither `install_weak_deps` nor `install_recommends` gets the note
`package_weak_deps_backend_unknown`, worded conditionally: "The package module
does not name its backend. If Ansible selects dnf on the target, the dnf module
passes install_weak_deps=True and installs weak dependencies, while Sinter
leaves the choice to the host's DNF configuration (dnf.conf); on an APT host
this does not apply. The result can differ only on a DNF host whose dnf.conf
sets install_weak_deps=False; for Ansible's behaviour there, add
install_weak_deps: true to the resource in a recipe for DNF hosts." No field is
emitted. A removal, and a `package` task that gives either option (that is
`unsupported_argument`), get no such note (`tests/ansible_convert.rs`
`package_module_install_gets_the_conditional_weak_deps_note`; golden
`01-converted.report.json` gains the note on its `package` task, statuses
unchanged).

Fixed words in details (OD-R1-4, decided 2026-12-22): a detail may state a
fixed value such as `false` (for example `gpgcheck set to false …` of
`package_trust_allowance_required` on `yum_repository`) only where it describes
the Ansible argument's meaning accurately (any YAML spelling of the boolean
false) and cannot be read as the content of the conversion result; there the
task is `unconverted` and no resource is emitted, so the detail describes the
input, not what Sinter writes.

### 5.9 Mode

Accepted: a quoted string of 3–4 octal digits (`"644"`, `"0644"`, Ansible reads
it as octal) and a plain YAML 1.1 octal integer with a leading zero (`0644`).
Emitted as four digits (`"0644"`). Refused (`unsupported_value`): plain decimal
integers (`644` is decimal 644 = `0o1204` to Ansible — almost always a
mistake), symbolic modes (`u=rw`), `preserve`, `0o` prefixes, anything else.

### 5.10 Cross-task checks

Sinter allows one resource per path / package / unit / account / sysctl key.
A task that would declare the same object as an earlier converted one is
`unconverted` (`duplicate_target`, detail = object kind), **and so is the
earlier one** (`duplicate_target`, detail `declared again by a later task`):
converting only the first would declare a state the playbook does not end
with. Every candidate resource is loaded with Sinter's recipe loader before
it is accepted (together with the converted handlers and the account
resources it depends on); a refusal makes the task `unconverted`
(`sinter_validation_failed`, the loader message without values). At the end,
all resources are loaded together; if that fails (two objects valid alone but
conflicting, for example a `copy` onto the drop-in path a `sysctl` resource
owns), the items are re-added in source order and every item whose resources
do not load with the earlier ones is taken out (`sinter_validation_failed`,
`conflicts with an earlier converted resource: …`).

A converted `file`, `directory` or `ini_file` resource whose `owner`/`group`,
or a `user` whose `group`/`groups`, names an account that an earlier converted
`user`/`group` resource creates, gets `depends_on` that resource (Ansible
creates it first because tasks run in order; Sinter's plan defers the account
lookup only for a declared dependency).

## 6. Output

### 6.1 Recipe

- A YAML recipe (`version: 1`, `resources`, `handlers`), all strings
  double-quoted, generated ids `pkg-`, `file-`, `dir-`, `link-`, `svc-`,
  `user-`, `group-`, `sysctl-`, `ini-`, `merge-`, `hostname-`, `timezone-`,
  `kmod-`, `repo-`, `dnfmod-`, `handler-` + a slug of the object,
  `-2`, `-3`, … on collision.
- A header comment: candidate, not applied, source file name and SHA-256,
  report name, the status counts, `INCOMPLETE` when not complete, and the
  play notes (for example "run with --sudo").
- Every item appears in source order as a comment
  `# [<index>] <file>:<line> <kind> "<name>" (<module>) <STATUS>[: <reason codes>]`
  above its resource(s), or alone when unconverted. Values are never shown in
  comments.

### 6.2 Report (`sinter-ansible-convert-report/1`, JSON)

Top-level keys: `schema`, `source` (`file` = file name only, `sha256`),
`recipe` (file name), `recipe_sha256`, `complete` (bool), `summary`
(`items`, `converted`, `partial`, `unconverted`, and per kind), `validation`
(`"passed"`), `play_notes` (code, text), `items`, `semantic_notes` (fixed
texts: handler timing, fail-fast, no variable precedence, no Jinja2,
candidate only), `next_steps`.

Each item: `index` (1-based, source order), `kind` (`task`, `handler`,
`role`, `block`, `include`, `import_playbook`), `play` (1-based), `section`
(`pre_tasks`, `tasks`, `post_tasks`, `handlers`, `roles`, `playbook`),
`line`, `name` (or null), `module` (or null), `status`, `ids` (the
generated resource ids, or the handler id for a handler; empty when
unconverted), `reasons` (`code`, `detail`), `notes`
(`code`, `text`). No argument value appears anywhere in the report (argument
names only); the content of a `password`, a tagged value or a file is never
copied into it.

### 6.3 Determinism

No time, host, user, absolute path or Sinter version in either file; maps are
emitted in a fixed order; ids depend only on the input. Converting the same
input twice gives byte-identical recipe and report (tested).

## 7. Validation and publication order

1. Read and check the input (§3); refuse on error, nothing written.
2. Convert; each candidate resource (with the handlers it notifies) is
   loaded alone with `bundle::load_source` in a private temporary directory
   under the output directory (mode 0700, removed afterwards).
3. The whole recipe is loaded the same way and must give exactly the
   generated resource and handler ids; otherwise exit 5, nothing written.
4. The report is written first (new file, 0600), then the recipe. If the
   recipe cannot be written, the report stays and the error says so (exit
   5); the report is never removed. The report is first because it is what
   says the recipe is incomplete.

The loader check is the same code `sinter validate <recipe>` runs (without
`--vars-file`, `--inventory` or plugins). The user still runs `sinter
validate`, then `sinter plan --sudo …` against a host, reviews, and only then
`apply` and `audit`.

## 8. Test corpus and metrics

`tests/fixtures/ansible/` holds synthetic playbooks written for this work (no
third-party playbook), each with a golden recipe and a golden report.
`tests/ansible_convert.rs` checks: exact golden equality (zero
mis-conversions on the corpus), determinism (two runs byte-identical),
conservation (every task/handler/role/include of the input, counted
independently from the YAML, is in the report exactly once, and every
converted or partial item's resources are in the recipe: zero unreported
drops), that every generated recipe passes the recipe loader, refusal of
abnormal input (limits, anchors, duplicate keys, multiple documents, task
lists, non-UTF-8, oversized files) and the CLI contract (exit codes, no
overwrite, mode 0600, report-before-recipe).

Metric definitions follow Phase 0 §2.7: mis-conversions (a task reported
`converted` whose resource does not have the same meaning) — target 0;
unreported drops — target 0; conversion rate — informative only.

## 9. Not in the MVP (future work)

`template` (Jinja2 subset check against `syntax: 2`),
`cron` entries, simple `when` → `when` with a closed
fact table, literal `loop`, roles and static imports, inventories and
`group_vars`, per-task opt-in to `command`, several plays → bundle.
