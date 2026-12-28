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

- Not an Ansible-compatible engine. No Jinja2 is evaluated (since v1.25.0 a
  plain reference to a literal is looked up, §4.3), no module is run, no Python, no `ansible-playbook`, no AI API.
- No host is contacted. `plan`, `apply` and `audit` stay with the user.
- Nothing is converted to `command` (or any generic resource). There is no
  option to do so in the MVP; such tasks are reported `unconverted`.
- No network access; no include, import, role or `vars_files` is followed.

## 2. Command line

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE.yaml> [--report <REPORT.json>]
                       [--firewalld-plugin [--plugin-root <DIR>]]     (v1.25.0, §5.23)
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
| module key | Exactly one; see §5. Its arguments are a map or, since v1.25.0, `key=value` text (§4.5). None: `no_module`; more than one: `multiple_modules`. |
| `notify` | Converted to `notify` when every named handler is converted; otherwise the resource is emitted without the unknown names and the task is `partial` (`notify_dropped`). Note `handler_runs_at_end_of_apply` (Ansible flushes handlers after `pre_tasks`, roles/`tasks` and `post_tasks`; Sinter runs them once at the end of apply). |
| `no_log: true` | `sensitive: true` (note `sensitive_from_no_log`). |
| `become: true` | Note `become_run_level`. `become: false` inside a `become: true` play: `unconverted` (`become_disabled`). |
| `become_user` | `root` only; otherwise `unconverted` (`become_user_not_root`). |
| `tags` | Note `tags_dropped` (Sinter has no tags; use `--skip-resource`). The special tag `never` (task does not run by default): `unconverted` (`tag_never`). |
| `register` | Resource emitted, task `partial` (`register_not_converted`): Ansible result fields have no Sinter equivalent; every consumer uses Jinja2 and is unconverted anyway. |
| `when` | (v1.25.0) Conditions on the OS only, §4.8 → `when:` on every resource of the task. Nothing gets a `depends_on` on a conditional account, because a skipped one would block it. Anything else, and every condition with `gather_facts: false`: `unconverted` (`conditional_not_converted`). |
| `loop`, `with_items`, `with_list`, `with_dict`, `loop_control` | (v1.25.0) Written out when the list is literal, §4.3.2; otherwise `unconverted` (`loop_not_converted`, detail = why). |
| other `with_*`, `until`/`retries`/`delay` | `unconverted` (`loop_not_converted`). |
| `block` / `rescue` / `always` | (v1.25.0) A block that only groups tasks: §4.6. Otherwise the block is `unconverted` (`block_not_converted`), and so is every task inside it (`inside_block`), recursively, so each is counted. When the whole play is unconverted for a play-level reason (for example `become_user_not_root`), nested tasks carry that reason instead. `rescue`/`always` without `block`: `unsupported_keyword`. |
| `include_tasks`, `import_tasks`, `include_role`, `import_role`, `include` | `unconverted` (`include_not_followed`). Nothing is read. |
| `import_playbook` (top level) | `unconverted` (`import_playbook_not_followed`). |
| `action`, `local_action`, `args` | `unconverted` (`unsupported_keyword`). |
| every other keyword (`delegate_to`, `run_once`, `environment`, `changed_when`, `failed_when`, `ignore_errors`, `check_mode`, `async`, `vars`, …) | `unconverted` (`unsupported_keyword`, detail = keyword). |

### 4.3 Jinja2 and variables

Jinja2 is never evaluated, rewritten or partly converted. Any `{{`, `{%` or
`{#` in a converted keyword, and any in a module argument that §4.3.1 does not
look up, makes the task `unconverted` (`jinja_template`, detail = why; variable
names may be shown, values never). The `template` module: §5.19.

#### 4.3.1 Literal references (v1.25.0)

In the module arguments of a task or handler, and in the list of a loop,
`{{ name }}`, `{{ name.key }}` and `{{ name['key'] }}` are replaced by the
literal the playbook gives them. This is a lookup in the playbook text
(`src/convert/ansible/vars.rs`), and it fails closed:

- `name` is the loop variable (§4.3.2) or a key of the play's `vars`. A play
  variable is used only when nothing in the playbook can set it with a higher
  precedence: the play has no `vars_files` and no `roles`, no task, handler or
  block entry is an include or import, `set_fact`, `include_vars`, `action` or
  `local_action`, no `import_playbook` stands before the play, and no task
  registers that name. Inventory, `group_vars` and `host_vars` have a lower
  precedence than play vars. `--extra-vars` cannot be seen: the item carries the
  note `play_vars_resolved`.
- Filters, operators, calls, tests, indexes (`[0]`), whitespace control,
  statements and comments are not read. Names Ansible or Jinja2 define
  (`omit`, `hostvars`, `inventory_hostname`, …) and a dotted key that is a
  Python dict method (`m.items`) are refused.
- A name with a part that says it is a secret (`password`, `token`, `secret`,
  `private_key`, `vault`, …) is refused, so that the value does not spread into
  the recipe. The `password` of a `user` task is not looked up at all (§5.5).
- A value is a text, a decimal integer or a boolean, or a list or map of them
  where the whole argument is the reference. Refused because ansible-core
  versions differ (template results are text up to 2.18 and keep their type
  since 2.19): octal and other integers, floats, timestamps and null written
  without quotes, a boolean inside a longer text, and a text ansible-core up to
  2.18 could read as a Python literal (`[…]`, `{…}`, `True`, `False`).
- Bounds: 8 variables deep, 4 MiB of resolved text and nodes per playbook.

The resolved arguments then go through the same mapping (§5) as written ones.

#### 4.3.2 Loops (v1.25.0)

A `loop`, `with_items` (one level flattened, as Ansible), `with_list` or
`with_dict` (also `loop: "{{ name | dict2items }}"`, the one filter that is
read) over a literal list or map is written out: one conversion per iteration,
in order, note `loop_expanded`. `loop_control` may hold `loop_var` and
`label` (display only). At most 2,000 iterations per playbook. An empty list is
reported (the task does nothing). A task is converted as a whole: the first
iteration that cannot be converted makes the task `unconverted`, its reasons end
with `loop item <n>`, and no resource is written.

`ini_file` iterations on one file that differ only in the setting become one
resource with all `settings` (note `ini_settings_merged`), since a recipe
declares each file once; the same key twice stays `duplicate_target`.

### 4.4 Handlers

A handler converts to a Sinter handler only when it is `service`,
`systemd` or `systemd_service` (short or `ansible.builtin.` name) with `name`
and `state: restarted` (`action: restart`) or `state: reloaded`
(`action: reload`), and optionally `daemon_reload` (note: Sinter reloads the
manager itself before a handler when a unit input changed). Anything else
(another module, `enabled`, a keyword other than `name` and `listen`, the
module and `daemon_reload`) is `unconverted`. (v1.25.0) `listen` names the
handler as well; a `notify` reaches every handler with that name or topic, and
is `partial` (`notify_dropped`) when one of them is not converted. In a loop
`notify` is resolved per item. Two handlers with the same name:
both `unconverted` (`duplicate_handler_name`). The handler `name` is the key
`notify` uses (exact string match, as Ansible).

### 4.5 `key=value` arguments (v1.25.0)

`dnf: name=httpd state=present` is read as Ansible's `parse_kv` reads it, for
tasks and for service handlers. Values are texts; `yes`, `no` and numbers stay
usable where a boolean or a number is needed. A mode is octal, as if quoted.
Text that is not certainly split the same way is `unconverted`
(`free_form_arguments`): free text, a backslash, a tab, a quote inside a value,
an open `{{`, or a key given twice.

### 4.6 Blocks that only group tasks (v1.25.0)

A block with no keyword but `name`, `when`, `tags`, `become`, `become_user`,
`become_method`, `no_log` and `ignore_errors` hands these to its tasks, as
Ansible does: conditions and tags are added to those of the task, for the
others the task's own value counts. The tasks are then converted on their own.
The block itself is `converted` (note `block_flattened`) only when every task
in it is; otherwise it is `partial` or `unconverted`
(`block_tasks_incomplete`). `rescue`, `always` and any other keyword: §4.2.

### 4.7 Symbolic modes (v1.25.0)

`u=rw,g=r,o=r` or `a=rx`: a mode that sets user, group and others with `=` does
not depend on the mode the file has and is written as four octal digits. `+`,
`-`, `X`, `s`, `t` and a class left out are refused as before.

### 4.8 Conditions on the OS (v1.25.0)

| Ansible | Sinter | Note |
|---|---|---|
| `ansible_os_family` `==`, `!=` `'RedHat'`, `'Debian'` | `facts.os.family` | `when_os_family` |
| `ansible_distribution` `==`, `!=` a name of the table in `forms.rs` (AlmaLinux, CentOS, Debian, Fedora, OracleLinux, RedHat, Rocky, Ubuntu) | `facts.os.id` | `when_os_release` |
| `ansible_distribution_major_version` `==`, `!=` a quoted number; with `\| int` also `>`, `>=`, `<`, `<=` and a plain number | `facts.os.version_major` | `when_os_release` |

The facts may also be written as `ansible_facts['…']` or `ansible_facts.…`.
Several comparisons may be joined with `and`, `or` or a list. Parentheses,
`not`, `in`, other facts and other names leave the condition
`unconverted`, and with it the task.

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
an `apt` task runs as dnf on a RHEL host instead of failing). (v1.25.0) `absent` is `partial`
(`package_dependents_not_removed`): Ansible removes dependents too, Sinter
removes exactly the package and refuses when others depend on it. Until then
it was a note (`package_absent_exact`); on Rocky Linux 9 the removal of
`httpd` then failed although the result said "converted".

### 5.2 `copy` → `file`

| Argument | Rule |
|---|---|
| `dest` | Required, absolute. (v1.25.0) With a trailing `/` it names a directory, and the file name of `src` is added, as Ansible does; without such a name (`content`): `dest_is_directory`. |
| `content` | One of `content` and `src` (both: `unsupported_argument`). A string (a plain scalar that YAML 1.1 reads as non-string, a list or a map — which Ansible would serialise — is `unsupported_value`). Written verbatim. |
| `src` | (Phase 2-B) Looked up the way Ansible does for a play task: `<playbook dir>/files/<src>` (not added again when `src` starts with `files/`), then `<playbook dir>/<src>`; an absolute `src` as written. The first that exists must be a regular file, not a symbolic link (`copy_src_symlink`), directory (`copy_src_directory`, also for a trailing `/`) or other kind (`copy_src_not_regular`), and must not start with `$ANSIBLE_VAULT` (`copy_src_vault`: Ansible decrypts it). Emitted as `source`, relative to the recipe's directory (`../` where needed) or the absolute path as written; note `copy_src_resolved` (the file is read when Sinter runs, not now). Nothing found: `copy_src_not_found`; `.`/`..`/empty parts, `~`, braces, backslashes or control characters: `copy_src_path`; an unreadable candidate: `copy_src_unreadable`; the library entry without directories: `copy_src_not_resolved`. Only the file's kind and its first 14 bytes are read; no content reaches the recipe or report. |
| `owner`, `group` | Strings (a numeric id is `unsupported_value`). |
| `mode` | §5.9. |
| `force` | `true`/omitted: same as Sinter (replace when different). `false`: `unconverted` (`copy_force_no`; Sinter has no "create only"). |
| `backup: true` | `partial` (`backup_not_converted`: no timestamped copy; consider the recipe's `backup.paths`). |
| `validate` | (Phase 2-B) `validate: { program, args }` when the command is plain words separated by spaces (`[A-Za-z0-9_./=:,@+-]`; `validate_syntax` otherwise: quotes, tabs, shell characters), the program is absolute (`validate_program_not_absolute`: Ansible searches PATH) and `%s` is the last word and nowhere else (`validate_placeholder`); Sinter appends its staged file as the last argument, as Ansible substitutes `%s`. Note `validate_converted`. Never dropped. |
| others | `unconverted`. |

Notes: `parents_not_created` only for a `dest` with a trailing `/` (corrected in
v1.25.0: Ansible's copy creates that directory, but refuses a plain `dest`
whose parent is missing, as Sinter does), `new_file_mode_default` when `mode` is omitted
(the mode of a new file is each tool's default).

(v1.25.0) A `dest` outside `/etc` needs no remark about SELinux. In development R1 it was
`partial` (`selinux_type_not_set`), also for a file that `ini_file`, `lineinfile` or `blockinfile` may create. Ansible
gives a new file the SELinux type the policy names for its path; Sinter then left it the type
of its directory. On Rocky Linux 9 a page below `/srv/www` kept `var_t` and nginx answered 403.
Since R2 the engine gives a new file the type of the policy too
([r2-files.md](../v1.25.0/r2-files.md)), so the reason was removed. The converter writes no `restorecon` command: it
never writes a command by itself.

### 5.3 `file` → `directory` / `link` / `file`

| `state` | Rule |
|---|---|
| `directory` | `directory` with `path`, `owner`, `group`, `mode`. `recurse: true` → `unconverted` (`recursive_not_supported`). Note `parents_not_created` (Ansible creates intermediate directories, Sinter does not by default and `parents: true` would give them other metadata). |
| `link` | `link` with `path` and `target` = `src` (required). `owner`/`group`/`mode` → `unconverted` (`link_attributes`, Ansible changes the target through `follow`). `force` → note `link_force` (Sinter never replaces a non-link). Note `link_src_not_checked` (Ansible refuses a missing `src` without `force`; Sinter creates the link). |
| `absent` | (Phase 2-B) `file { path, state: absent }` with only `path`/`state` (else `unsupported_argument`). Sinter removes a regular file and refuses any other kind, where Ansible would remove a directory tree or a link — a refusal, never a different removal. (v1.25.0, finding IA-02) Therefore `partial` (`removes_regular_file_only`): the kind is known only on the host. When the play names a path below it, or it ends with `/`, it is a directory: `unconverted` (`directory_removal_not_supported`), no resource. |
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
| `remove: true` (absent) | `partial` (`home_not_removed`, the detail says that the home directory stays). `force: true` → `unconverted`. |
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
| `state` | `present`; (Phase 2-B) `absent` → `{ name, state: absent }`, `partial` (`sysctl_absent_file_differs`, detail the file: Ansible removes the line from `/etc/sysctl.conf` or `sysctl_file`, Sinter only its own drop-in, so a line there still counts). `value` or `sysctl_set` with `absent` → `unsupported_argument`. |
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
| `^KEY=`, `^KEY ` | (v1.25.0) The same `key_value`, but `partial` (`lineinfile_key_match_wider`): the regexp meets only lines without a blank before the separator, Sinter also the others. Refused with `state: absent`, where it would remove more than Ansible. |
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
`/etc/cron.d` file would remove what Ansible keeps. The reason names the two
ways that fit a new recipe: `systemd_timer`, or a file of its own in
`/etc/cron.d`.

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

### 5.19 `template` → `file` (v1.25.0)

A `template` task is converted only when its template needs no Jinja2. The
file is looked up like a `copy` `src` (§5.2), in `templates/<src>`, then
`<src>` beside the playbook, with the same refusals (Vault, special files).

| Template | Mapping |
|---|---|
| no `{{`, `{%`, `{#` | `file` with `source` = the template itself (note `template_static`) |
| every expression is a literal reference (§4.3.1), the loop item included | `file` with `content` = the text Ansible writes (note `template_rendered`) |
| anything else | unconverted (`template_not_converted`, detail = the variables, statements, comments or expressions it uses; names only) |

Also unconverted: a `#jinja2:` first line, carriage returns (Ansible rewrites
line ends), a boolean value (Jinja2 writes `True`), a text that is not UTF-8 or
is larger than 256 KiB, an unreadable or symbolically linked file, and a
rendered text that `discover`'s content rules would withhold, because it could
hold a secret. Options such as `trim_blocks`, `newline_sequence` or
`variable_start_string` are `unsupported_argument`. The other arguments are
those of `copy`.

### 5.20 `authorized_key` (`ansible.posix.authorized_key`) → `directory` + `file_merge` (v1.25.0)

One `file_merge` `merge: line` with `create: true`, owner = the user and mode
0600 per public key line, and (unless `manage_dir: false`) the `.ssh`
`directory`, owner = the user, mode 0700, once per user. Runs of blanks outside
of options become one blank, as Ansible writes the line.

| Argument | Mapping |
|---|---|
| `user` | the owner and the path: `home` of a `user` task converted before, `/root` for root, otherwise `/home/<user>` and partial (`authorized_key_home_assumed`), because Ansible asks the host |
| `key` | public key lines only; a URL, a lookup, a private key or any other text is unconverted (`unsupported_value`) |
| `path` | the file; outside a `.ssh` directory only with `manage_dir: false` (`authorized_key_manage_dir`) |
| `state: absent` | unconverted (`authorized_key_removal`): Ansible removes the key whatever its comment and options are, an exact line would leave such a key usable |
| `exclusive: true` | unconverted (`authorized_key_exclusive`) |
| `key_options`, `comment`, `validate_certs`, `follow` | unconverted (`unsupported_argument`) |

A line with the same key and another comment or other options is not replaced;
the note `authorized_key_exact_line` says so.

### 5.21 Hints for modules without a mapping (v1.25.0)

`unsupported_module` has a fixed detail for frequent modules: what to use
instead (`firewalld`: the first-party plugin, whose resources the converter
does not write because the recipe would not load without the installed plugin),
or that Sinter has no resource.

### 5.22 `sudoers` (`community.general.sudoers`) → `file` (v1.25.0)

`state: present` becomes `/etc/sudoers.d/<name>` with the exact text the module
writes, mode `0440`, and `validate` with `/usr/sbin/visudo -cf` unless the task
says `validation: absent` (note `sudoers_file`). `state: absent` removes the
file. A name with other characters than letters, digits, `_` and `-` (sudo
skips a name with a dot) and values that the module would write in another form
are `unconverted`. The rule is the
one the playbook gives; the converter does not judge how wide it is.

### 5.23 `firewalld` (`ansible.posix.firewalld`) → `firewalld.*` (v1.25.0)

Only with `--firewalld-plugin`. The recipe then has `plugins: firewalld 0.3.0`
and every check of §7 loads it with the installed, trusted plugin
(`--plugin-root`, else the user's root). Not installed: exit 2 before anything
is written. No trust is added or changed by the converter. The plugin always
declares the running and the permanent configuration, and always a zone:

| Task | Rule |
|---|---|
| `permanent` and `immediate` | `converted` |
| `permanent` only | `partial` (`firewalld_running_changed_too`) |
| not `permanent` | `unconverted` (`firewalld_runtime_only`): a rule meant to go with the next reload would stay |
| no `zone` | `partial` (`firewalld_zone_assumed`, `public`); for an interface or a zone alone `missing_argument` |
| a port range | `firewalld.port_range`; with `disabled` `unsupported_value` |
| `zone` alone with `present`/`absent` | `firewalld.zone` |
| `rich_rule`, `masquerade`, `forward`, `port_forward`, `icmp_block`, `icmp_block_inversion`, `target` | `firewalld_no_resource_type` |
| `timeout` other than 0, two objects in one task | `unconverted` |

Notes `firewalld_must_run` and `firewalld_connection_risk`; the play note
`firewalld_plugin_needed` names the types that need a mutate permission.

### 5.24 SELinux rules: `sefcontext`, `seport`, `restorecon` (v1.25.0)

| Task | Rule |
|---|---|
| `sefcontext` with `target`, `setype`, optional `ftype` | `selinux_fcontext`, always `partial` (`selinux_target_of_policy_refused`): a target that covers rules of the policy with another type, or reaches a `.ssh` directory, is set by Ansible and refused by Sinter in `plan`. Which ones depends on the policy of the host. Note `selinux_existing_files`: the rule alone labels no file, in both tools |
| `sefcontext` `state: absent` with `setype` | `converted`; both remove the local rule whatever its type |
| `sefcontext` `state: absent` without `setype` | `partial` (`selinux_equivalence_not_removed`): Ansible also removes a substitution of the path |
| `substitute`; `seuser`, `selevel` | `unconverted` (`selinux_equivalence`; `selinux_type_only`) |
| `seport` `present`, `tcp` or `udp` | one `selinux_port` per port or range, always `partial` (`selinux_port_of_policy_refused`): the same difference; for ports it is the usual case (8080) |
| `seport` `absent` | `partial` (`selinux_port_absent_any_type`): Ansible looks for the type too |
| `reload: false`, `ignore_selinux_state: true`, `local: true` with `present`, `sctp`, `dccp`, `<<none>>` | `unconverted` (`unsupported_value`) |

`command` or `shell` with `restorecon` becomes `relabel: true` of the rule, and
no resource of its own, only when all of this holds: it is the item right after
a converted `sefcontext` task; `-R` or `-r` with no other options than `i`, `v`,
`x`; one plain path that is the fixed part of the rule's `target`; the same
`when`; no loop, `notify`, `chdir`, `creates` or refused keyword; and the
loader accepts the rule with `relabel` (so never a tree of the system). With `-x`
it is `converted`, without it `partial` (`selinux_relabel_one_file_system`).
The note `selinux_relabel_in_rule` explains the item without an id. If the rule is
taken out by a later check, the command is `unconverted` too. A task between the
two prevents it: a file written there would be labelled too early.

### 5.25 `get_url` → `file` with `url` and `sha256`; `unarchive` (v1.25.0)

Converted only when the task holds an address that `file` accepts (the loader's
own check: `https`, no query, no user) and `checksum: sha256:<64 digits>`.
Otherwise `unconverted`, and the reason says what to add:
`download_checksum_missing`, `download_checksum_unsupported`,
`download_url_refused`, `download_request_option` (the name of the argument,
never its value), `download_certificate_unchecked`, `dest_is_directory`,
`download_package_trust` (package manager files, which `file` refuses only at
`plan`). `force`, `timeout` and `use_proxy` do not change the end state when the
digest is fixed; the note `download_limits` names the limits of Sinter. `backup`
and a path outside `/etc` are `partial` as for `copy`.

`unarchive` is always `unconverted` (`unarchive_not_equal`). Its documentation
requires an existing `dest`, into which it merges, and it knows no digest;
Sinter's `directory` with `archive` makes a directory that must not exist and
needs the digest. No argument of the task supplies either. The reason names the
resources to write for the form of the task (archive on the controller, on the host,
at an address, not a tar).

### 5.26 `user` `expires` (v1.25.0)

Ansible takes seconds since 1970, drops the time of day in UTC and writes the day
into the shadow file; a negative value removes the expiry. The converter does
the same arithmetic on a literal whole number: `expires: "YYYY-MM-DD"` or
`never` (note `user_expires_day`). A day that is not after the present UTC day is
`unconverted` (`user_expires_past`), for Sinter would refuse it and `expired`
must be somebody's decision. This is the only rule that reads the clock.

`password_expire_min`, `_max`, `_warn` and `_account_disable` become `min_days`,
`max_days`, `warn_days` and `inactive_days` of `password_aging` (note
`user_password_aging`): the same numbers for the same fields of the shadow record,
`-1` for an empty field, and only the named ones. Accepted are whole numbers from -1 to
2147483647. Both for `root`, and an `expires` with a day for `root`, are
`unconverted` (`user_root_never_expires`), because Sinter always refuses them.

### 5.9 Mode

Accepted: a quoted string of 3–4 octal digits (`"644"`, `"0644"`, Ansible reads
it as octal) and a plain YAML 1.1 octal integer with a leading zero (`0644`).
Emitted as four digits (`"0644"`). Refused (`unsupported_value`): plain decimal
integers (`644` is decimal 644 = `0o1204` to Ansible — almost always a
mistake), symbolic modes other than those of §4.7 (`u=rw`, `g+w`), `preserve`, `0o` prefixes, anything else.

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

(v1.25.0) A `service` gets `depends_on` the package with the name of its unit
among the packages converted before it, else all of them. Without it `plan` on
a new host fails ("service unit … was not found"), although `apply` works. A
package with another `when` than the service is left out: a skipped one would
block the service. Seen in the comparison on a real host.

## 6. Output

### 6.1 Recipe

- A YAML recipe (`version: 1`, `resources`, `handlers`), all strings
  double-quoted, generated ids `pkg-`, `file-`, `dir-`, `link-`, `svc-`,
  `user-`, `group-`, `sysctl-`, `ini-`, `merge-`, `hostname-`, `timezone-`,
  `kmod-`, `repo-`, `dnfmod-`, `fcontext-`, `seport-`, `handler-` + a slug of the object,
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
(`items`, `converted`, `partial`, `unconverted`, per kind, and since v1.25.0
`levels`: `written`, `same_meaning`, and the two the converter cannot answer,
`purpose_reached` and `confirmed_on_host`, always `not_checked`), `validation`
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

(Exception since v1.25.0: whether an `expires` lies in the past, §5.26.)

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

Since v1.25.0 the conversion rate is measured on the cases of
`release/ansible-cases.json`, taken from official Ansible sources
([ansible-convert.md of v1.25.0](../v1.25.0/ansible-convert.md)). They are
measured from a local copy of the sources; no text of them is stored here.

## 9. Not in the MVP (future work)

`template` resources with recipe variables (Jinja2 subset check against `syntax: 2`),
`cron` entries, roles and static imports, inventories and
`group_vars`, per-task opt-in to `command`, several plays → bundle.
