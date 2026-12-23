---
name: sinter-recipe
description: "Write, review or fix a Sinter recipe (YAML or TOML). Covers the top-level fields, variables, includes, the common resource fields, loops, when / depends_on / register, handlers (service, ca_trust, command, plugin), templates and interpolation, expressions, env, targets, backup, plugins, allow_writable_parents and the strictness rules. Use when drafting a recipe, explaining a validation error (exit 2), or checking that a recipe uses only real Sinter syntax."
license: Apache-2.0 OR MIT
---

# Sinter recipes

Japanese: [references/ja.md](references/ja.md).
Field lists of each resource type: `sinter-resource-reference`. Several
recipes and inventories: `sinter-bundle`.

## Skeleton

```yaml
version: 1                       # required; the only value

vars:                            # optional
  port: { value: 8080 }
  token: { value: "placeholder", sensitive: true }

include: [common.yaml]           # optional; relative to this file

resources:
  - id: motd
    type: file
    with:
      path: /etc/motd
      content: "managed by sinter\n"
      mode: "0644"

handlers: []                     # optional
```

Allowed top-level fields: `version`, `vars`, `include`, `resources`,
`handlers`, `targets`, `backup`, `env`, `plugins` (v1.9.0+) and `probes`
(v1.18.0+). Anything else is a schema error (exit 2). `targets`, `env`,
`plugins` and `probes` are allowed only in the recipe that is run, not in an
included file. The top-level `allow_writable_parents` (added in v1.16.0) was
removed in v1.22.0 for the resource-level `accept_risk: [writable-parent]`;
the old key is a load error naming the new form.

## Variables

- `value` is a literal; variables never reference other variables.
- `sensitive: true` redacts the value and everything derived from it in all
  output. It does **not** encrypt the recipe: a value written there stays
  plaintext. Use an encrypted secret instead (see `sinter-security`).
- `required: true` (v1.10.0+): a variables file must supply the value;
  `value` still gives the type. Not combinable with `sensitive: true`.
- A variables file (`--vars-file`, v1.6.0+) can override declared,
  non-sensitive variables per run, group or host (see `sinter-bundle`).
- An undeclared variable used by a template is refused by `validate`
  (v1.16.0+).

## Resources: common fields

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Unique across resources and handlers. |
| `type` | yes | A built-in type or `<plugin>.<name>` from an enabled plugin. |
| `with` | yes | Type-specific; unknown fields are schema errors. |
| `when` | no | Boolean expression (string). False: skipped. |
| `loop` | no | List; one instance per item, `{{ item }}`; ids `id[0]`, `id[1]`, ... |
| `depends_on` | no | Ids that must complete first. A loop instance is named `id[N]`. An entry may be `{ id: x, allow_skipped: true }` (v1.18.0+). |
| `notify` | no | Handler ids, run once at the end of apply if this resource changed. |
| `sensitive` | no | Redact this resource's values. |

Resources run in declaration order, subject to `depends_on`. The first
failed or indeterminate resource stops the run (fail-fast); the rest are
`blocked`.

## Conditions, registers and dependencies

| Situation | Result |
|---|---|
| `when` is false | `skipped_by_condition`; evaluated before dependencies. |
| A dependency was skipped by its `when` | The dependent is **blocked**, unless its own `when` is false first or the entry says `allow_skipped: true` (v1.18.0+). |
| A `command` skipped by `creates` / `removes` | Satisfied for dependents; its register says `executed: false`. |
| `when` reads the register of a producer that was skipped | v1.18.0+: no error; the register exists with `skipped: true` and null fields (comparing null is an error), and the reader is blocked by its dependency on the skipped producer (runs with `allow_skipped: true`); before: error (`undefined register`). |
| In plan | Commands do not run, so a `when` reading a register is unknown. |

- A resource reading `registers.<x>` must list `x` in `depends_on`
  (`validate` enforces it). If `x` is release-specific, repeat its condition
  first: `when: "facts.os.version_major < 10 && registers.x.exit_code == 1"`.
- A resource that only needs release-specific steps to have run should be
  declared after them, not depend on them.

Registers on every type (v1.18.0+):

- `with.register` on all 22 built-in types (not plugin types or handlers).
  Fields: `status`, `changed`, `skipped`, `reason` (null or a code), and per
  type `observed.<f>` (before) / `result.<f>` (after): `file` / `template`
  `kind`, `sha256`; `directory` `kind`; `link` `kind`, `target`; `package`
  `installed`; `service` `active_state`. `command` keeps its fields. An
  unknown field is a load error (exit 2), also for `command`.
- Plan knows `observed.*` (Unknown when an earlier planned change may alter
  it), predicted `changed` and skips; `result.*`, a running resource's
  `status` and command output are Unknown. Audit knows only `observed.*`.
  Plan and audit never run a command for a register.
- A skipped producer has `skipped: true` and null `observed` / `result`;
  test `registers.<n>.skipped` before comparing nullable fields.
- `register_limit_bytes` (command): 1024..1048576, default 65536 (was the
  1 MiB capture limit); longer output is null and incomplete.
- Refused on every approval path, the tunnel included
  (`refused_until_approved_plan_binding`, before contact).

Resource results (v1.18.0+):

- `resources.<id>.status` (`succeeded`, `failed`, `indeterminate`,
  `skipped`, `guard_satisfied`, `blocked`), `resources.<id>.changed`
  (boolean) and `resources.<id>.skipped_reason` (`"when_false"` or null).
  No other field. The id must be listed directly in `depends_on`; not a loop
  instance or a plugin-expanded resource. Allowed in `when`, `with` values
  and template bodies; refused in `changed_when`.
- Test a skip with `resources.<id>.status == "skipped"`, never with
  `skipped_reason == "when_false"` (null when not skipped; comparing null
  with a string is an error). Use `(resources.<id>.skipped_reason ?? "")` if
  the reason is needed.
- In plan, skip / blocked / guard are known and `changed` is predicted; the
  `status` of a resource that will run is Unknown (`apply_time_value`), so
  a condition on it is unknown (`?`) in plan. Audit reports such a resource
  `not_auditable`.
- `allow_skipped: true` accepts only a `when` skip of that dependency;
  failed, indeterminate, blocked and unknown still block.
- In a `when`, known incompatible types (`resources.a.changed == "yes"`) and
  non-boolean operands or conditions are load errors (exit 2). A `when` that
  fails in plan makes only that resource `failed` (its dependents blocked,
  the rest planned, exit 4).
- Refused on every approval path (`refused_until_approved_plan_binding`,
  before contact): `plan --approval-request`, `sinter approve`, `apply
  --approval` and the tunnel. Use plain `plan` / `apply`.

## Expressions and interpolation

- `{{ expression }}` inside strings. A field that is exactly one token keeps
  the typed value (an integer stays an integer).
- Inputs: `vars.<name>`, `facts.hostname`, `facts.os.name`,
  `facts.os.family`, `facts.os.version`, `facts.os.version_major` (v1.5.1+,
  integer), `facts.arch`, `registers.<name>.<field>`, `item`,
  `result.<field>` (in `changed_when`), `template.<name>` (templates),
  `resources.<id>.<field>` (v1.18.0+, see above).
- Facts added in v1.18.0: `facts.os.id`, `facts.os.id_like` (list),
  `facts.kernel.release`, `facts.kernel.version`, `facts.cpu.count`,
  `facts.memory.total_bytes`, `facts.swap.total_bytes`,
  `facts.swap.free_bytes`, `facts.virtualization.type`,
  `facts.virtualization.container`, `facts.boot.firmware`,
  `facts.uptime_seconds`, `facts.boot.id`. One the target does not give is
  unknown (`fact_unavailable`), never false (an expression stays unknown while
  its result depends on it): plan shows unknown, apply fails that resource
  before changing it, audit reports an error for it (in `when`, `with` or a
  template body). `--approval` accepts them (its apply reuses the re-plan's
  facts) except `facts.uptime_seconds` and `facts.swap.free_bytes`, which an
  approval cannot bind (`refused_volatile_fact`); since v1.18.0 AB1 the tunnel
  follows the same rule.
- Probes (v1.18.0+): `probes.<name>.<field>` of a probe declared under
  `probes:` (see below). Unavailable is unknown (`probe_unavailable`), never
  `absent`; after a change that may affect it a probe is `probe_stale`
  ("known after apply") unless it says `refresh: on_use`.
- Operators: `==` `!=` `<` `<=` `>` `>=` `&&` `||` `!` and parentheses.
  `&&` / `||` short-circuit. v1.18.0+ adds `in` / `not in`, `??`,
  `is null` / `is not null` and a closed set of functions (`defined`,
  `length`, `lower`, `upper`, `trim`, `starts_with`, `ends_with`,
  `version_compare`, `keys`, `values`, `items`). No bare identifiers.
- `when` and `changed_when` must be strings that yield a boolean; there is no
  truthiness. A comparison with an unknown value is unknown, never guessed.

## Templates

- `template` renders a controller-side `source` file. With the default
  `syntax: 1` only `{{ expression }}` is rendered; Jinja tags (`{% ... %}`,
  `{# ... #}`) are a validation error; use `file` with `source` to publish
  such a file unchanged.
- `syntax: 2` (v1.18.0+) adds `{% if %}` / `{% elif %}` / `{% else %}`,
  `{% for x in list %}` (and `for k, v in items(map)`) with `loop.*`,
  `{# #}`, `{% raw %}`, `-` whitespace control and the filters `default`,
  `join`, `length`, `lower`, `upper`, `trim`, `indent`, `sort`, `items`,
  `keys`, `values`, `quote`, `string`. Conditions must be booleans and
  `{{ }}` output must be a scalar. No include/import/macro/set, no file,
  environment or program access. Body at most 1 MiB; nesting 16; 100,000
  loop iterations; 4 MiB output. Subscripts are literals only
  (`vars.m["a"]`, not `vars.m[vars.k]`): loop over `items(vars.m)` instead.
- `with.vars` values become `template.<name>`. With `syntax: 1` they are
  passed as written: a `{{ ... }}` inside them is not evaluated (`validate`
  warns); use `vars.*` / `facts.*` in the template body instead. With
  `syntax: 2` they are evaluated like other `with` values.
- A `{{ template.<name> }}` that `with.vars` does not define fails
  `validate` (v1.16.0+).

## Handlers

| `type` | Fields | Action |
|---|---|---|
| `service` (default) | `service` (systemd unit), `action` (`restart` or `reload`) | Restart or reload the unit. |
| `ca_trust` (v1.8.0+) | none | Refresh the system CA store with the OS's fixed tool; needs root. |
| `command` (v1.8.0+) | `with: { program, args, timeout_seconds }` | One program, absolute path, static arguments, no shell, 1–3600 s. |
| `plugin` (v1.15.0+) | `plugin`, `op` | One handler operation of an enabled plugin (firewalld 0.3.0 `reload`); must be allowed in the trust file. |

Handlers run once, at the end of an apply that did not stop, in declaration
order, only if a notifying resource changed. Plan and audit never run them.
A failed apply loses the notifications of handlers that did not run.
Sinter runs `systemctl daemon-reload` itself when a managed unit input
changed; a reload is not a restart.

## The `command` resource

`command` runs `program` with exact `args` (no shell). Plan and audit never
run it (plan shows `?`, audit `NOT_AUDITABLE`); every apply runs it again
unless a guard, a false `when` or an earlier failure stops it.

- `creates` / `removes` are execution guards, checked before running.
- `changed_when` is **not** a guard: it only classifies a successful run as
  changed or not. `changed_when: "false"` still runs every apply.
- Prefer a typed resource whenever one exists (`file_merge`, `sysctl`,
  `dnf_repository`, ...). Do not propose a `command` resource to obtain
  behaviour Sinter does not support; say the feature is not supported. A
  `command` resource is an explicit decision of the recipe owner, and its
  effect is known only after a human applies it.

## Other top-level fields

- `env`: default environment for `package` and `command` resources only
  (typically a proxy). `PATH`, `LANG`, `LC_ALL`, `HOME` are reserved.
- `targets: { hosts: [...], groups: [...] }`: inventory hosts this recipe may
  run on. Required with `--inventory`; ignored with `--host` or local runs.
- `backup`: paths copied on the target before apply (see
  `sinter-backup-restore`).
- `plugins: [{ id, version }]`: enables Resource Plugins (see
  `sinter-plugin-development`).
- `accept_risk: [rule, ...]` on a resource (v1.22.0+, beside `with`): an
  administrator allowance for one of the closed rules `package-trust`
  (switching package signature or transport checks off in DNF, RPM or APT
  configuration; `file`, `template`, `file_merge`, `ini_file`,
  `dnf_repository`), `crypto-policy-weaker` (`crypto_policy`; replaces
  `allow_weaker`) and `writable-parent` (publishing or removing a whole file
  whose direct parent other accounts can write to, as root only; replaces the
  top-level `allow_writable_parents`). A literal list only, copied to loop
  items, not on handlers. It takes effect only when the run also passes
  `sinter plan|apply --accept-risk <rule>`; plan lists every use, approvals
  bind it, MCP and the tunnel refuse it. Never add it to make a refusal go
  away: it is the recipe owner's explicit decision to take that risk.
- `probes:` (v1.18.0+): closed, read-only observations, at most 64:
  `path` / `file` / `directory` / `symlink` (`path`; fields `kind`, `uid`,
  `gid`, `mode`, `size`, `mtime`, `empty`, `target`; `read: { max_bytes }`
  gives `content`, `digest: true` gives `sha256`, both sensitive and readable
  only in `when`), `package` / `service` (`name`), `mount` / `free_space`
  (`path`), `postgresql_data_dir` (`path`, `major_version`, `owner`/`group`:
  `state` = `absent` / `empty` / `initialized` / `version_mismatch` /
  `not_empty_unrecognized` / `bad_ownership` / `symlink` / `running`, plus
  `initialized`, `pg_version`; guard initdb with
  `probes.pg.state == "absent" || probes.pg.state == "empty"` and keep
  `creates:`). A probe never runs a command; there is no command, shell or argv
  type. Links are never followed. **Plain `plan` / `apply` / `audit` only**:
  `plan --approval-request`, `apply --approval` and the tunnel refuse a
  recipe with probes (`refused_until_approved_plan_binding`); MCP host tools
  accept them only inside the target's `probe_paths` (empty by default: none;
  `package` / `service` probes are always refused there), only in `when`,
  without `read` / `digest`, and never return a probe value.

## Strictness

- YAML anchors, aliases, merge keys, duplicate keys and non-finite floats are
  rejected; TOML datetimes are rejected.
- Duplicate ids, a handler id equal to a resource id, and two stateful
  resources on the same path are rejected.
- `mode` is a quoted four-digit octal string (`"0644"`).
- Paths are absolute. Parent directories must already exist and pass the
  trust-boundary check, except `directory` with `parents: true` (v1.16.0+).
- `package` has no version pinning; use real package names (dnf refuses
  provides-only names before installing and names the real package).

## Authoring checklist

1. Start minimal; add only what was asked.
2. Use typed resources; check each field in `sinter-resource-reference`.
3. Never write a real secret into a recipe; use `{ secret: <path> }` where the
   type accepts it, otherwise state the limitation.
4. Declare accounts a package creates (`creates_accounts`, v1.16.0+) or as
   `group` / `user` before the package, so plan can defer what depends on them.
5. Validate after every edit (`sinter validate` or `sinter_validate_manifest`).
   If no validator was available, say the recipe was not validated.
