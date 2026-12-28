---
title: Resources
description: The resource model — common fields, ordering, dependencies, notifications.
---

Resources are the unit of desired state. Sinter has 26 built-in types:
`file`, `directory`, `link`, `template`, `command`, `package`, `service`,
[`systemd_timer`](/en/reference/resources/systemd_timer/) and
[`nm_connection`](/en/reference/resources/nm_connection/) (both new in v1.15.0),
for local Linux accounts [`group`](/en/reference/resources/group/) and
[`user`](/en/reference/resources/user/), and
[`postgresql_role`](/en/reference/resources/postgresql_role/) for a local
PostgreSQL server, and, new in v1.16.0,
[`file_merge`](/en/reference/resources/file_merge/), [`dnf_repository`](/en/reference/resources/dnf_repository/), [`dnf_module`](/en/reference/resources/dnf_module/), [`crypto_policy`](/en/reference/resources/crypto_policy/), [`sysctl`](/en/reference/resources/sysctl/), [`hostname`](/en/reference/resources/hostname/), [`tuned`](/en/reference/resources/tuned/), [`timezone`](/en/reference/resources/timezone/), [`locale`](/en/reference/resources/locale/) and [`kernel_module`](/en/reference/resources/kernel_module/); v1.19.0 adds [`ini_file`](/en/reference/resources/ini_file/) (single keys of an INI file, the rest stays as it is), v1.22.0 [`selinux_boolean`](/en/reference/resources/selinux_boolean/), and v1.25.0 [`selinux_fcontext`](/en/reference/resources/selinux_fcontext/) and [`selinux_port`](/en/reference/resources/selinux_port/). From v1.9.0 a recipe can also enable data-only
[Resource Plugins](/en/reference/resource-plugins/), which add types named
`<plugin>.<name>`.

## Common fields

Every resource accepts:

| Field | Purpose |
|-------|---------|
| `id` | Unique identifier (required). |
| `type` | Resource type (required). |
| `with` | Type-specific parameters. |
| `when` | Boolean expression; false blocks the resource and its dependents. |
| `loop` | Expand the resource once per item (`{{ item }}`). |
| `depends_on` | List of resource ids that must succeed first. |
| `notify` | Handler ids triggered when the resource changes. |
| `sensitive` | Redact this resource's values and derived values in all output. |
| `accept_risk` | From v1.22.0: an administrator allowance for one of a few safety rules, in effect only when the run also passes `--accept-risk` (see [accept_risk](/en/reference/recipe-format/#accept_risk-v1220)). |

## Loops

A resource with `loop` is expanded once per item, with `{{ item }}` available
in its fields:

```yaml
version: 1

resources:
  - id: tool
    type: package
    with:
      name: "{{ item }}"
      state: present
    loop: [jq, curl]
```

Each expansion gets an instance id: `tool[0]`, `tool[1]`, and so on. Another
resource can depend on one instance (`depends_on: ["tool[0]"]`) or, from
v1.20.0, on the whole loop (`depends_on: [tool]`), which means every instance:

- `{ id: tool, allow_skipped: true }` applies to every instance. An instance
  listed on its own as well must say the same.
- A loop without items counts as satisfied; `validate` (also over MCP) says so
  in a warning.
- A loop that depends on itself, and a cycle through a loop, are refused, also
  when the loop has no items.
- A loop that depends on a loop makes one dependency per pair of instances. At
  most 65,536 dependencies, and 16 MiB of ids, may come from loop ids in one
  recipe (`loop_dependency_limit`). Ids written one by one are not counted.

A loop has no result of its own: `resources.tool` cannot be read, and
`register` is refused inside a loop.

### Shared values and exceptions

An item may be a map. `??` gives the value for the items that do not have the
key, so the common case is written once:

```yaml
version: 1

resources:
  - id: app_dir
    type: directory
    with:
      path: "{{ item.path }}"
      owner: "{{ item.owner ?? 'root' }}"
      mode: "{{ item.mode ?? '0755' }}"
    loop:
      - { path: /srv/app }
      - { path: /srv/app/private, mode: "0700" }
```

From v1.20.0 the values that items and variables give are checked when the
recipe is loaded, before any connection: a misspelt `state`, a `mode` that is
not four octal digits or a missing key is refused with exit 2, and up to 20
such problems are listed together. With a `when` that only the run can decide
(it reads a fact, for example) a missing key is left to the run; a wrong value
is still refused. A resource whose `when` is false in every run is not judged.

A complete recipe with many directories and services is
`examples/recipes/many-directories-and-services.yaml`, with the same recipe in
TOML beside it.

## Ordering and dependencies

Resources run in declaration order subject to `depends_on`. A failed or
indeterminate resource stops execution — remaining resources are reported as
blocked (fail-fast).

`when: false` is different from a failed dependency: it skips the resource and
blocks dependents under the dependency rules.

## Notification

`notify` names handlers that run once, at the end of a successful apply, only
if the notifying resource actually changed. Notifications are deduplicated —
several changed resources may trigger the same handler once.

## Sensitive resources

Mark a resource `sensitive: true` when its parameters, content, or results may
carry secrets. Sinter then redacts the values in every output channel —
including error messages — and hides content hashes and sizes. Values derived
from sensitive variables are automatically treated as sensitive. A resource
that holds an encrypted secret (`content: { secret: … }` or
`password_hash: { secret: … }`) is always sensitive, whatever it
declares.

## Observation contract

Stateful resources are observed twice in an apply: once for planning and once
immediately before mutation. Observation failures are reported as failures or
indeterminate — never as changes.
