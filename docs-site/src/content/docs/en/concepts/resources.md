---
title: Resources
description: The resource model — common fields, ordering, dependencies, notifications.
---

Resources are the unit of desired state. v1.17.0 implements twenty-two built-in types:
`file`, `directory`, `link`, `template`, `command`, `package`, `service`,
[`systemd_timer`](/en/reference/resources/systemd_timer/) and
[`nm_connection`](/en/reference/resources/nm_connection/) (both new in v1.15.0),
for local Linux accounts [`group`](/en/reference/resources/group/) and
[`user`](/en/reference/resources/user/), and
[`postgresql_role`](/en/reference/resources/postgresql_role/) for a local
PostgreSQL server, and, new in v1.16.0,
[`file_merge`](/en/reference/resources/file_merge/), [`dnf_repository`](/en/reference/resources/dnf_repository/), [`dnf_module`](/en/reference/resources/dnf_module/), [`crypto_policy`](/en/reference/resources/crypto_policy/), [`sysctl`](/en/reference/resources/sysctl/), [`hostname`](/en/reference/resources/hostname/), [`tuned`](/en/reference/resources/tuned/), [`timezone`](/en/reference/resources/timezone/), [`locale`](/en/reference/resources/locale/) and [`kernel_module`](/en/reference/resources/kernel_module/). From v1.9.0 a recipe can also enable data-only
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

Each expansion gets an instance id — `tool[0]`, `tool[1]`, … — which is how
other resources must address it in `depends_on` (e.g.
`depends_on: [tool[0]]`). Depending on the bare loop id (`tool`) or on the
loop declaration from a resource outside the loop is a validation error, as
is `register` inside a loop.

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
