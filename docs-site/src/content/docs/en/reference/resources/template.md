---
title: template
description: Render a controller-side template file to a managed path.
---

**Purpose:** render a template file stored next to the recipe and publish the
result at `path` on the target.

## Synopsis

```yaml
- id: app_conf
  type: template
  with:
    path: /etc/myapp/config.ini
    source: templates/config.ini
    mode: "0640"
    vars:
      listen_port: 8080
```

```text title="templates/config.ini"
[server]
listen = {{ template.listen_port }}
hostname = {{ facts.hostname }}
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `path` | yes | string (absolute path) | — | Destination on the target. |
| `source` | yes | string | — | Controller-side template, resolved relative to the recipe file. |
| `state` | no | string | `present` | `present` or `absent`. |
| `vars` | no | map | — | Template-local values, exposed as `template.<name>`. With `syntax: 1` they are passed **as written**: a `{{ ... }}` inside a value is not evaluated and is rendered literally (`validate` warns about it, v1.5.1); reference `vars.*` or `facts.*` in the template body instead. With `syntax: 2` they are evaluated like other `with` values. Names must not start with `__`. |
| `syntax` | no | integer | `1` | Template syntax: `1` (only `{{ expression }}`) or `2` (control structures, since v1.18.0; see [Template syntax 2](#template-syntax-2)). Any other value fails validation. |
| `owner` | no | string | — | Owner name. |
| `group` | no | string | — | Group name. |
| `mode` | no | string | — | Quoted four-digit octal. From v1.20.0 also an expression of `item` and variables ([shared conventions](/en/reference/resources/#shared-conventions)). |
| `validate` | no | map | — | Command run against the staged file before publication (`program`, `args`, `timeout_seconds`). (`{{ staged }}` places the staged path inside an argument; since v1.5.1) |

## Expected behavior

- The template is rendered on the controller and published atomically like
  [`file`](/en/reference/resources/file/).
- Template expressions may read `vars.*`, `facts.*`, `registers.*`, and
  `template.*`. `template.*` names never shadow the other namespaces.
- A `{{ expression }}` must produce a scalar. From v1.18.0 a list or map
  value is an error in both syntaxes (syntax 1 used to write an empty file
  for a body that was a single such interpolation).
- `content` is **not** supported — template resources always use `source`.
- With `syntax: 1` (the default), only `{{ expression }}` is rendered. Write `\{{` for a literal `{{`, and
  `{{ "{%" }}` for a literal `{%`. Jinja statement (`{% ... %}`) and comment
  (`{# ... #}`) tags are not supported and are an error (see below), never
  copied silently. Only an opener followed by its own closer (`%}` for `{%`,
  `#}` for `{#`) is a tag. An opener with no closer, and a `{#` right after `$`
  (shell `${#var}`), are plain text and are published as written.
- A template output that really changes a systemd manager input (a unit file, drop-in,
  alias/mask/`.wants`/`.requires` link, or `system.conf`) makes Sinter run
  `systemctl daemon-reload` automatically before the next service or handler
  that needs it, and at the end of a successful apply. See
  [service](/en/reference/resources/service/#automatic-manager-synchronization).
- `validate` checks the staged render before publication, exactly as for
  [file](/en/reference/resources/file/#pre-publication-validation-validate).

## Template syntax 2

Since v1.18.0, `syntax: 2` adds a small, fixed set of control structures. It is
implemented in Sinter itself (not Jinja) and evaluates every expression with
the same evaluator as `when`. A template with no `syntax` keeps the v1.17
behavior (syntax 1).

```yaml
- id: nginx_conf
  type: template
  with:
    path: /etc/nginx/conf.d/app.conf
    source: templates/app.conf
    syntax: 2
    vars:
      port: "{{ vars.http_port }}"
```

```text title="templates/app.conf"
{# managed by Sinter #}
{% for name in vars.upstreams -%}
server {{ name }}:{{ template.port }};{% if !loop.last %} # {{ loop.index }}/{{ loop.length }}{% endif %}
{% endfor -%}
{% if facts.os.family == "rhel" %}user nginx;{% else %}user www-data;{% endif %}
```

| Construct | Meaning |
|-----------|---------|
| `{{ expr }}` / `{{ expr \| filter }}` | Output a scalar (string, number, bool, `null`). A list, a map or an undefined value is an error, never empty text. |
| `{% if c %}` / `{% elif c %}` / `{% else %}` / `{% endif %}` | `c` must be a boolean. |
| `{% for x in list %}` ... `{% else %}` ... `{% endfor %}` | Iterates a list; the `else` part renders when it is empty. `{% for k, v in items(map) %}` iterates key/value pairs in key order. |
| `loop.index`, `loop.index0`, `loop.first`, `loop.last`, `loop.length` | Inside a `for`. |
| `{# comment #}` | Removed from the output. Not parsed: a `{{ ... }}` inside is not a reference (not checked, never evaluated). |
| `{% raw %}` ... `{% endraw %}` | Copied as written. `\{{` is a literal `{{`. Not parsed: a `{{ ... }}` inside is literal text, not a reference to a variable, fact, register or probe (not checked, never evaluated). |
| `{%-`, `-%}`, `{{-`, `-}}`, `{#-`, `-#}` | Remove whitespace (including newlines) before or after the tag. |

Filters: `default(v)`, `join(sep)`, `length`, `lower`, `upper`, `trim`,
`indent(n)` / `indent(n, first=true)` (n at most 64; blank lines stay empty),
`sort`, `items`, `keys`, `values`, `quote` (double quotes, with `\` and `"`
escaped) and `string`; at most 8 per output. A filter applied to the wrong
type is an error. A loop variable is a plain
ASCII name and must not shadow a namespace (`vars`, `facts`, `registers`,
`template`, `loop`), a keyword, a function name or an outer loop variable;
names starting with `__` are reserved.

There is no `include`, `import`, `extends`, `macro`, `call`, `set`, `with` or
`filter`, no file, environment, program or network access, and no extension
functions. These are refused with the line and column.

Limits: the body is at most 1 MiB, blocks nest at most 16 deep, all loops
together run at most 100,000 iterations, rendering has a fixed evaluation
budget and at most 4 MiB of output. A template that exceeds a limit fails; it
is never truncated. A wall-clock safety limit of 2 seconds also applies.

Plan and apply render with the same rules. A value that is unknown at plan
time makes the rendered content unknown, never empty. A sensitive value read
anywhere in the template (a condition, a loop source or an output) makes the
whole content sensitive: the diff is redacted and errors show only the error
kind and position. The rendered output is bound in an approval like any
template, so a changed source, variable or fact after approval is refused.

## Idempotency

Fully idempotent — unchanged rendered output produces no mutation and triggers
no handler notification.

## Failure behavior

- Missing `source` file or template evaluation errors fail at
  validation/apply with a descriptive error — sensitive values are redacted
  from the message.
- The template is read once, when the recipe is loaded (from v1.18.0): at
  most 16 MiB (64 MiB for all controller files of one load), never truncated,
  and refused when it changes while it is read. A later change of the file
  does not reach the run. An approval path (`--approval`) also refuses a
  template that is a symbolic link.
- A `{{ vars.<name> }}` that the recipe does not declare, or a
  `{{ template.<name> }}` that this resource's `vars` does not define, fails
  validation (exit 2) and names the variable, before any host is contacted.
- With `syntax: 1`, a Jinja tag (`{% if ... %}`, `{% for ... %}`, `{# ... #}`)
  fails validation (exit 2) with the resource, the source file, and the line
  and column of the tag; use `syntax: 2` for control structures. To publish such a file unchanged, use a [`file`](/en/reference/resources/file/)
  resource with `source` instead.
- Same filesystem safety rules as `file` (trust boundary, symlink rejection,
  atomic publication).

## Platform notes

Applies to all supported targets. Template publication uses the same trust
boundary as [`file`](/en/reference/resources/file/#trust-boundary), including
shared directories such as `/tmp` and the exclusive staging rules there, and
directories others can write to with the allowance
[`writable-parent`](/en/reference/recipe-format/#writable-parent)
(whole publication or removal only; `validate` is refused there, and plan
shows only the sizes of an existing file there, never its content).

## Related

[file](/en/reference/resources/file/) ·
[Recipes — expressions](/en/concepts/recipes/)
