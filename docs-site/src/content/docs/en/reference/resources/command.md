---
title: command
description: Execute a program on the target with exact argv and a fixed environment.
---

**Purpose:** run a program on the target. Not inherently idempotent — use
`creates`/`removes` guards or `changed_when` to control change reporting.

## Synopsis

```yaml
- id: update_index
  type: command
  with:
    program: /usr/bin/touch
    args: ["/var/lib/myapp/indexed"]
    creates: /var/lib/myapp/indexed
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `program` | yes | string (absolute path) | — | Executable path. |
| `args` | no | list of strings | `[]` | Exact argv — no shell evaluation, NUL rejected. |
| `cwd` | no | string (absolute path) | — | Working directory. |
| `env` | no | map of strings | `{}` | Extra env vars. `PATH`, `LANG`, `LC_ALL`, `HOME` are reserved. |
| `timeout_seconds` | no | integer 1..86400 | `300` | Execution timeout. |
| `success_codes` | no | list of integers 0..255 | `[0]` | Exit codes counted as success. |
| `creates` | no | string (absolute path) | — | Guard: skip when this path exists. Mutually exclusive with `removes`. |
| `removes` | no | string (absolute path) | — | Guard: skip when this path does **not** exist. |
| `changed_when` | no | string (expression) | — | Decides change from `result.<field>` after successful execution. |
| `register` | no | string (identifier) | — | Stores the structured result as `registers.<name>`. From v1.18.0 every resource type can have one (see [Registers on every resource type](/en/reference/recipe-format/#registers-on-every-resource-type-v1180)). |
| `register_limit_bytes` | no | integer 1024..1048576 | `65536` | From v1.18.0, only with `register`: the bytes of stdout and of stderr the register keeps. Longer output is null with its `*_complete` flag false. Before v1.18.0 the register kept up to the 1 MiB capture limit; write `1048576` for that. |

## Expected behavior

- The program runs directly with the given argv — there is no shell, so no
  quoting or expansion surprises.
- Environment: a fixed baseline (`PATH`, `LANG`, `LC_ALL`, `HOME`) plus your
  `env` map. Controller, SSH-session, sudo, and login-shell variables are not
  inherited.
- Exit code in `success_codes` → success; anything else → failure, classified
  conservatively as `possible` change unless Sinter can prove the command
  never began.
- `register` captures `result` fields (e.g. `exit_code`, stdout/stderr) for
  later expressions (`when`, `with` values, template bodies; `changed_when`
  reads only its own `result`). From v1.18.0 it also has the common fields
  `status`, `changed`, `skipped` and `reason`, and a field a command register
  does not have is refused when the recipe loads (exit 2) instead of failing
  when evaluated. Plan and audit never run the command, so its fields are
  Unknown there.

## Guards

- `creates`: if the path exists, the command is not executed; the result is
  success / no change / `guard_satisfied`, and `register` receives a
  not-executed result.
- `removes`: if the path does not exist, the same skip semantics apply.
- This differs from `when: false`, which blocks dependents.

## Failure behavior

- Timeout after dispatch, lost response, or signal uncertainty →
  **indeterminate**; never auto-retried.
- Non-success exit code → failed resource; remaining resources blocked
  (fail-fast).

## Approvals and the tunnel

`plan` never runs a command, so what a `command` that would run does is
unknown in every plan. Approvals bind what each resource will do (v1.18.0),
so such a command cannot be approved:

- **Local approvals** (`plan --approval-request`, `sinter approve`,
  `apply --approval`): a `command` that would run is refused as
  `approval_unusable` before a request is written, by `sinter approve` and
  when an approval is loaded. A resource that reads `registers.*` is refused
  earlier, before any contact (`refused_until_approved_plan_binding`, from
  v1.18.0). Approving it
  again will not help; **the recipe has to change**. A `command` whose
  `creates` / `removes` guard already holds when the request is made (it does
  nothing, `guard_satisfied`) or whose `when` is false is accepted.
- **Tunnel** (`sinter_request_apply`): `command` resources are always refused,
  as before.

Approvals are needed only for connection-risk resources (R, and C resources
on the management path). Split such a recipe in two:

1. a recipe with the resources that need an approval and no `command` that
   would run, applied with `plan --approval-request` / `sinter approve` /
   `apply --approval`;
2. a recipe with the commands (and what depends on their `register`),
   applied with a plain `sinter apply` and no approval.

Keep the order explicit (apply one recipe, check, then the other); a guard
(`creates` / `removes`) or a `when` lets the command recipe do nothing when
it has nothing to do. Sinter adds no warning of its own for this case; the
refusal is the signal. Whether a `command` could be approved by binding its
argv is not decided (it is not implemented).

## Platform notes

Applies to all supported targets. `program` must be an absolute path on the
target.

## Related

[Idempotency](/en/concepts/idempotency/) ·
[Recipes — expressions](/en/concepts/recipes/)
