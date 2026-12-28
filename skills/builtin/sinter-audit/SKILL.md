---
name: sinter-audit
description: "Run and interpret a Sinter audit. Covers what audit observes and never does, the statuses PASS / DRIFT / NOT_AUDITABLE / NOT_APPLICABLE / ERROR, the summary and status lines, exit codes 0 / 6 / 7 / 8, the strict audit policy for CI, manager_reload drift, redaction, audit of paths below writable parents (v1.16.0+), bundles that are not applied yet, and sinter_audit_host over MCP. Use after an audit (CLI or MCP), when explaining drift, or when choosing between plan and audit."
license: Apache-2.0 OR MIT
---

# Audit

Japanese: [references/ja.md](references/ja.md).

## What audit is

- Answers "does the target currently satisfy this recipe?". The recipe is the
  only desired-state authority; there is no separate policy baseline.
- Strictly read-only: the same observation paths as plan; never mutates,
  never runs `command` resources or handlers, never runs `daemon-reload`.
  Besides its observations it runs two read-only `systemctl show` forms.
- Audit does not repair anything. Drift is fixed only by a human: change the
  recipe or the host's desired state, then validate, plan and apply.

Ways to audit: `sinter audit RECIPE [target options]` (CLI) or
`sinter_audit_host` (MCP, a name from `sinter_list_targets`, inline recipe
only). Plan answers "what would change"; audit answers "is it compliant".

## Statuses

Resources are listed in dependency order (dependencies first).

| Text | JSON | Meaning |
|---|---|---|
| `PASS` | `compliant` | Observed state satisfies the recipe. |
| `DRIFT` | `drift` | Observation shows the recipe is not satisfied. |
| `NOT_AUDITABLE` | `not_auditable` | Cannot be verified without acting. Every `command` resource; never executed. |
| `NOT_APPLICABLE` | `not_applicable` | The resource's `when` was false. |
| `ERROR` | `error` | A required observation failed. Never counted as drift. |

The recipe may declare `checks:` of the running state (`port`, `process`,
`mount`, `interface`, `dns`, `tcp`, `http`; v1.23.0+, CLI only). They have their
own results: `PASS` (only counted by default), `UNHEALTHY` (exit 7, not drift),
`NOT_CONFIRMED` (could not be established; never report it as good) and `ERROR`
(exit 6). `NOT_CONFIRMED <service>
[loaded_config]` needs no declaration: a managed file is newer than the last
start or reload of the service it notifies, so the service may run its earlier
configuration. Say so; whether to restart is the operator's decision.
`NOT_CONFIRMED <handler> [owed_handler]` (v1.25.0+): an earlier apply changed a
resource and its handler has not run. The audit then exits 8, with every
policy. `NOT_CONFIRMED <path> [selinux_type]` (v1.25.0+, exit 0, strict 8): a
managed path has another SELinux type than the policy names. It is no drift, but
do not call the host fine: a confined service may be refused, which only a
declared `http` check shows. It can be on purpose; then `selinux_fcontext` declares it. `--detail`
(`-d`) and `--full-detail` (`-dd`) show more of the same results. For Jenkins and
other CI systems `--format junit` writes them as JUnit XML (v1.23.0+).

The run ends with `summary:` (total, compliant, drifted, not_auditable,
not_applicable, errors) and `status:` (`no_drift`, `drift`,
`indeterminate`).

## Exit codes

| Code | Status | Meaning |
|---|---|---|
| 0 | `no_drift` | No drift and no observation error. **Not** "everything verified". |
| 6 | `indeterminate` | One or more `ERROR` results (errors dominate drift). |
| 7 | `drift`, `unhealthy` | Drift or an unhealthy check, and no observation error. |
| 8 | `no_drift` | With `--audit-policy strict`: at least one not-auditable resource (v1.8.0+). With every policy: an `owed_handler` finding (v1.25.0+). |

Always mention `NOT_AUDITABLE` resources when reporting exit 0: they were not
verified. Audit exit 6 means observations failed, not that a change is in
doubt.

## Strict policy for CI (v1.8.0+)

`sinter audit recipe.yaml --audit-policy strict --format json` exits 8 when
there is no drift or error but some resource is not auditable. Error (6) and
drift (7) keep precedence; `not_applicable` alone does not fail it. JSON gains
`audit_policy` (`mode`, `not_auditable_total`, `effective_exit_code`).
There is no waiver mechanism. `--audit-policy` exists for `audit` only and
cannot be combined with partial runs. MCP audit always uses the default
policy.

## Drift details

- Each drift line shows `dimension`, `observed` and `desired`, for example
  `content`, `mode`, `owner`, `state`, `enabled`.
- Content drift is redacted: audit says *that* content differs, never the
  content or its hash. Sensitive resources show `[redacted]`.
- `manager_reload` is its own dimension: "daemon-reload pending
  (NeedDaemonReload=yes)". Audit never reloads. `NeedDaemonReload=no` does not
  prove the loaded unit equals the file on disk.
- An existing file or directory whose declared `owner` / `group` names a
  missing account is drift on that dimension (v1.16.0+), not an error.
- A path whose only problem is a directly enclosing directory other accounts
  can write to is observed without following links and reported compliant or
  drift with a note (v1.16.0+). Links, multiply linked or foreign files, files
  over 256 KiB and failed reads there are still errors.
- `sysctl` reports a `boot` dimension (v1.16.0+): the value the boot-time
  files give the key.
- A secret-backed file whose key is unavailable is `ERROR`, never compliant;
  a missing target file is `DRIFT` without opening the secret.

## Bundles and inventories

- Audit attempts every (recipe, host) execution.
- A bundle not yet applied reports drift (exit 7): missing files, accounts,
  units or packages are differences. Only what cannot be observed is an error.
- The invocation exit code is the most severe of the executions (6, 5, 4, 3,
  2, 7, 8, 0).

## JSON (`--format json`)

`{"mode": "audit", "status", "summary", "resources"}`; each resource has
`id`, `type`, `loop_index`, `origin`, `status`, `sensitive`, `reason`,
`details` (`dimension`, `observed`, `desired`). Ignore unknown extra fields.

## Reporting an audit

- Quote the actual status, summary and exit code. Separate what was observed
  from your interpretation.
- List drifted resources with their dimensions, and every `NOT_AUDITABLE`
  and `ERROR` resource.
- For drift, describe the options (update the recipe, or plan and apply the
  recipe) and leave the decision to the person. Never propose shell commands
  on the host to make the audit pass.
- After an apply, exit 6 or 7 calls for investigation, not an automatic
  re-apply.
