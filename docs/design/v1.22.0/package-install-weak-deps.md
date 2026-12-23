# `package`: `install_weak_deps` (YAML) and `--install-weak-deps` (CLI)

- Status: **DESIGN r1 (Phase 2-A, 2026-12-21). Implemented in Phase 2-B Track P with the Owner decisions OD-W1..OD-W4 (see §13); not independently audited; real-host checks pending (§13.7).**
- Owner requirement: v1.22.0 Phase 2-A §5.1 (the equivalent of Ansible `dnf: install_weak_deps`, as a
  `package` attribute and a command-line option).
- Base: `work/v1.22.0` `5bf23366`. File and line references are to that tree.

## 1. Purpose

Operators often install a package without its weak dependencies (RPM `Recommends:` and `Supplements:`),
for example to keep a minimal server small or to avoid a service a weak dependency would start. With DNF
that is `--setopt=install_weak_deps=False`, or `install_weak_deps=False` in `/etc/dnf/dnf.conf`
host-wide. Ansible's `dnf` module exposes it as `install_weak_deps`. Today Sinter has no way to say it:

- `package` has `name`, `state`, `env`, `creates_accounts`, `timeout_seconds` and nothing else
  (`docs-site/.../reference/resources/package.md`);
- the install argv is fixed (`src/platform.rs` `mutate_args`, `dnf_dry_run_args`,
  `dnf_payload_download_args`);
- the host-wide setting is not reachable either: `file_merge` and `ini_file` refuse every path under
  `/etc/dnf` (see the companion design `safe-system-config-edit.md`).

## 2. What it is not

- Not a general way to pass DNF arguments (Owner §5.1: "任意のDNF引数を無制限に渡す汎用機構は、今回の要求ではない").
  Only this one option, with two values.
- It never removes anything. Weak dependencies already installed stay installed, whatever the setting.
  Removal (`state: absent`) uses `rpm -e` on the exact package (DESIGN, "Removal") and never asks the
  resolver, so the setting has no meaning there.
- It is not a desired-state dimension. `audit` does not compare it (the same rule as `env`,
  `src/audit.rs:1346`).

## 3. YAML

```yaml
- id: minimal-httpd
  type: package
  with:
    name: httpd
    state: present
    install_weak_deps: false
```

| Value | Meaning |
|---|---|
| `true` | the install transaction is resolved with `install_weak_deps=True` |
| `false` | the install transaction is resolved with `install_weak_deps=False` |
| not given | unchanged: no option is passed and the host's own DNF configuration decides (today's behaviour) |

- Literal boolean only in v1.22.0. A string (`"false"`, `"no"`), a number or an expression is a load
  error (exit 2) with a message that names the field. Expressions can be added later without a format
  change; refusing them now keeps the value static for `plan`, the approval digest and the converter.
- `state: absent` with `install_weak_deps` is a load error ("install_weak_deps only affects an install").
- It is in `with`, so it is already part of `declared_with` in the applied digest
  (`src/approved_plan.rs` `frozen_part`). No new frozen field is needed for the YAML value.

## 4. Command line

```
sinter plan  recipe.yaml --install-weak-deps=false
sinter apply recipe.yaml --install-weak-deps=false
```

- Flag `--install-weak-deps <true|false>` on `plan` and `apply` (`TargetArgs`, `src/main.rs:2447`).
  Values are exactly `true` and `false` (clap `value_parser = ["true", "false"]`); `yes`/`no`/`1`/`0`
  are refused so the meaning is never guessed.
- `audit` and `validate` take `TargetArgs`/`ExecOpts` for a uniform command line. They accept the flag and
  ignore it; `--format json` records `"install_weak_deps": {"ignored": "audit does not install"}` so a
  script sees it had no effect. (Alternative: refuse it. Owner decision OD-W2.)
- Not a project-file `defaults` key in v1.22.0 (`src/project.rs` `DEFAULT_KEYS` is a closed set). A
  later version may add it, because it does not grant privilege or loosen a check; that is OD-W3.
- Not settable through MCP or the tunnel in v1.22.0: their plan/apply tools take no such argument. A
  remote AI can only see and use the recipe field, which is digested like every other `with` value.

## 5. Precedence and scope

Effective value, per `package` resource that will install on a DNF target:

1. `--install-weak-deps` on the command line;
2. the resource's `install_weak_deps`;
3. nothing passed: the host's DNF configuration (`dnf.conf`, default `True`).

- The command line applies to **every core `package` resource of the run that installs on a DNF
  target**, across recipes and bundles, including resources inside loops. It does not apply to packages
  that plugin types install (`nginx.install`, `apache.install`): those have their own validated argv.
  `plan` says so once per run when such a resource is present ("--install-weak-deps does not apply to
  plugin types").
- On an APT target (§7) the command line has no effect, and `plan` says so once per host.
- When the command line overrides a different recipe value, `plan` shows both; it is not an error.

## 6. What `plan`, `apply` and the approval show and bind

Text (only for resources where the value is given, and only when an install is planned):

```
~ package httpd: install (weak dependencies: not installed — --install-weak-deps=false, overrides the recipe's true)
```

JSON (per resource, only when given):

```json
"install_weak_deps": {"effective": false, "source": "command_line", "recipe": true}
```

`source` is `command_line` or `recipe`. When neither is given the key is absent (no change to today's
JSON).

When the package is already installed: `= package httpd: installed (install_weak_deps has no effect: nothing to install)`.

Approval binding:

- The effective value and its source are added to the resource's applied body
  (`src/approved_plan.rs` `applied_body` / the engine part), **only when given**, the same way
  `allow_skipped` and `resource_refs` are added only when present. Existing recipes therefore keep
  byte-identical applied digests, model digests and approval records (backward compatibility).
- An `apply --approval` re-plans read-only and compares. A different `--install-weak-deps` at apply time
  changes the applied digest and stops the run with `approved_plan_mismatch` before any change. The
  approval request (`--approval-request`) records the command-line value, so the approver sees it.
- The tunnel binds the same body unkeyed (it has no controller key); nothing else changes there.

## 7. Backends

| Backend | `install_weak_deps` in the recipe | `--install-weak-deps` |
|---|---|---|
| DNF 4 (EL 8, EL 9, EL 10) | `--setopt=install_weak_deps=True/False` | same |
| DNF 5 (detected `/usr/bin/dnf5`) | `--setopt=install_weak_deps=True/False` (DNF 5 keeps the option name) | same |
| APT (Ubuntu) | **load-time refusal on an APT target** (plan error, exit 2): "install_weak_deps is a DNF option; APT's Recommends are not changed by Sinter in v1.22.0" | no effect; plan note per host |

- The option is added to all three argv of a DNF install, from one value frozen for the resource:
  the cache-only dry run (`dnf_dry_run_args`), the payload download (`dnf_payload_download_args`) and the
  cache-only install (`mutate_args`). The dry run's transaction is the payload set the download fetches
  and the install uses; a different value in one of the three would make the cache-only install fail
  (closed), but the design avoids it by construction: one function builds the `--setopt` from the one
  value and every argv builder takes it. A unit test asserts the three argv carry the same option.
- `--setopt=install_weak_deps=…` is a main-section option for this one invocation; it does not write
  `dnf.conf`.
- Why APT is refused in the recipe and not mapped: APT's nearest option is `APT::Install-Recommends`
  (Ansible `apt: install_recommends`), which differs (Suggests, already-installed recommends, the
  `--no-install-recommends` interplay with `Pre-Depends`). Mapping silently would make the same word mean
  two things. Proposed as a separate attribute `install_recommends` for APT (candidate V1220-P2A-07, P1,
  OD-W1). A mixed-fleet recipe can keep `install_weak_deps` behind `when: facts.os.family == "rhel"`
  (existing `when`), or use the command line, which never refuses on APT.
- Real-host differences to measure (not verifiable on macOS): the value DNF prints in `--assumeno`
  transaction tables with weak dependencies off on EL 8/9/10; DNF 5 accepts the same option; the
  dry-run → download → install chain keeps the same NEVRA set. Listed in the acceptance plan
  (`PHASE2A-ACCEPTANCE-PLAN`, group VM-EL).

## 8. Idempotence and audit

- Package present: no change whatever the value (no re-install, no removal of weak dependencies).
- Package absent: one install whose resolution follows the effective value. A second `apply` is a no-op.
- `audit`: unchanged; `install_weak_deps` is not compared and never reported as drift.
- A host whose `dnf.conf` already says `install_weak_deps=False` and a resource without the field:
  unchanged behaviour (host decides).

## 9. Ansible conversion (`sinter convert ansible`)

Implemented in the Phase 2-B follow-up; the normative mapping is
`ansible-convert.md` §5.18 (this table is its summary).

| Ansible | Converted to |
|---|---|
| `dnf`/`yum`: `install_weak_deps: false` / `true` (literal boolean, any YAML 1.1 spelling) | `package` `install_weak_deps: false` / `true`, status **converted** (note `package_install_option_backend`) |
| `dnf`: `install_weak_deps` with Jinja2 | unconverted (`jinja_template`, existing reason) |
| `package` (generic): no such parameter | unconverted (`unsupported_argument`) |
| `apt`: `install_recommends: no/yes` (OD-W1 decided: Sinter has `install_recommends`) | `package` `install_recommends`, **converted**; never mapped onto `install_weak_deps` |
| either with `state: absent` | option left out, **converted** (note `package_install_option_on_removal`) |
| `ini_file`/`lineinfile`/`community.general.ini_file` on `/etc/dnf/dnf.conf` `install_weak_deps` | `ini_file` / `file_merge` as for any INI key (not a package trust key; note `package_trust_rule`) |

## 10. Backward compatibility

- Recipes without the field: same argv, same plan text and JSON, same digests.
- A recipe with the field read by an older Sinter: refused as an unknown `with` key (load error), which is
  the existing behaviour for every new field (fail closed, nothing applied).
- No change to removal, audit, discover, snapshot or restore-recipe. `discover` does not emit the field
  (it cannot know how a package was installed).

## 11. Tests (unit / integration, macOS-runnable with the fake EL host)

1. Load: `true`/`false` accepted; `"false"`, `0`, `yes`, an expression → exit 2 naming the field;
   with `state: absent` → exit 2.
2. argv: for both values, the dry run, the payload download and the install carry exactly one
   `--setopt=install_weak_deps=…` with the same value; without the field none of them changes
   (byte-for-byte equal to today's argv: regression).
3. Precedence: CLI over recipe, recipe alone, neither; the JSON `source` and `recipe` fields.
4. Approval: plan with `--approval-request` + apply with the same flag → applies; apply with the other
   value or without the flag → `approved_plan_mismatch`, no change (fake host shows no mutation).
5. Digest stability: the applied digest of every corpus recipe without the field is unchanged (golden).
6. APT fake host: recipe field → plan error; CLI flag → note, no error, argv unchanged.
7. Already installed → no mutation for both values.
8. Plugin package types unaffected by the CLI flag (argv unchanged) and the one-line note.
9. Converter: dnf `install_weak_deps: no` → converted; apt `install_recommends` → unconverted with the
   new reason; golden updates limited to new fixtures.
10. MCP/tunnel: the tools' input schema has no such argument (schema snapshot test); a recipe field is
    reported and digested.

Real hosts (later, grouped): see the acceptance plan, group VM-EL (EL 8 SSH target, EL 9, EL 10;
DNF 5 only if a DNF 5 target is in scope).

## 12. Owner decisions

- OD-W1: APT — keep the recipe refusal and add a separate `install_recommends` later (recommended), or map.
- OD-W2: `audit`/`validate` accept-and-ignore (recommended) or refuse the flag.
- OD-W3: allow `install_weak_deps` as a project-file default later (not in v1.22.0).
- OD-W4: the flag spelling `--install-weak-deps=<true|false>` (recommended; matches the Owner's example)
  versus `--no-install-weak-deps`/`--install-weak-deps` boolean pair.

## 13. Implementation record (Phase 2-B Track P)

The Owner decisions replace the recommendations of §12: OD-W1 adds `install_recommends` (APT only);
OD-W2 refuses the flag outside plan and apply; OD-W3 no project-file default; OD-W4 the spelling
`--install-weak-deps=<true|false>` (a separate word, `--install-weak-deps true`, is accepted by clap as
for every other option; the value parser accepts exactly `true` and `false`).

### 13.1 Validation and refusals

| Case | Where | Exit |
|---|---|---|
| value not a literal boolean (`"false"`, `yes`, `0`, `null`, an expression) | load (`model::validate_package_install_options`) | 2 |
| with a literal `state: absent`; both options on one resource | load | 2 |
| `state` written as an expression that evaluates to `absent` | the resource, when it runs | plan error 4 / failed, no change |
| `install_weak_deps` on APT, `install_recommends` on DNF, resource without `when` | `Engine::run`, before any resource | 2 |
| the same, resource with `when` | the resource, after its condition | plan error 4 / failed, no change |
| `--install-weak-deps` on `validate`, `audit`, `vars explain` | before the recipe is read | 2 |

### 13.2 Mixed hosts (plan and apply output)

Text: one line per host, after the `target facts:` line, only with the CLI flag, for example
`--install-weak-deps=false: applies to a; no effect (nothing to install): b; not applied: c (APT target,
use install_recommends), d (plugin type)`, or `... no package resource of this host took it`. Per
resource, a line shows a recipe value, or a CLI value that overrides a different recipe value. JSON: a
document-level `install_weak_deps` object (`command_line`, `applied_to`, `nothing_to_install`,
`not_applied` with `reason` `apt_target` / `plugin_type`) only with the flag, and per resource
`install_weak_deps` / `install_recommends` objects (`effective`, `source`, `recipe`, `status`) only when
present. Without the flag and the fields the output is unchanged.

### 13.3 Approval binding

The applied digest body gets `install_resolution` only when a value is given (CLI or recipe), with the
effective value and its source, independent of the backend. The approval content gets
`install_weak_deps: {command_line}` only with the flag, and `sinter approve` shows it. An `apply
--approval` with another value: the CLI's re-plan comparison stops it ("the re-observed plan differs
from the approved plan", nothing changed); at the engine it is `approved_plan_mismatch`
(`content_differs`) before any command. A golden test pins the applied digests and the apply argv of
recipes without the fields to the base tree (`tests/fixtures/p2a01/unset_golden.txt`).

### 13.4 MCP and the tunnel

No tool takes a new argument. The MCP host tools refuse any unexpected parameter; the pure
supplied-facts tools ignore unknown parameters (existing behaviour, unchanged), so such a parameter
never reaches the engine and the answer is identical. The recipe fields are ordinary `with` values:
MCP validate and plan accept them (plan reports them per resource); the tunnel policy treats a package
with them exactly like the package without them (the package allow-list, the class and the `env`
refusal are unchanged), and the tunnel's `desired` / model digest bind them. They are literal booleans
that name no package, repository or program, so no new refusal is needed and none is weakened.

### 13.5 Plugin types

A `package` a plugin type expands never takes the CLI value (`not_applied_plugin_type`; its argv is
unchanged). v2 expansion accepts only `name` and `state`, so the recipe fields cannot reach it either.

### 13.6 Not in Track P

The converter (§9, test 9) belongs to Track F2 (`src/convert/**`).

### 13.7 Real hosts (later, grouped acceptance)

EL 9 and EL 10 (DNF 4): the option is accepted by the dry run, the download and the install; the
downloaded NEVRA set equals the dry run's; weak dependencies absent with `false`, present with `true`;
a second apply changes nothing. EL 8 as an SSH target: the same. Ubuntu 24.04 and 26.04:
`APT::Install-Recommends=false|true` honoured. DNF 5 is not claimed.
