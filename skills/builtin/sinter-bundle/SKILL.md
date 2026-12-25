---
name: sinter-bundle
description: "Work with several Sinter recipes and hosts at once. Covers bundle files and bundle directories, nested bundles and recipe labels, inventories and recipe targets, selectors and --limit, variables files and recipe_vars, the project file (sinter.yaml), per-host planning of a bundle (v1.16.0+), fail-fast across executions, and partial runs with --skip-recipe / --skip-resource. Use when organising recipes into a bundle, explaining which hosts a run reaches, or reading bundle and inventory output."
license: Apache-2.0 OR MIT
---

# Bundles, inventories and partial runs

Japanese: [references/ja.md](references/ja.md).
These features are CLI features: MCP tools take one inline recipe and named
targets only, with no bundles, inventories or variables files.

## Bundle file

```yaml
# web-stack.yaml
version: 1
name: web-stack          # optional; default: the file name
recipes:                 # relative to this file
  - common.yaml
  - nginx.yaml
```

- Every listed recipe must exist and validate; a recipe may be listed once.
- A bundle has no `targets` and no `vars`. With an inventory each recipe is
  resolved against its **own** `targets`; a recipe without `targets` fails
  the whole bundle before anything runs. Without an inventory, every recipe
  runs in order on the one `--host` (or the local machine).
- A bundle directory (v1.11.0+) holds exactly one `bundle.yaml`,
  `bundle.yml` or `bundle.toml`: `sinter plan 02_site web01`.

## Nested bundles (v1.16.0+)

- A `recipes` entry may be another bundle file, or a bundle directory named
  without an extension (`os`, `sub/os`; not `./os`).
- Expanded depth first when loaded, before any host is resolved, into one
  ordered list of recipes.
- Labels: a top-level recipe keeps its file stem; a nested one is
  `<bundle>/<stem>` (`os/net/10_hosts`). Labels appear in output and as
  `recipe` in JSON.
- Refused with exit 2 before anything runs: cycles, the same recipe or bundle
  reached twice, more than 8 nested levels, more than 256 recipes, more than
  64 entries in one bundle.

## Inventory and targets

```yaml
# hosts.yaml
hosts:
  web01: { address: 192.0.2.11, user: ubuntu }
  db01:  { address: 192.0.2.21 }
groups:
  web: { hosts: [web01] }
```

- An inventory says which hosts exist; a recipe's `targets` say where it may
  run; the command line names both. Being in the inventory never makes a
  host a target.
- Host fields: `address`, `port`, `user`, `known_hosts`, `identity_files`,
  `management_path` (v1.15.0+). No variables, no nested groups, no implicit
  "all" group, no dynamic inventory, no parallel runs.
- `--inventory` and `--host` are mutually exclusive.

## Choosing hosts

- **Selector** (v1.10.0+): a second argument: `web01`, `web01 web02`,
  `@web`, `group:web`, `host:web01`. It narrows `targets`, never widens them.
  Without `--inventory`, exactly one `hosts.*` or `inventory.*` file is
  detected in the current or recipe directory (v1.11.0+).
- **`--limit`** (v1.7.0+, with `--inventory`): host names, groups and patterns
  (`'web-*'`). Hosts left out get no `ssh -G`, connection or change.
- Unknown names, ambiguous names, an empty selection and a selector combined
  with `--host` or `--limit` are exit 2 before any connection.
- Plan, apply and audit print `== target resolution ==` first; plan and apply
  need `-d` for it since v1.24.0. Read it.

## Variables files

- `--vars-file` (repeatable, v1.10.0+ for several files): `version: 1` with
  `vars`, `groups.<g>`, `hosts.<h>`. Precedence: recipe value < `vars` <
  `groups` < `hosts`; a later file wins per layer and variable.
- Every variable must be declared by a recipe of the run and keep its type.
  A `sensitive` variable cannot be set this way.
- The file is plain text and its values appear in normal output; it is not a
  place for secrets.
- `validate --vars-file` (v1.7.0+) checks the values without contacting
  hosts.

## Environments, `--var` and bundle variables (v1.18.0+)

- A project file may list `environments: { names: [dev, prod], common:
  common, bind: { dev: { inventory: ... }, prod: { inventory: ... } } }`.
  Every name needs its `bind.<env>.inventory`. Environment files
  (`environments/<name>.yaml`) use the variables file format.
- With `environments`, `--env <name>` is required for plan, apply, audit
  and validate: there is no default and nothing falls back to prod. The
  environment selects its bound inventory; another `--inventory` or `--host`
  is exit 2. Projects without `environments` are unchanged.
- Precedence: recipe default < bundle `vars` < environment common <
  environment < `vars_files` / `recipe_vars` < `--vars-file` < `--var`. A
  later file that overrides an environment value, in any layer, is exit 2
  (`environment_value_shadowed`); put per-host values in the environment
  file's `hosts`.
- `--var NAME=VALUE` takes one YAML literal of exactly the declared type
  (`--var port=8080`, `--var 'name="8080"'`); undeclared, sensitive and
  repeated names are refused; at most 64, 64 KiB each. Never pass secrets.
- A bundle's `vars:` gives defaults for names its recipes declare.
- `vars.environment` holds the `--env` name; the name `environment` is
  reserved. Without `--env` it is absent: use `vars.environment ?? "none"`.
- `sinter vars explain <recipe|bundle> --env <e>` shows each variable's
  value, layer and file (SHA-256) without contacting hosts. Plan prints
  `vars: environment <e>, N variable(s), digest sha256:...`;
  `apply --expect-vars-digest <hex>` refuses a different resolution before
  contact, and `apply --approval` refuses values, files or an environment
  other than the approved ones (`approval_vars_mismatch`), with or without
  `--env` / `--var` (every approval binds the variables since v1.18.0).

## Project file (v1.10.0+)

`sinter.yaml` (or `.yml`, `.toml`) in the current directory, or `--config`:
`recipe_paths`, `inventory`, `vars_files`, `backup.directory`,
`default_target`, `allow_implicit_apply`, `strict_vars`, (v1.12.0+)
`recipe_vars`, (v1.18.0+) `environments` and (v1.24.0+) `approval.mode` (how
an approval is given; the person's choice, never set it for them).

- Parent directories are never searched; `--no-config` ignores it.
- Files it names must be owned by you or root and not writable by group or
  others; an inventory it names may not set `known_hosts` or a relative
  `identity_files`.
- No failure falls back to the local target.
- An `apply` that names no host but would reach hosts through the project's
  `inventory` or `default_target` is refused unless
  `allow_implicit_apply: true`.
- `recipe_vars: { 20_web: [vars/common.yaml, vars/web.yaml] }` gives each
  recipe (by label) its own variables files; refused together with
  `vars_files` or `--vars-file`.

A project file or `hosts.yaml` from a cloned repository can point `address`
at any host your `known_hosts` trusts: read the resolved paths shown first,
run `plan`, and name `--inventory` explicitly on important systems.

## Execution model

- Executions are (recipe, host) pairs: recipes in bundle order, hosts in name
  order, one at a time.
- `plan` and `audit` attempt every execution.
- **Per-host plan of a bundle (v1.16.0+)**: what an earlier recipe plans to
  change on a host is taken into account for later recipes on the same host.
  A parent directory, an account (from `user` / `group` or a package's
  `creates_accounts`) or a service unit that an earlier recipe would create is
  reported as **decided at apply** instead of failing the plan. Nothing is
  carried between hosts, into `apply` or into `audit`.
- `audit` of a bundle not yet applied reports drift (exit 7), not errors.
- `apply` is fail-fast: the first execution that exits non-zero stops the
  sequence; later executions are `not_run` and never contacted. Earlier ones
  keep their results; nothing is rolled back.
- Invocation exit code: the most severe among executions that ran, in the
  order 6, 5, 4, 3, 2, 7, 8, 0. A partial failure never exits 0.

## Partial runs (v1.10.0+)

`--skip-recipe NAME` and `--skip-resource ID` (repeatable) on `validate`,
`plan`, `apply` and `audit`. `ID` is a resource id, a loop base id, one
instance (`id[2]`) or `recipe/id`; in nested bundles use full labels.

- What is excluded is not observed, changed or reported as passed. Output
  shows `SKIPPED_BY_USER` entries and ends with `PARTIAL_PLAN`,
  `PARTIAL_APPLY` or `PARTIAL_AUDIT`; JSON has `skips` with `partial: true`.
- Exit 2 before any connection: a name matching nothing, an ambiguous name, a
  handler id, an included resource that depends on an excluded one, nothing
  left to run, or `--audit-policy strict`.
- Declared backups follow what runs (v1.16.0+): a backup with
  `resources: [...]` is taken only when one of them runs; other backups are
  left out only when nothing that runs can touch the path. A left-out backup
  is reported `skipped`.

A partial run is a choice of the person running it. Do not use exclusions to
get around a refused resource or an approval requirement.
