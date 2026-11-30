---
name: sinter-plugin-development
description: "Sinter Resource Plugins as they exist in v1.16.0 and as planned. Covers the data-only plugin contract (DESIGN §38): capability catalogs, plugin definitions, trust.toml, the plugin root, Core-fixed verification rules, first-party-only catalogs (firewalld 0.1.0 / 0.2.0 / 0.3.0), partial mutate permission, the sinter plugin list / verify / install / remove commands, how plugin resources run, and what is not available (third-party catalogs, plugin format 2, MCP). Use when someone wants to use, review or write a plugin, or asks whether Sinter can be extended for a product."
license: Apache-2.0 OR MIT
---

# Resource Plugins

Covers Sinter v1.16.0. Japanese: [references/ja.md](references/ja.md).

## Status in one paragraph

Plugins are **data only** (v1.9.0+): no code from a plugin runs in Sinter.
Every program a plugin can run comes from a capability catalog of fixed
programs, argv templates with checked operands and closed exit-code maps.
**Only reviewed first-party catalogs compiled into Sinter are accepted**; a
third-party catalog is refused even when pinned. Today that means `firewalld`
only. Writing your own catalog therefore cannot be used with a released
Sinter. The format-2 "plugin foundation" (config editors, validate hook,
SQL channel, third-party trust, `sinter plugin test`) is **planned design
only** (`docs/design/v1.17.0/resource-plugin-foundation.md`) and not
available.

## Layers

| Layer | What it is | Who controls it |
|---|---|---|
| Core | Engine, verification rules, two execution channels, mutation permit, results | Sinter release |
| Capability catalog | Operations: program, argv template, slots, timeout, exit map, class `observe` / `mutate` | Reviewed first-party, compiled-in registry |
| Plugin definition | Types `<plugin>.<name>`: fields, prechecks, facets naming catalog operations | Data |
| `trust.toml` | Pins by SHA-256; attested observe and allowed mutate operations | Controller owner |
| Recipe | `plugins: [{ id, version }]` and the plugin types | Recipe author |

## Files (all TOML, `format = 1`; unknown keys refused)

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/<id>-<version>.catalog.toml
  plugins/<id>-<version>.plugin.toml
```

- `trust.toml`: `[[catalog]]` with `id`, `version`, `sha256`,
  `attested_observe`, `allowed_mutate`; `[[plugin]]` with `id`, `version`,
  `sha256`.
- Catalog: `id`, `version`, `[[op]]` with `id`, `class`, `program`, `argv`,
  `timeout_secs`, `slots`, `exit` (code -> state) and, observe only,
  `stdout_map`.
- Plugin: `id`, `version`, `catalog = { id, version }`, `[[type]]` with
  `name`, `fields` (`ident`, `port_spec`, `port_single`, `enum`), `precheck`,
  optional `deny`, and `[[type.facet]]` with `name`, `observe`, `want`,
  `ensure`. A plugin file has no key for a program, argv, environment, working
  directory or standard input. Files must not contain secrets.

## Core-fixed rules (data can tighten, never loosen)

- Programs directly under `/usr/bin` or `/usr/sbin`; shells, interpreters,
  privilege tools, remote / transfer tools and general file tools refused.
- argv at most 16 tokens; slots at most 4 (`ident` up to 64 bytes,
  `port_spec` up to 16); an operand can never be an option, path, list,
  assignment or shell syntax.
- Timeout 1–120 s; exit map 1–16 entries; a mutate operation maps only to
  `ok`.
- An observe operation whose literals look like a change is refused (a
  supplementary lint, not the safety argument).
- `deny` rules (at most 8 per type) only refuse; for example removing the
  `ssh` service or `22/tcp`. They do not cover every lockout path.
- Sinter cannot prove that an operation classed `observe` is read-only on the
  host; that rests on the catalog review and the owner's attestation.

## Plugin root protection

`--plugin-root DIR` or `$XDG_CONFIG_HOME/sinter/plugins` (else
`~/.config/sinter/plugins`); never chosen by a recipe, variables file or MCP.
The root, its files and its ancestors must be owned by root or the invoking
user and not writable by group or others (ancestors may be sticky); symbolic
links refused; files at most 64 KiB; a file changed while read is refused.
Running as root accepts only root-owned files. Any problem is exit 2 before
anything runs. Plugins are refused on non-Unix controllers.

## Commands (v1.12.0+)

```sh
sinter plugin list                               # embedded first-party files and the root's content
sinter plugin install firewalld@0.3.0 --dry-run  # show the plan, change nothing
sinter plugin install firewalld@0.3.0            # type "yes" on a terminal (--yes otherwise)
sinter plugin verify firewalld@0.3.0             # read-only check against pins, registry, loader
sinter plugin remove firewalld@0.3.0
```

- Install writes the embedded bytes (nothing is downloaded), mode 0600 files,
  0700 directories, never replaces a file, never widens or narrows an
  existing trust entry. One writer at a time (`<root>/.lock`).
- The confirmation attests the observe operations as read-only. No mutate
  operation is allowed unless named: `--allow-mutate OP[,OP]` or
  `--allow-mutate-for TYPE[,TYPE]`. `--yes` never allows one; there is no
  "allow everything".
- Remove takes out only files with the pinned bytes and keeps
  `trust.toml.prev`.
- Exit 0 done / nothing to do / dry run; 2 refused, no change; 5 failure after
  a change began. `--json` prints one document.
- No `sinter plugin` command reads a recipe or contacts a target. MCP has no
  plugin tool and refuses manifests with `plugins`.

Installing a plugin and allowing mutate operations are decisions of the
controller owner. An AI client explains the plan and options; it does not
choose permissions.

## How plugin resources run

- `plan` and `audit` run prechecks and observe operations only; `apply` runs a
  facet's mutate operation only when its observed state differs, then observes
  again.
- Partial mutate permission (v1.12.0+): a mutate operation missing from
  `allowed_mutate` leaves `audit` working, but `plan` and `apply` refuse the
  run with exit 2 before contacting any target, naming the operation.
- Existing statuses, exit codes and JSON keys; one provenance line (plugin,
  catalog, SHA-256) in `notes` or `reason`.
- An unlisted exit code of a mutate operation is a failure with possible
  change; a timeout or lost connection after dispatch is indeterminate.

## First-party firewalld

| Version | Types | Notes |
|---|---|---|
| 0.1.0 (v1.9.0+) | `firewalld.service` (present) | Runtime and permanent |
| 0.2.0 (v1.12.0+) | `.service`, `.port`, `.port_range` (present), `.protocol` | Removing `ssh` / `22/tcp` refused |
| 0.3.0 (v1.15.0+) | 0.2.0 + `.interface`, `.source`, `.zone`; `plugin` handler `reload` | Connection-risk control enforced |

Operations need root on the target. Rich rules are not supported. Measured on
Rocky Linux 9.8, Rocky Linux 10.2, Ubuntu 24.04 (and 26.04 for 0.3.0 exit
codes); other versions are not verified and Sinter does not check the version.

## Planned, not available

From the v1.17.0 design documents (proposed, not implemented, not released):

- Plugin format 2 with Core editors (`config.ini`, `config.directive`,
  `config.block`), a validate hook on staged files, include-aware reads, a
  typed SQL channel, OS profiles, semantic slot types.
- A third-party trust flow and `sinter plugin test`.
- Proof plugins (Samba, Apache, Nginx, MariaDB; Squid as data only).
- Exposing plugin types through MCP is deferred to a later major design.

Do not describe any of these as usable. If a product is not covered by a
built-in type or the firewalld plugin, say Sinter does not support it yet.
