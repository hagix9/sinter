---
name: sinter-plugin-development
description: "Sinter Resource Plugins as implemented and as planned. Covers the data-only plugin contract (DESIGN §38): capability catalogs, plugin definitions (file format 1 and the first-party-only format 2), trust.toml with attested validators, the plugin root, Core-fixed verification rules, the first-party plugins (firewalld 0.1.0 / 0.2.0 / 0.3.0, nginx 0.1.0, apache 0.2.0), OS profiles, partial mutate permission, signed third-party packages (v1.19.0+), the sinter plugin commands, how plugin resources run, and what is not available (Samba / MariaDB / Squid / Caddy plugins, MCP and tunnel use). Use when someone wants to use, review or write a plugin, or asks whether Sinter can be extended for a product."
license: Apache-2.0 OR MIT
---

# Resource Plugins

Japanese: [references/ja.md](references/ja.md).

## Status in one paragraph

Plugins are **data only** (v1.9.0+): no code from a plugin runs in Sinter.
Every program a plugin can run comes from a capability catalog of fixed
programs, argv templates with checked operands and closed exit-code maps.
Two sources are accepted: **reviewed first-party** catalogs and plugins
compiled into Sinter, pinned in `trust.toml`, and, from v1.19.0, **signed
third-party packages** you install from a local file (next section). A
third-party catalog pinned in `trust.toml` is refused. The first-party
plugins are `firewalld` (file format 1) and, from v1.18.0,
`nginx` 0.1.0 and `apache` 0.2.0 (file format 2). Plugin file format 2 is
implemented for first-party plugins only (v1.18.0+): OS profiles, more field
kinds, expansion into built-in resources, and config types that publish a
Sinter-owned configuration file through a validated pipeline. Downloading a
plugin (URL, GitHub), a public registry, `sinter plugin test`, a typed SQL channel and the generic config
editors (`config.ini`, `config.directive`, `config.block`) are **not
available**.

## Third-party plugins (v1.19.0+)

Anyone can write, sign and distribute a plugin without a change to Sinter.
A package is a directory, `.tar` or `.tar.gz` with a manifest
(`sinter-plugin.toml`), one catalog and one plugin file (file format 1; packages
for external HTTPS APIs are described below), and an
SSH signature (`ssh-keygen -Y sign -n sinter-plugin@v1`, Ed25519 or ECDSA).

```sh
sinter plugin describe ./PKG.tar.gz                              # review it
sinter plugin publisher add NAME KEY.pub --fingerprint SHA256:...  # trust the publisher
sinter plugin install ./PKG.tar.gz                               # approves audit only
sinter plugin permit ID@VERSION --allow-mutate OP                # allow a change
```

`update`, `unpermit`, `publisher revoke` / `rotate` and `remove` complete the
set; the records are in `third-party.toml`, separate from `trust.toml`. The
same Core-fixed rules apply; a third-party catalog has no `validator`
operations and cannot use an id of a first-party plugin. A valid signature
shows who published the files, not that they are safe. `--unsigned` with
`--dev-plugins` is for development with disposable targets; it is not an OS
sandbox. MCP and the tunnel offer no plugin. Author guide and sample in the
Sinter repository: `docs/design/v1.19.0/third-party-plugin-guide.en.md`,
`examples/third-party-plugin/`; a starter to copy and change:
`examples/plugin-starter/` (`rename.sh` gives it another id or version, `check.sh`
checks it without a server, `package.sh` packages and signs it).

External HTTPS APIs (v1.22.0+): a package with `compat.plugin_format = 2` and
`transport = "https"` describes requests to a web API. Sinter checks,
describes, installs and verifies it. **The released Sinter runs no operation of it**: a
recipe that names it is refused, nothing is sent, no credential is read. A Sinter built
with the cargo feature `api` (v1.25.0+) compares: `sinter validate`, `plan` and `audit`
with `--api PROFILE`, `GET` only, profile in
`~/.config/sinter/api.toml`. With `bearer` it reads public HTTPS hosts. With `aws-sigv4`
it reads only S3 and only from an AWS Emulator on the same machine (`emulator =
"https://127.0.0.1:PORT"`, keys made by the emulator); there is no way to reach AWS, so
never put an AWS key there. MCP, the tunnel and the runner refuse it always, and `apply` too,
except in a build with the cargo feature `api-emulator-write`: `sinter apply --api PROFILE`
then makes, changes and deletes S3 buckets of that emulator only (profile keys
`attest_writes`, `allow_delete`). Map only a code that
proves absence to `absent`: when the service cannot tell "missing" from "not permitted",
leave it out, and the result is `not_determined`. Do
not present it as a way to change a real service. Its `read` entries are the author's declaration, not a
proof. `aws` and `cloudflare` are reserved ids. Sample:
`examples/plugin-starter-api/`.

## Layers

| Layer | What it is | Who controls it |
|---|---|---|
| Core | Engine, verification rules, two execution channels, mutation permit, results | Sinter release |
| Capability catalog | Operations: program, argv template, slots, timeout, exit map, class `observe` / `mutate` | Reviewed first-party (compiled-in registry), or the publisher of a third-party package |
| Plugin definition | Types `<plugin>.<name>`: fields, prechecks, facets naming catalog operations | Data |
| `trust.toml` | Pins by SHA-256; attested observe and allowed mutate operations | Controller owner |
| Recipe | `plugins: [{ id, version }]` and the plugin types | Recipe author |
| OS profiles (format 2) | Per OS family: os-release `ID` allow list, major version range, architecture, package and unit names, operation variants | First-party registry data compiled into Sinter |

## Files (all TOML; unknown keys refused)

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/<id>-<version>.catalog.toml
  plugins/<id>-<version>.plugin.toml
```

- `trust.toml` (`format = 1`): `[[catalog]]` with `id`, `version`, `sha256`,
  `attested_observe`, `allowed_mutate` and, from v1.18.0, the optional
  `attested_validator`; `[[plugin]]` with `id`, `version`, `sha256`.
- Catalog (`format = 1`): `id`, `version`, `[[op]]` with `id`, `class`
  (`observe`, `mutate`, and from v1.18.0 `validator`), `program`, `argv`,
  `timeout_secs`, `slots`, `exit` (code -> state) and, observe only,
  `stdout_map`.
- Plugin, file format 1: `id`, `version`, `catalog = { id, version }`, `[[type]]` with
  `name`, `fields` (`ident`, `port_spec`, `port_single`, `enum`, `ifname`, `cidr`, `ifaddr`), `precheck`,
  optional `deny`, and `[[type.facet]]` with `name`, `observe`, `want`,
  `ensure`. A plugin file has no key for a program, argv, environment, working
  directory or standard input. Files must not contain secrets.
- Plugin, file format 2 (first-party only, v1.18.0+): `format = 2`,
  `requires_core` (capabilities this Sinter must provide, else the plugin is
  refused before contact), documented types and fields (`doc = { en, ja }`),
  validated examples, field kinds `name`, `int`, `bool`, `size`,
  `path_under`, `list`, `secret`, `optional` with `default`. A type either
  uses facets over its catalog, or `[[type.expand]]` into built-in
  `package` / `service` resources (`<id>/<part>`, with a Core-set origin
  record a recipe cannot write), or `[type.config]`: one Sinter-owned file
  rendered by a Core renderer (`render.nginx@1`, `render.apache@1`), checked
  by a `validator` operation on a staged tree, published atomically with the
  policy SELinux label, and reloaded by a `plugin` handler whose effect a
  probe confirms; a failed reload restores the previous files. A target no OS
  profile matches is `os_unsupported`, with nothing run for the resource.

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
- `deny` rules (at most 16 per type) only refuse; for example removing the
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

## Commands (v1.12.0+; `describe` v1.18.0+)

```sh
sinter plugin list                               # embedded first-party files and the root's content
sinter plugin describe apache@0.2.0 --lang en    # types, fields, OS profiles, operations, examples
sinter plugin install firewalld@0.3.0 --dry-run  # show the plan, change nothing
sinter plugin install firewalld@0.3.0            # type "yes" on a terminal (--yes otherwise)
sinter plugin verify firewalld@0.3.0             # read-only check against pins, registry, loader
sinter plugin remove firewalld@0.3.0
```

- Install writes format-1 plugins only. It refuses `nginx@0.1.0` and
  `apache@0.2.0`: their validators must be attested by the controller owner,
  so their files are copied and pinned by hand as their guides describe and
  checked with `sinter plugin verify`. Install never adds an
  `attested_validator` entry and keeps an existing one.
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
  plugin tool and refuses manifests with `plugins`, plugin types or resources
  expanded from a plugin; the tunnel refuses them too (also for read-only
  plan and audit).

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

## First-party nginx and apache (v1.18.0+, file format 2)

| Plugin | Types | Supported targets (measured) |
|---|---|---|
| `nginx` 0.1.0 | `nginx.install`, `nginx.site` (`conf.d/sinter-<name>.conf`); `plugin` handler `reload` | Rocky Linux 10 aarch64 only |
| `nginx` 0.1.1 (v1.20.0+) | the same as 0.1.0 | Rocky Linux 10 aarch64 and x86_64 |
| `apache` 0.2.0 | `apache.install`, `apache.vhost` (`sinter-<name>.conf`); `plugin` handler `reload` | Rocky Linux / AlmaLinux 9 and 10 x86_64, Rocky Linux 10 aarch64, Ubuntu 24.04 / 26.04 x86_64 |

Every other OS, version or architecture is `os_unsupported` before anything
runs; RHEL 9 / 10 match the EL profiles but are not verified. A site or
vhost must notify a `plugin` handler of `reload`. There is no free-form
directive. The validators (`nginx -t`, `httpd -t -f`, `apache2 -t -f`) run as
root on the target, and only when `attested_validator` lists them.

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

Designed or proposed only (`docs/design/v1.17.0/`, `docs/design/v1.18.0/`),
not implemented in this Sinter:

- Plugins for Samba, MariaDB, Squid and Caddy, and the generic Core editors
  (`config.ini`, `config.directive`, `config.block`).
- A typed SQL channel.
- A public plugin registry, downloading plugins, the nginx/apache kind of file
  format 2 (`config`, `expand`) for third-party plugins, and `sinter plugin test`.
- Changing anything through an external HTTPS API plugin.
- Exposing plugin types through MCP or the tunnel.

Do not describe any of these as usable. If a product is not covered by a
built-in type or by the firewalld, nginx or apache plugin (on its supported
targets), say Sinter does not support it yet, and that a third-party plugin
is possible within the rules above.
