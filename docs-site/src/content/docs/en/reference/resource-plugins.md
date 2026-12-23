---
title: Resource Plugins
description: Data-only Resource Plugins, the plugin root, the sinter plugin commands and the first-party firewalld, nginx and apache plugins.
---

*Available from v1.9.0. The `sinter plugin` commands, firewalld 0.2.0 and partial
mutate permission are new in v1.12.0; firewalld 0.3.0 and the `plugin` handler are new in v1.15.0.*

A Resource Plugin adds resource types named `<plugin>.<name>`, as data. No code
from a plugin runs in Sinter. Every program a plugin can run comes from a
capability catalog that lists fixed programs, argument templates with checked
operands, and the meaning of each exit status.

Sinter v1.17.0 carries three first-party plugins, each with its catalog:

| Plugin | Resource types | Releases |
|--------|----------------|----------|
| `firewalld` 0.1.0 | `firewalld.service` (present only) | v1.9.0 and later |
| `firewalld` 0.2.0 | `firewalld.service`, `firewalld.port`, `firewalld.port_range`, `firewalld.protocol` | v1.12.0 and later |
| `firewalld` 0.3.0 | the 0.2.0 types and `firewalld.interface`, `firewalld.source`, `firewalld.zone`; handler operation `reload` | v1.15.0 and later |
| `nginx` 0.1.0 (file format 2) | `nginx.install`, `nginx.site`; handler operation `reload` (Rocky Linux 10 aarch64 only) | v1.18.0 and later |
| `nginx` 0.1.1 (file format 2) | the same as 0.1.0, also on Rocky Linux 10 x86_64 | v1.20.0 and later |
| `apache` 0.2.0 (file format 2) | `apache.install`, `apache.vhost`; handler operation `reload` | v1.18.0 and later |

v1.18.0 adds `nginx` 0.1.0, the first plugin in file format 2:
`nginx.install` and `nginx.site`, with a validator and a reload handler. Its
setup, recipe and limits are in the [Nginx plugin guide](/en/guides/nginx-plugin/).
`sinter plugin install` refuses it, since only you can attest its validator.

v1.18.0 also adds `apache` 0.2.0 (`apache.install` and `apache.vhost`; Rocky Linux and
AlmaLinux 9 and 10 x86_64, Rocky Linux 10 aarch64, Ubuntu 24.04 and 26.04 x86_64), set up the same way; see the [Apache plugin guide](/en/guides/apache-plugin/).

Plugins for Samba, MariaDB, Squid or Caddy, the generic `config.directive`
editor and separately distributed first-party plugins are designed or proposed
only and are not available. From v1.19.0, signed third-party packages can be
installed in a separate store; see
[Third-party and development plugins](#third-party-and-development-plugins).

In `trust.toml`, catalogs from anyone else are not supported: a catalog pinned
there is used only when it is one of the reviewed first-party catalogs compiled
into this Sinter, and any other catalog is refused. Third-party packages are
recorded separately in `third-party.toml`. A release before v1.12.0 refuses
firewalld 0.2.0, and a release before v1.15.0 refuses firewalld 0.3.0.

A recipe without `plugins:` behaves as before, and the plugin root is not read.

## The plugin root

The plugin root is a directory on the controller:

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/firewalld-0.2.0.catalog.toml
  plugins/firewalld-0.2.0.plugin.toml
```

Give it with `--plugin-root DIR` on `validate`, `plan`, `apply`, `audit` and the
`sinter plugin` commands. The default is `$XDG_CONFIG_HOME/sinter/plugins`, else
`~/.config/sinter/plugins`. A recipe, a variables file or MCP input can never
choose it.

The root and every file in it must be owned by root or by the invoking user and
not writable by group or others. The same applies to the directories above it,
which may also be sticky. Symbolic links are refused. Any problem refuses the
recipe with exit 2 before anything runs.

- When Sinter runs as root (for example through `sudo`), only root-owned plugin
  files are accepted, whatever `HOME` points to.
- On Linux, a POSIX ACL entry that grants write to someone else is refused
  through the ACL mask. On macOS, an ACL entry that allows a change is refused too
  (from v1.19.0; see [Files and permissions](/en/guides/third-party-plugins/#b7-files-and-permissions)).
- Plugins are refused on non-Unix controllers.

## Install a plugin

*From v1.12.0.* Sinter carries the exact bytes of its first-party plugins and
catalogs. `sinter plugin install` writes them into the plugin root and adds their
entries to `trust.toml`; nothing is downloaded.

```sh
sinter plugin list                               # what this Sinter carries and what is installed
sinter plugin install firewalld@0.2.0 --dry-run  # show the plan, change nothing
sinter plugin install firewalld@0.2.0            # type "yes" to confirm
sinter plugin verify firewalld@0.2.0
```

The plan lists the files and trust entries it would write, every observe
operation of the catalog, and the mutate operations that would stay not allowed.

- **Your confirmation is an attestation.** Typing `yes` (or passing `--yes` when
  there is no terminal) states that you accept the catalog's observe operations
  as read-only. Sinter cannot prove that on the host; the classification rests on
  the catalog review.
- **No mutate operation is allowed by default.** `--yes` never allows one. Allow
  them by name with `--allow-mutate OP[,OP...]`, or every change operation of a
  resource type with `--allow-mutate-for TYPE[,TYPE...]`. There is no option that
  allows everything.
- Files are created with mode 0600 and directories with mode 0700. An existing
  file is never replaced, and an existing trust entry is never widened or
  narrowed: to change a permission, edit `trust.toml` yourself.
- One writer at a time: a second install or remove on the same root is refused.

`sinter plugin remove firewalld@0.2.0` takes the plugin out again. It removes only
files that still have the pinned first-party bytes, keeps a catalog another
trusted plugin uses, and keeps the previous trust file as `trust.toml.prev`. A
changed file is refused and nothing changes.

Exit codes: 0 done, nothing to do, or a dry run; 2 refused, with no change left;
5 a failure after a change began (the report lists what was changed). `--json`
prints one JSON document; the plan and messages go to standard error.

`sinter plugin list` and `sinter plugin verify` only read. `verify` exits 2 when
there is nothing to verify (no root, no trust file, or nothing pinned), when a
file differs from its pin, or when the loader refuses the plugin. None of the
`sinter plugin` commands reads a recipe or contacts a target, and MCP has no
plugin tool.

*From v1.18.0.* `sinter plugin describe ID@VERSION [TYPE] [--lang en|ja] [--json]`
shows a first-party plugin of this Sinter from its embedded files: its types,
fields and their documentation, OS profiles, operations, examples, and the MCP
and tunnel position. It opens no plugin root. `sinter plugin install` writes
file-format-1 plugins only (firewalld) and refuses the format-2 plugins
(`nginx` 0.1.0, `apache` 0.2.0): they have a validator, which only you can
attest in `trust.toml` (`attested_validator`), so you set them up by hand as
their guides describe and check the result with `sinter plugin verify`.
`install` never adds an `attested_validator` entry and keeps an existing one.

A plugin root set up by hand, as before v1.12.0, keeps working: copy the files
from [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
without changing a byte and pin them in `trust.toml`:

```toml
format = 1

[[catalog]]
id = "firewalld"
version = "0.2.0"
sha256 = "d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641"
attested_observe = ["state", "zone_defined", "service_defined", "query_service_runtime", "query_service_permanent", "query_port_runtime", "query_port_permanent", "query_protocol_runtime", "query_protocol_permanent"]
allowed_mutate = ["add_port_runtime", "add_port_permanent"]

[[plugin]]
id = "firewalld"
version = "0.2.0"
sha256 = "e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a"
```

## Partial mutate permission

*From v1.12.0.* Observe and mutate permissions are separate. Every observe
operation a plugin's types use must be attested, or the whole plugin is refused.
A mutate operation that `allowed_mutate` leaves out does not refuse the plugin:

- `audit` works, since it runs observe operations only.
- `plan` and `apply` refuse a run with exit 2 before contacting any target (no
  `ssh -G`, connection, backup or observation) when a resource could need a
  mutate operation that is not allowed. The message names the operations.

Allowing some mutate operations never allows the others, another type's, or the
plugin as a whole.

## Enable a plugin in a recipe

Declare the plugin at the top level of the recipe:

```yaml
plugins:
  - { id: firewalld, version: 0.2.0 }
```

Then use its types under `resources`:

```yaml
- id: allow_https
  type: firewalld.port
  with: { zone: public, port: 443/tcp, state: present }
```

`plugins` is allowed only in the top-level recipe. An included file that declares
it is rejected.

## How a plugin resource runs

- `plan` and `audit` run only the observe operations.
- `apply` runs a mutate operation only for a part whose observed state differs,
  and observes it again afterwards.
- Results use the existing statuses and exit codes, and no JSON key is added. Each
  plugin resource carries one provenance line (plugin, catalog and their SHA-256)
  in its existing `notes` or `reason`.
- `sinter mcp` refuses every manifest that declares `plugins`.

Sinter cannot prove that an operation a catalog classes as observe is read-only
on the host. That classification rests on the catalog review.

## firewalld types

Each type works separately on the runtime and the permanent configuration.
Before it observes anything, the plugin checks that the daemon runs and that the
zone (and, for a service, the service) exists. It never reloads, and never
changes a zone or an interface. The operations need root on the target: log in
as root or use `--sudo`.

| Type (version) | Fields | `state` |
|----------------|--------|---------|
| `firewalld.service` (0.1.0, 0.2.0) | `zone`, `service`, `state` | 0.1.0: `present`; 0.2.0: `present` or `absent` |
| `firewalld.port` (0.2.0) | `zone`, `port` (one port with its protocol, such as `8443/tcp`), `state` | `present` or `absent` |
| `firewalld.port_range` (0.2.0) | `zone`, `port` (a range such as `8000-8099/udp`), `state` | `present` only |
| `firewalld.protocol` (0.2.0) | `zone`, `protocol` (such as `gre`), `state` | `present` or `absent` |

Removing the `ssh` service and removing `22/tcp` are refused, since they could cut
the connection Sinter itself uses. A port range has no `absent`: firewalld answers
"no" for a range that is only partly allowed, so close ports one by one with
`firewalld.port`.

## firewalld 0.3.0

firewalld 0.3.0 is available from v1.15.0. It keeps everything of
0.2.0 and adds `firewalld.interface` (an interface in a zone),
`firewalld.source` (a network in a zone, canonical CIDR such as
`198.51.100.0/24`), `firewalld.zone` (a permanent zone; predefined zones
cannot be deleted) and a `reload` handler operation:

```yaml
handlers:
  - id: fw-reload
    type: plugin
    plugin: firewalld
    op: reload
```

A `plugin` handler runs one handler operation of an enabled plugin. Its
operation must be allowed in the trust file, or plan and apply refuse the run
before contacting any host. Every firewalld 0.3.0 change goes through the
connection-risk control (see [CLI: connection-risk approvals](/en/reference/cli/)):
interface and source changes always need an approval; removals need one when
they touch the management connection; anything Sinter cannot judge is
refused. A reload runs only when the permanent configuration still allows the
management connection. Rich rules are not supported.

## Third-party and development plugins

*Available from v1.19.0.*

A third-party plugin is a package (a directory, `.tar` or `.tar.gz`) with a
manifest `sinter-plugin.toml`, its own catalog and plugin (format 1; from v1.22.0 also
[format 2 for external HTTPS APIs](/en/guides/api-plugins/), which is checked but cannot run), and
an SSH signature of the manifest (`sinter-plugin.toml.sig`, namespace
`sinter-plugin@v1`). Sinter never downloads it: `github:` sources and URLs are
refused; download the file yourself and pass it.

Start with [Your First Plugin](/en/guides/plugin-quickstart/) to write one. How to
write, sign and distribute a plugin, and how to install and run one, is
in the [third-party plugin guide](/en/guides/third-party-plugins/); every key
of the files is in [Plugin file formats](/en/reference/plugin-format/).

> A valid signature shows who published these files. It does not show that they
> are safe, or that an observe operation cannot change the host.

```text
sinter plugin describe PACKAGE [--json]
sinter plugin publisher add PUBLISHER KEY.pub [--fingerprint SHA256:...]
sinter plugin install PACKAGE [--allow-mutate OP]... [--allow-mutate-for TYPE]...
                      [--catalog-sha256 HEX] [--ignore-compat] [--unsigned]
sinter plugin update  PACKAGE [--keep-mutate] [--allow-downgrade] [...]
sinter plugin permit  ID@VERSION --allow-mutate OP | --allow-mutate-for TYPE
sinter plugin unpermit ID@VERSION [OP]... [--all]
sinter plugin remove  ID@VERSION [--forget] [--dev]
sinter plugin publisher list | revoke PUBLISHER [--key SHA256:...]
sinter plugin publisher rotate PUBLISHER NEW_KEY.pub [--retire-old]
sinter plugin list | verify [--dev-plugins]
```

Every command takes `--plugin-root`, `--yes`, `--dry-run` and `--json` (except
`publisher list`, which takes `--plugin-root` and `--json`). Exit codes: 0
done, nothing to do or dry run; 2 refused, nothing changed; 5 a failure after
the change began (the report lists what remains).

What is recorded. Publisher keys, installed packages, catalog approvals and
mutate permissions are all in one file, `<plugin-root>/third-party.toml` (mode
0600, a `generation` counter; the previous content is kept in
`third-party.toml.prev`). The package files go to `third-party/`. Every
approval is bound to the package id, version, catalog SHA-256 and signing key;
a mutate permission is also bound to the digest of each operation's
definition. When any of them changes, the approval does not apply.

- `describe PACKAGE` shows a package before it is installed: the manifest,
  the digests (the catalog digest is the one to give to `install
  --catalog-sha256` after reviewing), every operation with its program and
  arguments, the types, and whether the Core rules accept it (exit 2 when they
  or the compatibility range do not). It opens no plugin root, starts no
  process and does not check the signature; `install` does.
- `publisher add` registers a public key (one OpenSSH line; Ed25519 or ECDSA;
  RSA refused). Check its fingerprint with the publisher through another
  channel. With `--yes`, `--fingerprint` with the full fingerprint is required.
  Registering a key approves no catalog and allows no operation.
- `install` shows the publisher and key, the digests, the compatibility range,
  every program the catalog runs on targets (`NEW` when no first-party catalog
  of this Sinter runs it), the observe operations you attest and the mutate
  operations allowed. Confirming approves the catalog. With `--yes`,
  `--catalog-sha256` with the digest shown in the plan is required. `--yes`
  never allows a mutate operation; only `--allow-mutate` and
  `--allow-mutate-for` do. A package whose `compat.sinter` range excludes this
  Sinter is refused unless `--ignore-compat`.
- An id of a first-party plugin or catalog, or of `trust.toml`, is refused. A
  third-party plugin uses only its own catalog and has no validator.
- `update` installs another version beside the installed one, shows what
  changes (operations and types added, removed or changed, and `DOWNGRADE`),
  and approves its catalog again. Mutate permissions are not carried, except with
  `--keep-mutate`, which carries only operations whose definition is
  unchanged, and only when the same key signed both versions. A lower version
  needs `--allow-downgrade`. The same version signed by another registered key
  is re-pinned: its old approvals are removed and asked for again.
- `permit` and `unpermit` change only the mutate permissions of an installed
  package.
- `publisher revoke` marks a key revoked in one write. Every plugin it signed
  is refused from the next run that loads plugins; a run that has already
  loaded it finishes with it. The records are kept, so `list` and `verify`
  show them as `revoked-key`. A revoked key can never be registered again in that
  plugin root. `publisher rotate` adds the next key;
  `--retire-old` retires the current one (packages it signed keep loading; it
  signs no new install). No approval moves to a new key.
- `remove` deletes the package's records and files. A tombstone keeps the same
  version from being installed again with other bytes; `--forget` removes it.
- `verify` checks every installed package as the loader does, verifies the
  stored signatures again (it needs `/usr/bin/ssh-keygen`, OpenSSH 8.1 or
  later), and reports files no record names (`orphan-file`, `orphan-temp`,
  `orphan-dir`). It removes nothing.

Each write takes the root's `.lock` without waiting, plans again under the
lock and refuses when anything changed, writes the new package files (never
replacing an existing file), then replaces `third-party.toml` in one step.
Files of an interrupted command are removed again, or reported by `verify`;
the loader never reads them.

Results of a third-party plugin resource name it: `registry=third-party
publisher=... key=SHA256:... store_generation=N`.

### Development store

`install --unsigned` puts an unsigned package into the development store
`dev/` of a plugin root of its own. A root that has `trust.toml` or
`third-party.toml` refuses it, and a root with a development store refuses
first-party and signed installs. Recipes use a development plugin only with
`--dev-plugins` on `validate`, `plan`, `apply` and `audit`, which prints a
warning on every run. `serve`, the runner, MCP and the tunnel never load it.
There is no promotion: sign the package and install it normally.

> The development store (--unsigned, --dev-plugins) is not an OS sandbox.
> Sinter isolates only which trust records it reads. Development plugin
> operations run real programs on the target over SSH (as root with --sudo),
> like any plugin, and can change it; without a signature nobody vouches for
> who wrote them. Use them with disposable targets (test VMs or containers)
> and a dedicated plugin root.

### JSON reports

`--json` prints one document (`format` 1) with: `command`, `result`
(`planned`, `installed`, `updated`, `removed`, `permitted`, `unpermitted`,
`added`, `revoked`, `rotated`, `nothing-to-do`, `refused` or `partial`),
`dry_run`, `plugin_root`, `plugin`, `tier` (`third-party` or `unsigned-dev`),
`publisher`, `key` (`sha256`, `fingerprint`, `type`), `signature_valid`,
`digests` (`manifest`, `catalog`, `plugin`), `compat` (`sinter`, `this`, `ok`,
`ignored`), `programs` (`path`, `new`), `attested_observe`, `allowed_mutate`,
`mutate_not_allowed`, `carried_mutate`, `changes` (update: `+`/`-`/`~` lines for operations and types, and `upgrade` or `DOWNGRADE`), `directories_created`,
`files_written`, `files_removed`, `store`, `store_change`, `generation` and
`verify`. Fields that do not apply are empty or absent. `plugin list --json`
and `plugin verify --json` add a `stores` object (`third_party_generation`,
`dev_generation`, `plugins` with `id`, `version`, `tier`, `publisher`, `key`,
`status`, `allowed_mutate`, `installed_at`, `approved_at`, `granted_at`, `key_state`, `key_state_changed_at`, `reason`; `development_hidden`; `findings`).

## Verification

firewalld 0.1.0 and 0.2.0 were measured on real hosts, and run through Sinter, on
these systems:

| OS | firewalld |
|----|-----------|
| Rocky Linux 9.8 | 1.3.4 |
| Rocky Linux 10.2 | 2.4.3 |
| Ubuntu 24.04 | 2.1.1 |

The exit codes of firewalld 0.3.0 were measured on the same three systems and on
Ubuntu 26.04 (firewalld 2.3.1).

Not verified:

- Other OS and firewalld versions. Sinter does not check the version.
- The [release acceptance](/en/compatibility/platforms/) checks, from
  v1.12.0, the `sinter plugin` commands and the refusal of `plan` and `apply`
  without a mutate permission. From v1.15.0 it also runs firewalld 0.3.0 on
  disposable objects only (a zone, a dummy interface, a source network, the
  reload handler) over a declared loopback management path. It makes no
  firewalld 0.1.0 or 0.2.0 change and no change on a real management path.
  In v1.17.0 both ran on Ubuntu 24.04/26.04, Rocky Linux 9/10 and AlmaLinux
  9/10; RHEL 9/10 were not run.
- Sinter's own timeout on a real host (a mutation whose outcome is unknown, reported
  as indeterminate). It is covered by tests only.
- Installing plugins on controllers whose file systems have no hard links (install
  then refuses).
