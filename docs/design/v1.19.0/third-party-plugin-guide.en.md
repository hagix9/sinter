# Third-party Resource Plugins: author and operator guide

> **Superseded for users by the documentation site (v1.22.0):** the
> maintained guide is `docs-site/src/content/docs/en/guides/third-party-plugins.md`
> (site page "Writing Third-party Plugins") and the file reference is
> `docs-site/src/content/docs/en/reference/plugin-format.md`. This file is
> kept as the v1.19.0 design-time record; released in v1.19.0.
>
> ADR 0011 is Accepted for the decided parts
> (Owner decision R5, 2026-12-16). The command reference is the
> "Third-party and development plugins" section of the Resource Plugins
> reference (docs-site); this guide explains how to use the commands. Part A
> is for plugin authors, part B for the people who install and run plugins.
> Japanese version: `third-party-plugin-guide.ja.md`. Design:
> `third-party-plugins.md`. A complete local example (sample plugin, build
> and signing script, end-to-end acceptance script):
> `examples/third-party-plugin/`.
>
> Two statements hold for everything below:
>
> - A valid signature shows who published these files. It does not show
>   that they are safe, or that an observe operation cannot change the
>   host.
> - The development store (--unsigned, --dev-plugins) is not an OS
>   sandbox. Sinter isolates only which trust records it reads. Development
>   plugin operations run real programs on the target over SSH (as root
>   with --sudo), like any plugin, and can change it; without a signature
>   nobody vouches for who wrote them. Use them with disposable targets
>   (test VMs or containers) and a dedicated plugin root.

## Premises

You can write, distribute and install a Resource Plugin without a change
to Sinter, without a Sinter release, without an approval by the Sinter
project and without an official registry. There is no central server,
store or account. Each user decides on their own machine whom to trust.

A plugin is **data only**: no code, scripts, executables or install hooks.
Sinter checks it with fixed Core rules and runs it only through two
channels that Sinter implements: observe (read state) and mutate (change
it). Installing a plugin runs nothing on any host; the only program Sinter
starts while installing, updating, listing or verifying is `ssh-keygen`
(to check signatures).

# Part A: writing a plugin

## A1. Package layout

```text
example_marker-0.1.0/
  sinter-plugin.toml                          manifest (signed)
  sinter-plugin.toml.sig                      SSH signature, namespace sinter-plugin@v1
  catalogs/example_marker-0.1.0.catalog.toml  operations: program, argv, exit codes
  plugins/example_marker-0.1.0.plugin.toml    resource types
  README.md, LICENSE                          optional; read for display only, never stored
```

A package is that directory, or a `.tar`, `.tar.gz` or `.tgz` of it. The
archive holds the files either below one top directory `<id>-<version>/`
or at its top (`./`). Sinter refuses, before anything is written:

- absolute names, `..`, backslashes, names longer than 100 bytes, two
  members with the same name, and any member not listed above;
- symbolic and hard links, devices, FIFOs, PAX and GNU long-name headers
  and macOS AppleDouble (`._*`) files;
- more than 8 files or 4 directories, an input over 1 MiB, more than
  512 KiB unpacked, a TOML file over 64 KiB, a signature over 16 KiB.

Build the archive as plain ustar:

```sh
COPYFILE_DISABLE=1 tar --format ustar -czf example_marker-0.1.0.tar.gz example_marker-0.1.0
```

(`COPYFILE_DISABLE=1` keeps macOS from adding AppleDouble files; GNU tar
accepts the same options.) `examples/third-party-plugin/build-package.sh`
does all of this for the sample, digests and signature included.

## A2. Catalog rules

Each `[[op]]` is checked by the Core rules (DESIGN §38.6):

- `class` is `observe` or `mutate`. Third-party catalogs have no
  `validator` operations.
- `program` is an absolute path directly under `/usr/bin/` or
  `/usr/sbin/`; shells, interpreters, `env`, `sudo`, transfer tools, `cp`,
  `mv`, `rm`, `chmod`, `tee`, `dd` and similar are refused.
- `argv` has at most 16 tokens. Literals are 1–128 printable ASCII
  characters without spaces. A value slot is a whole token `{name}` after a
  literal `--`, or `--option={name}`; a slot is never part of a longer
  literal, so a value can never be a path.
- Slots are typed (`ident`, `port_spec`, `ifname`, `cidr`, `ifaddr`); an
  `ident` value starts with a letter or digit, so it can never be an option.
  There is no `sensitive` attribute and no path type.
- `exit` is a closed map of exit codes to states; any other exit status is
  an error. Mutate operations map only to `ok`.
- An observe operation may map trimmed output lines to states
  (`stdout_map`). Mutating-looking tokens (`--add`, `set`, `on`, …) in an
  observe argv are refused by a lint, but the lint is only a second line:
  **Sinter cannot prove that an observe operation is read-only**. Users
  attest it when they approve your catalog.
- `timeout_secs` is 1–120.
- A catalog whose mutate operations run `firewall-cmd`, `nmcli`, `ip` or
  `busctl` can change the management connection; without a reviewed
  connection-risk classification (first-party only) plan and apply refuse
  its resources.

## A3. Plugin rules

- Format 1 only. A third-party plugin uses only its own catalog (same id
  and version); it cannot reference a first-party catalog.
- Ids are `[a-z][a-z0-9_]*` (at most 32 bytes); versions are
  `MAJOR.MINOR.PATCH`; types are named `<plugin id>.<name>`.
- An id that a first-party plugin of the user's Sinter (or the user's
  `trust.toml`) already uses is refused (id collision).
- `fields` (`ident`, `port_spec`, `port_single`, `enum`), `precheck`
  (observe operation and expected state), `facet` (observe, `want`,
  `ensure` = state → mutate operation) and `deny` (refused combinations).

## A4. Manifest

`sinter-plugin.toml` names `[package]` (`id`, `version`, `publisher`,
`summary` en and optional ja, `license`, optional `homepage`),
`[compat]` (`sinter` range such as `">=1.19.0, <2.0.0"`, `plugin_format =
1`, optional `os` list), one `[[file]]` per catalog and plugin with its
SHA-256, and `[permissions]` (the observe and mutate operation ids, which
must equal those of the catalog). An optional `[rotation] next_key`
announces your next public key; Sinter shows it but never registers it.
Every table refuses unknown keys. See the sample's
`sinter-plugin.toml.in`.

## A5. Signing

Use your own key; no account is needed. Ed25519 and ECDSA keys are
accepted, RSA keys are refused.

```sh
ssh-keygen -t ed25519 -f ~/keys/sinter-plugin-signing -C example-dev
ssh-keygen -Y sign -f ~/keys/sinter-plugin-signing -n sinter-plugin@v1 sinter-plugin.toml
# writes sinter-plugin.toml.sig; then build the archive
ssh-keygen -l -E sha256 -f ~/keys/sinter-plugin-signing.pub   # the fingerprint users check
```

The signature covers the manifest, and the manifest holds the digest of
every file, so changing any file after signing makes the package refused.
Publish the public key and its `SHA256:` fingerprint where users can check
them through another channel than the package (your web site, the
repository README). Never put a private key into a package or repository.

## A6. Testing your plugin

```sh
sinter plugin describe ./example_marker-0.1.0.tar.gz       # what users will see; Core rules
sinter plugin install ./example_marker-0.1.0.tar.gz --unsigned --plugin-root ~/dev-root
sinter audit  recipe.yaml --plugin-root ~/dev-root --dev-plugins --host test-vm
sinter apply  recipe.yaml --plugin-root ~/dev-root --dev-plugins --host test-vm
```

Use the development store with a plugin root of its own and a disposable
target. **Measure on real hosts**, per OS and program version: exit codes,
output lines, and idempotence (a second apply changes nothing). The Sinter
project does not measure third-party plugins; publish your measurements.
`examples/third-party-plugin/e2e-local-acceptance.sh` shows the whole
cycle on one host.

## A7. Distribution and updates

Distribute the file anywhere (a release page, a web server, a file share).
Sinter never downloads: `github:` references and URLs are refused, and the
user installs from a local file.

A new version is a new package (a new version number). The same version
with other bytes is refused, even after a remove (unless the user removes
it with `--forget`). A new version is installed beside the old one; users
approve its catalog again, and mutate permissions are carried only for
operations whose definition did not change, only when the user asks
(`--keep-mutate`), and never across a change of signing key.

# Part B: installing and running plugins

## B1. Register the publisher's key

Get the public key and its fingerprint from the publisher through a
channel you trust, separately from the package. Then:

```sh
sinter plugin publisher add example-dev ./example-dev.pub                  # shows the fingerprint, asks
sinter plugin publisher add example-dev ./example-dev.pub --yes --fingerprint SHA256:...
sinter plugin publisher list
```

`--yes` needs `--fingerprint`, which must equal the key's fingerprint.

## B2. Review and install

```sh
sinter plugin describe ./example_marker-0.1.0.tar.gz     # operations, programs, digests
sinter plugin install  ./example_marker-0.1.0.tar.gz --dry-run
sinter plugin install  ./example_marker-0.1.0.tar.gz     # review, then confirm
sinter plugin install  ./example_marker-0.1.0.tar.gz --yes --catalog-sha256 <digest from the plan>
```

The plan shows the publisher and key, the digests, the compat range, every
operation with its program and arguments (`NEW` marks a program no
first-party catalog runs), the observe operations you attest are read-only,
and the files it will write. Confirming approves the catalog for audit:
observe operations only. **No mutate operation is allowed by install
itself** unless you name it (`--allow-mutate OP`, `--allow-mutate-for
TYPE`); `--yes` alone never allows one. Allow them later with:

```sh
sinter plugin permit example_marker@0.1.0 --allow-mutate create_marker
sinter plugin unpermit example_marker@0.1.0 --all
```

A permission is bound to the exact package, catalog digest, signing key
and operation definition.

## B3. Use

A recipe enables the plugin explicitly:

```yaml
version: 1
plugins:
  - { id: example_marker, version: 0.1.0 }
resources:
  - id: marker
    type: example_marker.marker
    with: { state: present }
```

`audit` runs observe operations only. `plan` and `apply` refuse, before
contacting any target, a resource that could need a mutate operation you
have not allowed. Results name the source:
`registry=third-party publisher=… key=SHA256:… store_generation=N`.
`serve`, the runner, MCP and the ChatGPT tunnel do not offer third-party
or development plugins.

## B4. Update, remove, revoke

```sh
sinter plugin update ./example_marker-0.2.0.tar.gz            # shows the changes, approve again
sinter plugin update ./example_marker-0.2.0.tar.gz --keep-mutate
sinter plugin remove example_marker@0.1.0                     # keeps a tombstone
sinter plugin publisher revoke example-dev                    # every package of that key
sinter plugin publisher rotate example-dev ./next.pub --retire-old
```

- `update` shows what changed (`+`, `-`, `~` for operations and types,
  `DOWNGRADE`); a lower version needs `--allow-downgrade`.
- `revoke` takes effect from the next run: a validate, plan, apply or audit
  that already loaded its plugins finishes with them (Sinter does not stop
  running commands). Stop such a run yourself if needed.
- `rotate --retire-old`: packages signed by the old key keep loading; the
  old key signs no new install.

## B5. Check

`sinter plugin list` and `sinter plugin verify` show every store plugin
with its status (`installed`, `retired-key`, `revoked-key`,
`inconsistent-grant`, `refused`; verify also checks stored signatures:
`signature-invalid`). `verify` reports files no store names (`orphan-file`,
`orphan-temp`, `orphan-dir`) and never deletes them.

An interrupted command leaves the store wholly old or wholly new. Files it
left behind:

- A `remove` interrupted after its commit: run the same
  `sinter plugin remove ID@VERSION` again. The tombstone keeps the digests
  of every stored file (the signature included), and only files with those
  bytes are removed.
- A re-pin (`update` of the same version with another key) interrupted
  after its commit leaves the old key's signature file. No record names it,
  so no command removes it (the plan of a later `remove` says it keeps it):
  it does not affect loading, and `verify` reports it (`orphan-file`, then
  `orphan-dir` after the version is removed). Remove it yourself.
- A temporary name (`.NAME.tmp-...`) that could not be removed is reported
  as `orphan-temp` (next to a data file it can be a second hard link of
  it, which `verify` then also reports). Remove it yourself.

## B6. The development store

`install --unsigned` puts an unsigned package into `dev/` of a plugin root
that has neither `trust.toml` nor `third-party.toml`; a root with a
development store refuses signed and first-party installs. Development
plugins load only with `--dev-plugins` on validate, plan, apply, audit or
explain, each run prints a warning, and their results are marked
`unsigned-dev`. Nothing promotes a development plugin to the signed store.
It is not an OS sandbox (see the statements at the top).

## B7. Files and limits

- `third-party.toml` (mode 0600) is the only record of trust: publisher
  keys, packages, catalog approvals and mutate permissions. Each command
  writes it once (`third-party.toml.prev` keeps the previous content) under
  the root's `.lock`. Do not edit it: an inconsistent record makes the
  affected plugins refused (fail closed).
- Package data is in `third-party/` (catalogs, plugins and the signed
  manifests); development data in `dev/`.
- Not allowed: changing the OS at install time, scripts, native code
  (no dylib, WASM or external-process plugins), operations that claim to
  observe but change the host, secrets in argv or in a package.
- Permissions (v1.19.0): the plugin root, its directories and files and
  their ancestors must belong to you and must not be writable by group or
  others. On macOS this also covers access control lists: an object with an
  ACL entry that allows anyone (including you) to write, append, add or
  delete entries, or change its attributes, permissions or owner is refused
  with "an ACL entry allows changing it", as is one whose ACL cannot be read
  (for example on a file system without ACL support). Deny entries (macOS
  puts `everyone deny delete` on your home folder) and read-only entries are
  accepted. Sinter never changes an ACL: remove the entry yourself, for
  example `chmod -a "<entry>" <path>` (list them with `ls -le`). A root that
  worked with an earlier release can therefore be refused after the update.
  This applies to first-party plugins, third-party plugins and the Skills
  registry. On Linux, a POSIX ACL entry that grants write shows in the group
  bits of the mode, which are already checked. NFSv4 ACLs, managed (MDM)
  Macs and Windows are not verified.
