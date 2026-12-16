# Third-party Resource Plugin developer guide (design draft)

> **Design draft, partly implemented in the v1.19.0 development line
> (not released, not independently audited).** ADR 0011 is Accepted for
> the decided parts (Owner decision R5, 2026-12-16). `sinter plugin install
> <package>`, `update`, `remove`, `permit`, `unpermit`, the `publisher`
> subcommands and `--dev-plugins` are implemented (stages S0-S6); the
> current command reference is the "Third-party and development plugins"
> section of the Resource Plugins reference. Sections marked "proposed"
> below may still differ from the implementation until the guide is
> revised (stage S7). Japanese version: `third-party-plugin-guide.ja.md`.
> Design: `third-party-plugins.md`.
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

## 1. Goal and premises

You write, distribute and let users install your own Resource Plugin
without a change to Sinter, without a new Sinter release, without an
individual approval by the Sinter project and without registration in an
official registry. No central server, store or account is involved. Each
user decides on their own machine whom to trust.

A Sinter plugin is **data only**: no code, scripts, executables or install
hooks. Sinter verifies it with fixed Core rules and runs it only through
two Core-implemented channels (observe and mutate).

## 2. What works today (v1.19.0)

Today a third party can only write a format-1 plugin that uses the
operations of an **existing first-party catalog**; the user copies it into
the plugin root, computes its SHA-256 and appends a `[[plugin]]` entry to
`trust.toml` by hand (ADR 0011 §2 C-5). A catalog with a new program is
refused even when pinned ("not a reviewed first-party catalog of this
Sinter"), and `sinter plugin verify` reports the hand-written plugin as
`unsupported-by-this-sinter`.

## 3. Package layout (proposed)

```text
sinter-example-sebool-0.1.0/
  sinter-plugin.toml                         package manifest (signed)
  sinter-plugin.toml.sig                     SSH signature (namespace sinter-plugin@v1)
  catalogs/example_sebool-0.1.0.catalog.toml operations (program, argv, exit codes)
  plugins/example_sebool-0.1.0.plugin.toml   resource types
  README.md, LICENSE                         optional (never installed)
```

Distribute the directory itself or a `.tar` (`.tar.gz` depends on Owner
decision OD-G4). Links, special files and any other member name are
refused; each TOML file is at most 64 KiB, the package at most 256 KiB.

Sample: `docs/design/v1.19.0/third-party-plugin-sample/` (data only; not
embedded in Sinter, never installed).

## 4. Catalog (operation) rules

Each `[[op]]` is checked by Sinter's Core rules (DESIGN §38.6):

- `class` is `observe` (reads state) or `mutate` (changes it). Third
  parties cannot use `validator` (OD-G6).
- `program` is an absolute path directly under `/usr/bin/` or `/usr/sbin/`;
  shells, interpreters, `env`, `sudo`, transfer and file tools are refused.
- `argv` has at most 16 tokens; a value slot is either a whole token
  `{name}` after a literal `--`, or `--option={name}`.
- Slots are typed (`ident`, `port_spec`, `ifname`, `cidr`, `ifaddr`); an
  `ident` starts with a letter or digit, so a value can never be an option.
  There is no path type.
- `exit` is a closed map; any other exit status is an error; mutate
  operations map to `ok` only.
- An observe operation may map output lines to states with `stdout_map`.
- Mutating-looking tokens (`--add`, `set`, `on`, …) in an observe argv are
  refused by a lint. The lint is a second line only: **Sinter cannot prove
  that an observe operation is read-only** (DESIGN §38.13).
- `timeout_secs` is 1–120.

## 5. Plugin (resource type) rules

- A type is named `<plugin id>.<name>`; ids are `[a-z][a-z0-9_]*` (≤32
  bytes), versions `MAJOR.MINOR.PATCH`.
- `fields` (`ident`, `port_spec`, `port_single`, `enum`), `precheck`
  (observe + expected state), `facet` (observe, `want`, `ensure` = state →
  mutate operation), `deny` (refused value combinations).
- A third-party plugin id may not equal a first-party plugin id of the
  Sinter it runs on (OD-G7).

## 6. Manifest and compatibility declaration

`sinter-plugin.toml` names the id, version, publisher, summary (en/ja),
licence, the compatible Sinter range (`compat.sinter`), the plugin format,
the SHA-256 of each file and the declared permissions (observe and mutate
operation names). See `third-party-plugins.md` §3.2 and the sample's
`sinter-plugin.toml`. The declared permissions must equal what Sinter
computes from the catalog. Packages have no dependencies on other packages
(first implementation).

## 7. Local validation (proposed)

```text
sinter plugin describe ./sinter-example-sebool-0.1.0/     # types, operations, permissions
sinter plugin install ./sinter-example-sebool-0.1.0/ --dry-run --unsigned
sinter audit --host <host> recipe.yaml                    # observe only (works without mutate permission)
sinter plan  --host <host> recipe.yaml                    # after allowing mutate (refused before contact otherwise)
```

**Measure on real hosts**, per OS and program version: exit codes, output
lines and idempotence (a second apply changes nothing). The Sinter project
does not measure third-party plugins; publish your measurements in the
README.

## 8. Signing

Create your own key (no account is needed):

```text
ssh-keygen -t ed25519 -f ~/.ssh/sinter-plugin-signing -C example-dev
ssh-keygen -Y sign -f ~/.ssh/sinter-plugin-signing -n sinter-plugin@v1 sinter-plugin.toml
# -> sinter-plugin.toml.sig
```

Publish the public key (`.pub`) and its fingerprint where users can check
it through another channel (your website, the repository README). Never
put the private key into a package or repository. To change keys, name a
successor key in a manifest signed by the current key (OD-G8), or ask users
to register the new key.

**A signature shows who published the files. It is not a safety guarantee.**

## 9. Distribution and installation (proposed)

Distribute anywhere: GitHub Releases, your own web server, a company file
share. The user then runs:

```text
sinter plugin publisher add example-dev ./example-dev.pub     # check the fingerprint, type yes
sinter plugin install ./sinter-example-sebool-0.1.0.tar       # review content and permissions (audit only)
sinter plugin install ./sinter-example-sebool-0.1.0.tar --allow-mutate-for example_sebool.boolean
```

Users never compute a digest or edit `trust.toml`. A recipe still enables
the plugin explicitly: `plugins: [{ id: example_sebool, version: 0.1.0 }]`.
Plugin types, third-party ones included, are not available through MCP or
the ChatGPT tunnel.

## 10. Updates

A new version is installed beside the old one and Sinter shows the
difference (types, operations and permissions added or changed). An update
that widens permissions always needs a new approval. A package with the
same version but other bytes, a signature by another key, or a lower
version replacing a higher one is refused.

## 11. Not allowed

- changing the OS at install time, or running any script
- native code inside the Sinter process (no dylib, WASM or external-process
  plugins)
- operations that claim to observe but change the host
- secrets in argv or in a package
