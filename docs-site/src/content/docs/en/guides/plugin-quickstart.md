---
title: Your First Plugin
description: Copy the starter plugin, give it your own id, check it without any server, sign it, install it, run it, publish a second version with a new attribute, and uninstall it. For authors outside the Sinter project; no change to Sinter is needed.
---

This page takes a plugin author from a copy of the starter plugin to a signed
package, a second version and a clean uninstall. You need a Sinter binary
(v1.19.0 or later), `ssh-keygen` and `tar` on Linux or macOS, and a disposable
Linux machine for step 6. You do not need to change Sinter, read its source or
ask the project.

:::caution[Plugins for external HTTPS APIs are something else]
A plugin of this page runs programs that already exist on the target host.
Plugins that describe calls to a web API (AWS, Cloudflare and others) are
[format 2](/en/guides/api-plugins/): Sinter can check, sign and install them.
Only a Sinter built with the feature `api` can read with them; none can write to a real service.
:::

## 1. Copy the starter plugin

It is in the [Sinter repository](https://github.com/hagix9/sinter), directory
`examples/plugin-starter/`. In a copy of the repository:

```sh
cp -R examples/plugin-starter ~/my-plugin
cd ~/my-plugin
```

| File | What it is |
|---|---|
| `hello_marker/catalogs/…catalog.toml` | **What may run**: one operation that looks (`stat`), one that changes (`touch`) |
| `hello_marker/plugins/…plugin.toml` | **What a recipe can write**: a type with the attribute `state: present` |
| `hello_marker/sinter-plugin.toml` | The manifest: id, version, publisher, permissions |
| `recipe.yml` | A recipe that uses the plugin |
| `rename.sh` | Changes the id, version or publisher in every place at once |
| `package.sh` | Builds the package and signs it if you give a key |
| `check.sh` | Checks, packages, installs, validates and removes the plugin in a temporary directory |

The plugin keeps one empty file, `/var/tmp/sinter-hello-marker`, present. Start
from a working state, then make it yours. An id has `a-z`, `0-9` and `_`:

```sh
./check.sh "$(command -v sinter)"
./rename.sh hello_marker my_marker 0.1.0 --publisher my-name
./check.sh "$(command -v sinter)"
```

The last lines are:

```text
OK: my_marker@0.1.0 passed every check that needs no target host
Not checked: plan, apply and audit (use a disposable Linux host).
```

Ids of Sinter's own plugins (`firewalld`, `nginx`, `apache`) are refused, and from
v1.22.0 also the reserved ids `aws` and `cloudflare`.

## 2. Check without a server

`check.sh` did this for you. The single commands are:

```sh
./package.sh my_marker .
sinter plugin describe ./my_marker-0.1.0.tar.gz
```

`describe` changes nothing. It shows every program your plugin can run, the
resource types with their attributes, and `Core rules: ok`, or it says which
rule is broken. It also prints the `catalog` digest; put it in place of
`CATALOG_SHA256`. Now install into a separate development store and validate
the recipe:

```sh
sinter plugin install ./my_marker-0.1.0.tar.gz --unsigned --yes \
  --catalog-sha256 CATALOG_SHA256 --plugin-root ~/dev-plugins
sinter validate recipe.yml --plugin-root ~/dev-plugins --dev-plugins
sinter plugin remove my_marker@0.1.0 --dev --forget --yes --plugin-root ~/dev-plugins
```

Installing runs nothing on any host. The development store is for unsigned
packages on your own machine; it is not a sandbox. `--forget` lets you install
the same version again after you changed it. Do not use it for a version you
have published.

## 3. Change it

- **Operations** are in the catalog: an absolute program under `/usr/bin/` or
  `/usr/sbin/`, fixed arguments, and what each exit code means. Change the path
  of the file here if you like.
- **Types and attributes** are in the plugin file (`fields`). Each `facet`
  connects a wanted state to the operation that looks and the one that changes.
- **The manifest** has `summary`, `license` and `[permissions]`, which lists
  every operation. `package.sh` fills in the `sha256` values of the package.
- **`[compat]`** in the manifest says which Sinter versions the plugin is for, for
  example `sinter = ">=1.19.0, <2.0.0"`. Name the versions you tested. `describe` shows
  the range and whether this Sinter is in it (`sinter --version`); outside it,
  `describe` ends with exit code 2 and `install` and `update` refuse the package.

Run `check.sh` after each change. Step 7 adds an attribute, with every line
shown. To pass a recipe value to a program, use a typed *slot*; see
[the catalog](/en/guides/third-party-plugins/#a2-the-catalog) and every key in
[Plugin file formats](/en/reference/plugin-format/). Shells, interpreters,
`curl`, `ssh`, `rm` and similar programs are refused, and a program argument
is no place for a secret.

## 4. Sign

Create your publisher key once and keep the private key out of every
repository. `package.sh` does not overwrite an archive, so remove the unsigned
one first:

```sh
mkdir -m 700 ~/keys
ssh-keygen -t ed25519 -C my-name -f ~/keys/sinter-plugin-signing
rm my_marker-0.1.0.tar.gz
./package.sh my_marker . --key ~/keys/sinter-plugin-signing
ssh-keygen -l -E sha256 -f ~/keys/sinter-plugin-signing.pub
```

Publish the `.tar.gz`, the public key and its `SHA256:…` fingerprint, for
example on your own site or repository.

## 5. Install, look, permit

This is what your users do, and what you should try yourself. The publisher
name must be the `publisher` of the manifest:

```sh
sinter plugin publisher add my-name ~/keys/sinter-plugin-signing.pub \
  --yes --fingerprint SHA256:FINGERPRINT
sinter plugin install ./my_marker-0.1.0.tar.gz --yes --catalog-sha256 CATALOG_SHA256
sinter validate recipe.yml
sinter plugin permit my_marker@0.1.0 --allow-mutate create_marker --yes
sinter plugin list
sinter plugin verify my_marker@0.1.0
```

- Without `--yes`, each command shows what it will do and asks on the terminal.
- Until `permit`, `plan` and `apply` refuse this plugin; `audit` works.
- `list` shows what is installed, who signed it and which changing operations
  are allowed. `verify` checks the stored files and the signature again.

## 6. Run it

`plan`, `apply` and `audit` run your operations, so use a **disposable Linux
machine** (a test VM or container), with Sinter and the plugin installed there as
in step 5. macOS cannot be the target.

```sh
sinter plan recipe.yml      # would change
sinter apply recipe.yml     # creates the file
sinter apply recipe.yml     # no change
sinter audit recipe.yml     # compliant
```

The second `apply` must report no change. If it does not, the operation that
looks does not recognise what the other one did.

If an operation needs root on the target, add `--sudo` to these commands. Do not
run `sudo sinter`: it looks for plugins of root and accepts only files that root
owns.

## 7. A new version with a new attribute

Never change a published version: Sinter refuses the same version with other
content. Raise the number first:

```sh
./rename.sh my_marker my_marker 0.2.0
```

The example adds the attribute `content`: the file is `empty` or `filled`. Add
the operations at the end of the catalog. `test -s` answers whether a file has
content; `truncate` sets its size:

```toml title="Add at the end of my_marker/catalogs/my_marker-0.2.0.catalog.toml"
[[op]]
id = "marker_filled"
class = "observe"
program = "/usr/bin/test"
argv = ["-s", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "filled", "1" = "empty" }

[[op]]
id = "fill_marker"
class = "mutate"
program = "/usr/bin/truncate"
argv = ["--no-create", "--size=1024", "--", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "ok" }

[[op]]
id = "empty_marker"
class = "mutate"
program = "/usr/bin/truncate"
argv = ["--no-create", "--size=0", "--", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "ok" }
```

Declare the attribute and connect its values. This is the whole plugin file:

```toml title="Replace my_marker/plugins/my_marker-0.2.0.plugin.toml"
format = 1
id = "my_marker"
version = "0.2.0"
catalog = { id = "my_marker", version = "0.2.0" }

[[type]]
name = "my_marker.marker"

[type.fields]
state = { kind = "enum", values = ["present"] }
content = { kind = "enum", values = ["empty", "filled"] }

[[type.facet]]
name = "file"
observe = "marker_present"
want = "field:state"
ensure = { present = "create_marker" }

[[type.facet]]
name = "content"
observe = "marker_filled"
want = "field:content"
ensure = { empty = "empty_marker", filled = "fill_marker" }
```

List the new operations in the manifest and write the attribute in the recipe.
Every attribute is mandatory, so tell your users that their recipes need it:

```toml title="Replace [permissions] in my_marker/sinter-plugin.toml"
[permissions]
observe = ["marker_present", "marker_filled"]
mutate = ["create_marker", "fill_marker", "empty_marker"]
```

```yaml title="Replace recipe.yml"
version: 1
plugins:
  - { id: my_marker, version: 0.2.0 }
resources:
  - id: marker
    type: my_marker.marker
    with: { state: present, content: filled }
```

Check, sign and look at it. `describe` prints a new catalog digest, here
`NEW_CATALOG_SHA256`:

```sh
./check.sh "$(command -v sinter)"
./package.sh my_marker . --key ~/keys/sinter-plugin-signing
sinter plugin describe ./my_marker-0.2.0.tar.gz
```

Your users then update. The new version is installed beside the old one, and
each recipe chooses its version:

```sh
sinter plugin update ./my_marker-0.2.0.tar.gz --yes \
  --catalog-sha256 NEW_CATALOG_SHA256 --keep-mutate --allow-mutate fill_marker,empty_marker
sinter validate recipe.yml
sinter plugin remove my_marker@0.1.0 --yes
```

`--keep-mutate` keeps the permission of operations that did not change; new
operations are allowed only when they are named. Run step 6 again with 0.2.0: the
first `apply` fills the file, the second changes nothing.

## 8. Uninstall

```sh
sinter plugin remove my_marker@0.2.0 --yes
sinter plugin publisher revoke my-name --yes
```

`remove` deletes the plugin from this machine. It changes nothing on hosts: the
marker file stays. `revoke` stops trusting the key; leave it out when you keep
other plugins of the publisher. **It cannot be undone:** a revoked key can never be
registered again in the same plugin root. If you will go on using your key on this
machine, do not run it.

## When something is refused

A refusal has exit code 2 and changes nothing.

| Message | What to do |
|---|---|
| `an ancestor of the plugin root is writable by group or others` | Another user could replace the plugin. Common on external and shared volumes. The project may stay there; put the plugin root (the default is in your home directory) or, for `check.sh`, `TMPDIR` below directories that only you or root can change |
| `was installed before with other bytes` | Raise the version. Only for a version you never published: `remove … --forget` |
| `[permissions] does not match the catalog` | List every operation of the catalog, `observe` and `mutate` apart |
| `no publisher key is registered` | `sinter plugin publisher add` first |
| `could need mutate operations that are not allowed` | `sinter plugin permit ID@VERSION --allow-mutate …` with the operations named in the message |
| `is not trusted (no entry in the trust file)` or `trust.toml: not installed` | This version of the plugin is not installed in this plugin root (see `sinter plugin list`), or it is in a development store: add `--dev-plugins` |
| `is for Sinter …; this is …` | The `[compat]` range of the plugin excludes this Sinter. Use a Sinter in the range, or a version of the plugin made for yours |
| `package.sh: … exists` | Remove the old archive or raise the version |

## Next

- [Writing third-party plugins](/en/guides/third-party-plugins/): all rules,
  distribution, revoking a key, what a plugin cannot do.
- [Resource Plugins](/en/reference/resource-plugins/#third-party-and-development-plugins):
  every command and option.
- [Plugins for external HTTPS APIs](/en/guides/api-plugins/): format 2, check
  only.
