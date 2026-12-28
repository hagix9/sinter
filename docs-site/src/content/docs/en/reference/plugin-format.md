---
title: Plugin File Formats
description: Field-by-field reference of format 2 for external HTTPS APIs (checked, not run) and of the format-1 catalog and plugin files and the package manifest used by third-party Resource Plugins - operations, argv, slots, exit maps, stdout_map, field kinds, prechecks, facets and deny rules, with every limit Sinter enforces.
---

*Format 1 is available from v1.9.0; third-party packages from v1.19.0. [Format 2](#format-2-external-https-apis) for external HTTPS APIs from v1.22.0, checking only.*

This page lists every key of the three files a third-party Resource Plugin
consists of (format 1, unless the last section says otherwise), and the rules Sinter checks before it uses them. How to build,
sign, install and run a plugin is in [Your First Plugin](/en/guides/plugin-quickstart/)
and the [third-party plugin guide](/en/guides/third-party-plugins/); the commands are in
[Resource Plugins](/en/reference/resource-plugins/#third-party-and-development-plugins).

Every table of every file refuses unknown keys. A file that breaks a rule is
refused as a whole before anything is contacted. Messages about a resource name
the field, never its value.

## Catalog file

`catalogs/<id>-<version>.catalog.toml` lists the operations a plugin may use.

| Key | Required | Rule |
|-----|----------|------|
| `format` | yes | `1` |
| `id` | yes | `[a-z][a-z0-9_]*`, at most 32 bytes. A third-party catalog has the plugin's id. |
| `version` | yes | `MAJOR.MINOR.PATCH`, decimal, no leading zeros. A third-party catalog has the plugin's version. |
| `[[op]]` | yes | 1 to 48 operations with distinct ids. |

### Operation (`[[op]]`)

| Key | Required | Rule |
|-----|----------|------|
| `id` | yes | `[a-z][a-z0-9_]*`, at most 64 bytes. |
| `class` | yes | `observe` or `mutate`. (`validator` exists for first-party catalogs only; a third-party catalog with one is refused.) |
| `program` | yes | An absolute path directly under `/usr/bin/` or `/usr/sbin/`. The file name is 1 to 64 characters of `A-Z a-z 0-9 . _ + -` and starts with a letter or digit. Shells, interpreters and general tools are refused (see [Refused programs](#refused-programs)). |
| `argv` | yes | At most 16 tokens (see [argv tokens](#argv-tokens)). |
| `timeout_secs` | yes | 1 to 120. |
| `slots` | no | The value slots `argv` uses: at most 4, see [Slots](#slots). |
| `exit` | yes | 1 to 16 entries, see [Exit map](#exit-map). |
| `stdout_map` | no | Observe operations only, at most 16 entries, see [stdout_map](#stdout_map). |
| `role` | no | `"handler"`: a mutate operation without slots that only a `plugin` handler runs. It cannot be a facet's `ensure` operation. |

The operation runs on the target (over SSH, or locally for a local target), as
the connecting user or as root with `--sudo`. Its environment is only `PATH`,
`LANG=C.UTF-8`, `LC_ALL=C.UTF-8` and `HOME`. It gets no standard input, and its
standard error is never read.

### argv tokens

| Form | Meaning |
|------|---------|
| `"literal"` | 1 to 128 printable ASCII characters without spaces and without `{` or `}`. |
| `"--"` | A literal; may appear once. Only after it may a token be a whole slot. |
| `"{name}"` | The value of slot `name` as one whole argument. Allowed only after a literal `--`, so a value can never be read as an option. |
| `"--option={name}"` | An option prefix and the value of slot `name`. The prefix is `--`, a lowercase letter, then lowercase letters, digits or `-`, and ends with `=`. |

A slot is never part of a longer literal, and each slot is used exactly once.
The slots used in `argv` must equal the slots declared in `slots`.

For observe operations, a lint refuses literals and option prefixes that look
like a change (for example `--add`, `--remove`, `--set`, `--reload`, `set`,
`start`, `on`, `off`). The lint is a second line only: Sinter cannot prove that
an observe operation is read-only. The user attests it when approving the
catalog.

### Slots

`slots = { name = { class = "...", max_len = N } }`. Slot names are
`[a-z][a-z0-9_]*`, at most 32 bytes.

| `class` | `max_len` | Accepted values |
|---------|-----------|-----------------|
| `ident` | 1 to 64 | Starts with a letter or digit, then letters, digits, `_`, `.` or `-`. Never an option, a path, a list or shell syntax. |
| `port_spec` | 1 to 16 | `PORT/PROTO` or `LOW-HIGH/PROTO`: ports 1 to 65535 without leading zeros, `LOW < HIGH`, protocol `tcp`, `udp`, `sctp` or `dccp`. |
| `ifname` | 1 to 15 | An interface name: letters, digits, `_`, `.`, `-`, starting with a letter or digit. |
| `cidr` | 1 to 43 | A network with an explicit prefix in canonical form, host bits zero (`198.51.100.0/24`, `2001:db8::/32`). |
| `ifaddr` | 1 to 43 | An address with prefix in canonical form (host bits allowed). |

There is no path class and no `sensitive` attribute. Every value is checked
again just before the operation runs.

### Exit map

`exit = { "0" = "present", "1" = "absent" }`. Keys are exit codes 0 to 255
written in decimal without leading zeros; values are state names
`[a-z][a-z0-9_]*` (at most 32 bytes).

| Operation | Rule |
|-----------|------|
| observe without `stdout_map` | The exit code gives the state. Any code not listed, a signal or a timeout is an error. |
| observe with `stdout_map` | Every listed exit code maps to `ok`; the state then comes from the output. |
| mutate | Every listed exit code maps to `ok` (success). Another exit code is a failure ("the change may have been partly made"); a signal, timeout or lost connection is an unknown outcome (indeterminate). Neither is retried. |

### stdout_map

`stdout_map = { "yes" = "on", "no" = "off" }` (observe operations only). After a
listed exit code, Sinter removes trailing line breaks (`\n`, `\r`) from the
standard output and compares the result with each template. The output must
equal one template exactly, or the observation is an error. Output beyond
Sinter's capture limit is an error.

- A template is 1 to 256 characters of printable ASCII and spaces.
- `{name}` in a template is replaced by the value of that slot of the same
  operation (for example `"{zone}"` matches when the output is the zone
  value). A name that is not a slot of the operation is refused.
- A value is a state name `[a-z][a-z0-9_]*` (at most 32 bytes).

The states an operation can report are the values of its `stdout_map`, or of
its exit map when it has none.

## Plugin file

`plugins/<id>-<version>.plugin.toml` defines resource types built from the
catalog's operations. It has no key for a program, argv, environment, working
directory or standard input.

| Key | Required | Rule |
|-----|----------|------|
| `format` | yes | `1`. (For external HTTPS APIs: [format 2](#format-2-external-https-apis).) |
| `id`, `version` | yes | As in the catalog. |
| `catalog` | yes | `{ id = "...", version = "..." }`. A third-party plugin names its own catalog (the same id and version). |
| `[[type]]` | yes | 1 to 16 types with distinct names. |

### Type (`[[type]]`)

| Key | Required | Rule |
|-----|----------|------|
| `name` | yes | `<plugin id>.<name>`, `<name>` is `[a-z][a-z0-9_]*` (at most 32 bytes). Not a built-in type, and not a type another enabled plugin provides. |
| `fields` | yes | 1 to 8 fields, see [Fields](#fields). |
| `precheck` | no | At most 8, see [Prechecks](#prechecks). |
| `[[type.facet]]` | yes | 1 to 8 facets with distinct names, see [Facets](#facets). |
| `deny` | no | At most 16 entries, see [deny](#deny). |

### Fields

`fields = { name = { kind = "..." } }`; field names are `[a-z][a-z0-9_]*` (at
most 32 bytes). A resource must give every field in `with:` (all fields are
required) and no other key.

| `kind` | Fills slots of class | Value |
|--------|----------------------|-------|
| `ident` | `ident` | As the `ident` slot class. |
| `enum` | `ident` | One of `values = [...]`: 1 to 16 distinct names `[a-z][a-z0-9_]*` (at most 32 bytes). The only kind a facet can want (`want = "field:<name>"`). |
| `port_spec` | `port_spec` | A port or a port range with protocol. |
| `port_single` | `port_spec` | One port with protocol, no range. |
| `ifname` | `ifname` | An interface name. |
| `cidr` | `cidr` | A canonical network. |
| `ifaddr` | `ifaddr` | A canonical address with prefix. |

Only `enum` takes `values`; the other kinds have none. Every slot of every
operation a type uses (in prechecks, facets and `ensure`) is filled by the
field of the same name, and the field's kind must match the slot's class. A
field's values must fit the shortest `max_len` of the slots it fills; for an
`enum`, every listed value must fit.

### Prechecks

`precheck = [{ op = "zone_exists", expect = "present" }]`. Each `op` is an
observe operation of the catalog, attested by the user, and `expect` is a state
it can report. Before any facet, `plan`, `apply` and `audit` run every
precheck; a different state, or an observation error, refuses the resource with
nothing changed.

### Facets

```toml
[[type.facet]]
name = "file"
observe = "marker_present"
want = "field:state"
ensure = { present = "create_marker" }
```

| Key | Rule |
|-----|------|
| `name` | `[a-z][a-z0-9_]*`, at most 32 bytes, distinct within the type. |
| `observe` | An observe operation the user attested. |
| `want` | A state the observation can report, or `field:<name>` of an `enum` field (then every value of that field must be a state the observation can report). |
| `ensure` | State → mutate operation. Every wanted state needs an entry; every key must be a state the observation can report; a handler operation is refused. |

`plan` and `audit` run only observe operations. `apply` runs the `ensure`
operation of a facet only when its observed state differs from the wanted one,
then observes the facet again, and stops at the first failure. A mutate
operation the user has not allowed keeps the type usable for `audit`; `plan`
and `apply` refuse a resource that could need it before contacting the target.

### deny

`deny = [{ zone = "trusted", state = "absent" }]`. Each entry names one or more
fields with values the field accepts. A resource whose values equal every pair
of one entry is refused before anything runs (also at load time when the values
are literals). Entries can only narrow what a type accepts.

## Manifest

`sinter-plugin.toml` is the signed file of a package.

| Table / key | Rule |
|-------------|------|
| `format` | `1` |
| `[package]` `id`, `version` | As the catalog and plugin. |
| `[package]` `publisher` | The publisher id the signing key is registered under: 1 to 64 letters, digits, `.`, `_`, `-` or `@`, not starting with `-`. |
| `[package]` `summary` | `{ en = "...", ja = "..." }`, `ja` optional; 1 to 120 characters each. |
| `[package]` `license`, `homepage` | 1 to 200 characters; `homepage` optional. Text fields refuse control and bidirectional formatting characters. |
| `[compat]` `sinter` | A version range such as `">=1.19.0, <2.0.0"`. Checked at install and update (`--ignore-compat` overrides). |
| `[compat]` `plugin_format` | `1`; `2` for [external HTTPS APIs](#format-2-external-https-apis) |
| `[compat]` `os` | Optional list shown to users (at most 8 entries); not enforced. |
| `[[file]]` | `path` and `sha256` of the catalog and the plugin. |
| `[permissions]` | `observe` and `mutate`: the operation ids, equal to the catalog's observe and mutate operations. |
| `[rotation]` `next_key` | Optional: the publisher's next public key, shown only. |

The package itself (directory, `.tar`, `.tar.gz` or `.tgz`) holds at most 8
files and 4 directories, at most 1 MiB of input and 512 KiB unpacked; each TOML
file is at most 64 KiB and the signature at most 16 KiB.

## Refused programs

These file names are refused under `/usr/bin` and `/usr/sbin` in every class:
`sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`, `csh`, `tcsh`, `fish`, `busybox`,
`toybox`, `env`, `sudo`, `su`, `doas`, `pkexec`, `setpriv`, `runuser`, `chroot`,
`nsenter`, `unshare`, `systemd-run`, `machinectl`, `ssh`, `scp`, `sftp`, `rsync`,
`nc`, `ncat`, `socat`, `curl`, `wget`, `python`, `python3`, `perl`, `ruby`,
`node`, `php`, `lua`, `tclsh`, `awk`, `gawk`, `mawk`, `sed`, `xargs`, `find`,
`nohup`, `timeout`, `nice`, `ionice`, `watch`, `script`, `expect`, `tee`, `dd`,
`install`, `cp`, `mv`, `rm`, `ln`, `chmod`, `chown`, `eval`, `exec`.

A catalog whose mutate operations run `firewall-cmd`, `nmcli`, `ip` or `busctl`
can change the management connection. Without a reviewed connection-risk
classification, which only first-party catalogs have, `plan` and `apply`
refuse its resources.

## Limits that hold for every plugin

- A format 1 catalog cannot call an HTTP API directly: `curl` and `wget` are refused,
  and there is no way to pass a credential except through argv, which is not
  allowed for secrets. A permitted program on the target may itself contact a
  service; Sinter then sees only its exit code and output.
- Sinter cannot prove that an observe operation does not change the host.
- A valid signature shows who published the files, not that they are safe.

## Format 2: external HTTPS APIs

*From v1.22.0: checking. From v1.25.0, a Sinter built with the feature `api` can read
with such a plugin (`GET` only); no Sinter sends a changing operation.*

A format 2 package describes requests to a web API. Start with
[Plugins for External HTTPS APIs](/en/guides/api-plugins/). (The files of the
first-party nginx and apache plugins also say `format = 2`, without `transport`. They are
another layout, which third-party packages cannot use.)

| File | Differences from format 1 |
|---|---|
| `sinter-plugin.toml` | `format = 1` stays. In `[compat]`: `plugin_format = 2`, `os = []`, `sinter` from 1.22.0. `[permissions]` lists every operation |
| Catalog | `format = 2`, `transport = "https"`, a table `[api]`, other operation keys |
| Plugin file | `format = 2`, `transport = "https"`, `requires_core` |

### Capabilities (`requires_core`)

The plugin file lists what it needs from Sinter as `name@version`. A needed
capability that is missing from the list is refused and named. So is one that this Sinter
does not have. `describe` shows for each one whether this Sinter can check it (`schema`)
and read with it (`execution`; `no` for all in the released programs).

| Capability | Needed when |
|---|---|
| `api.https@1` | always |
| `api.auth.bearer@1` | `auth = "bearer"` |
| `api.auth.aws_sigv4@1` | `auth = "aws-sigv4"`. A Sinter with the feature `api` runs it only against an [AWS Emulator](/en/guides/api-plugins/#read-from-an-aws-emulator) |
| `api.body.json@1` | a JSON body is sent or a JSON answer is read |
| `api.body.xml@1` | an XML body is sent or an XML answer is read |
| `api.read_post@1` | an observe operation uses `POST` |
| `api.list@1` | an `extract` has `list` (from v1.25.0) |
| `api.read_only@1` | a type has `read_only = true` (from v1.25.0) |
| `api.within@1` | a type has `within` (from v1.25.0) |

`api.observed`, `api.value.map` and `api.value.list` are reserved names and refused.

### `[api]`

| Key | Rule |
|---|---|
| `auth` | `"bearer"` or `"aws-sigv4"` |
| `bind` | 0 to 8 named values the administrator will supply, never the recipe: `zone_id = { class = "hex", max_len = 32 }`. Any [value class](#value-classes) except `text` and `bool`. `aws-sigv4` needs `account` (`digits`, 12) and `region` (`label`) |
| `[[api.host]]` | 1 to 4 hosts with `id` and `name`: a lowercase DNS name of 2 to 8 labels. `{bind.x}` may be one whole label (class `label`), not one of the last two. No IP address, port or wildcard, no `localhost` or internal names, no hosts that issue credentials. `aws-sigv4` also needs `signing_name`. Each host must be used |
| `[[api.identity]]` | `op`, `pointer`, `equals`: an observe operation without slots, a JSON Pointer into its answer, and a literal or `{bind.x}`. Mandatory with `bearer` when there is a mutate operation; at least one entry compares a `bind` value. Refused with `aws-sigv4`, where Sinter's own check will be used |

### Operation (`[[op]]`)

| Key | Rule |
|---|---|
| `id`, `class` | As in format 1, `observe` or `mutate`; at most 48 operations |
| `host` | The `id` of an `[[api.host]]` |
| `method` | observe: `GET`, `HEAD`, or `POST` with an `action` in `read`. mutate: `PUT`, `PATCH`, `POST`, `DELETE` |
| `path` | A list of 0 to 16 segments: literal characters `A-Z a-z 0-9 . _ ~ -`, or one whole `"{slot}"` or `"{bind.x}"` |
| `query` | At most 8 pairs; the value is literal, `"{slot}"` or `"{bind.x}"` |
| `headers` | Only `accept` and `content-type`; with `aws-sigv4` also `x-amz-target` and `x-amz-expected-bucket-owner`. Never a credential |
| `body` | `{ json = {...} }` or `{ xml = "..." }`; not with `GET` or `HEAD`; at most 16 KiB. `"{slot}"` alone becomes a typed JSON value |
| `body_digest` | Optional, `"content-md5"` |
| `timeout_secs` | 1 to 60 |
| `slots` | At most 8, each used at least once, with a [value class](#value-classes) |
| `status` | observe: `200` to `299`, `404`, `410` → a state name; with `extract`, a code from which the value is read → `"ok"`. mutate: `200` to `299` → `"ok"` |
| `success` | Mandatory, for `200` to `299`: one of `{ empty = true }`, `{ json_equals = { pointer = "/success", value = true } }`, `{ json_object = { has = ["/Url"], without = ["/__type"], empty_ok = false } }`, `{ xml_root = "Name" }`. `HEAD` needs `empty` |
| `error_code` | Where the error code is: `{ json = "/pointer" }` or `{ xml = "Error/Code" }`; `after = "#"` keeps the part after the last `#` |
| `error_map` | observe: `"400:Code" = "state"` |
| `rejected` | mutate: `"409"` or `"400:Code"`, only answers that prove that nothing was changed. `400` and `403` need a code; `408`, `425`, `429`, 3xx and 5xx are refused |
| `extract` | observe: `{ pointer = "/a/b", as = "..." }` or `{ xml = "Root/Child", as = "..." }`. `as = "enum"` needs `value_map` and gives a state; another class gives a value. `absent_if_missing = true` makes a missing value the state `absent`. `list`: see [lists](#lists-extractlist) |
| `read` | observe, mandatory; see below |

### Lists (`extract.list`)

*From v1.25.0.* For a service that finds a thing by a search. The answer is a JSON list,
and the value comes from its one element (`pointer` starts in the element).

```toml
extract = { pointer = "/ttl", as = "int", min = 1, max = 86400, absent_if_missing = true, list = { at = "/result", total = "/info/count", pages = "/info/pages", same = { "/name" = "{name}" } } }
```

| Key | Rule |
|---|---|
| `at` | The list |
| `total`, `pages` | Where the service says how many matches and pages there are; at least one of them |
| `same` | 1 to 8 values each element must have, compared as text. Each must also be a value of `query`, so that the request asks for exactly these elements |

No element is the state `absent`. One element is the value. More than one, a total that is
not the number of elements, more than one page, or an element that was not asked for is
**not determined**. Sinter reads one page: ask for the largest page and a narrow search.

### `read`

| Key | Rule |
|---|---|
| `effect` | `"none"`, or `"documented"` with `effect_note` (1 to 200 characters) |
| `reference` | An `https` URL of the service's own description, at most 300 bytes. Shown, never opened |
| `action` | Mandatory for `POST`: the last part of `x-amz-target`, or the last literal path segment |

A `POST` read is refused when its action or last path segment begins with a changing
word such as `create`, `put`, `update`, `delete`, `send` or `start`. The same word in a
`GET` or `HEAD` path gives a warning. Nothing here proves that an operation only reads:
`describe` reports `declared by the author, not verified`, with the basis `method` or
`action`.

### Value classes

Used for `bind`, for `slots` (key `class`) and for the fields of a type (key `kind`).

| Class | Keys | Values |
|---|---|---|
| `ident` | `max_len` 1-128 | As `ident` in format 1 |
| `name` | `max_len` 1-253 | A lowercase DNS name; a label may begin with `_` |
| `label` | `max_len` 1-63 | One DNS label |
| `hex` | `max_len` 1-64 | `0-9a-f` |
| `digits` | `max_len` 1-32 | `0-9` |
| `int` | `min`, `max` | A whole number |
| `bool` | | `true` or `false` |
| `enum` | `values`, 1 to 32 | The listed words |
| `text` | `max_len` 1-2048 | Text without control characters; only in a JSON body |

### Types in format 2

- Every field is mandatory. A slot takes the value of the field with the same name: the
  class must be equal (an `enum` may also fill an `ident`) and the field must not allow
  more than the slot.
- A facet on a **state** works as in format 1. A facet on a **value** has
  `want = "field:NAME"` and `ensure = { absent = "OP", differs = "OP" }`, at least one of
  them. A missing case is a difference that `apply` will not be able to remove.
- `precheck` and `deny` work as in format 1. There is no `expand`, `config`, validator,
  handler or sensitive field.
- `read_only = true` (from v1.25.0): the type can only be compared. Its facets have no
  `ensure`.
- `within = { name = "zone_name" }` (from v1.25.0): the field (class `name`) must be the
  `bind` value or a name below it. Anything else is refused before a request.
- An operation that no type, precheck or `api.identity` uses gives a warning.
