---
title: Plugins for External HTTPS APIs
description: Describe a web API as a Resource Plugin (format 2, transport https) and have Sinter check it. A Sinter built with the feature api can also read with it and compare (validate, plan and audit with --api); no Sinter writes to a real service.
---

*Checking: from v1.22.0. Reading, in a Sinter you build with the feature `api`:
from v1.25.0.*

An API plugin describes requests to a web service instead of programs on a
host. What Sinter can do with one:

| | The released Sinter | Built with `--features api` |
|---|---|---|
| Check, sign, install, describe | yes | yes |
| Compare a service with a recipe (`plan`, `audit` with `--api`) | no, nothing is sent | yes, with `GET` only |
| Change a service (`apply`) | no | **no** |

**No Sinter can change a real service with an API plugin.** The code that contacts
public hosts can only send `GET`. For tests there is one exception: a Sinter built with
`--features api-emulator-write` can [change S3 buckets of an AWS
Emulator](#change-buckets-of-an-aws-emulator) on the same machine.

If a program on the host can do the work, write a
[format 1 plugin](/en/guides/plugin-quickstart/) instead: that one runs today.

## Check a first API plugin

The sample `examples/plugin-starter-api/` in the
[Sinter repository](https://github.com/hagix9/sinter/tree/main/examples/plugin-starter-api)
describes one setting of a fictional service. In a copy of the repository:

```sh
cp -R examples/plugin-starter-api ~/my-api-plugin
cp examples/plugin-starter/rename.sh examples/plugin-starter/package.sh ~/my-api-plugin/
cd ~/my-api-plugin
./rename.sh example_api my_api 0.1.0 --publisher my-name
./package.sh my_api .
sinter plugin describe ./my_api-0.1.0.tar.gz
```

`describe` works offline. It shows what the plugin declares, and `Core rules: ok`
or what is wrong, with the file, the operation and the key. Part of
the output:

```text
External API plugin (format 2, transport https). No operation of this plugin can run in this Sinter: it has no HTTPS operations. The files were read and checked; no host was contacted and no credential was read.
…
Operations (class, id, method, host and path; declared, not run):
  observe  account_get  GET api.example.com/v1/accounts/{bind.account_id}
           read-only: declared by the author, not verified (basis: method); effect: none; see https://docs.example.com/api#account-get
…
Core rules: ok
```

`Core rules: ok` means that the files follow the rules. It does not mean that
the service answers as you wrote: nothing asked it.

## Compare a service with a recipe

*From v1.25.0, only in a Sinter built with the feature `api`. It is not in the
released programs.*

```sh
cargo build --release --features api
```

It reads with plugins that use `bearer` tokens. With `aws-sigv4` it reads
**only S3 from an AWS Emulator on the same machine, never from AWS** (see
[below](#read-from-an-aws-emulator)). A plugin that needs something else (reading
with `POST`) is refused; `sinter plugin describe` shows `execution` for each ability.

**1. A token that can only read.** Make it at the service with the smallest
read permission, and encrypt it into Sinter's configuration directory
(`$XDG_CONFIG_HOME/sinter`, else `~/.config/sinter`):

```sh
mkdir -p -m 700 ~/.config/sinter/secrets
sinter secrets encrypt -r AGE_PUBLIC_KEY -o ~/.config/sinter/secrets/example-read.age -
```

The command waits for the token: paste it, press Enter, then Ctrl-D.
([sinter secrets](/en/reference/secrets/) explains the age key.)

**2. A profile.** Write `~/.config/sinter/api.toml`. It may not be writable by
others. No token goes into this file.

```toml
[api.example]
plugin = "my_api"
attest_reads = "SHA-256 of the catalog"
hosts = ["api.example.com"]
bind = { account_id = "0123456789" }
auth = { kind = "bearer", read = "secrets/example-read.age" }
# ca_file = "/etc/pki/company-ca.pem"
```

- `attest_reads` is your statement that you have read the catalog and accept its
  reads. The first run without it is refused and prints the line to write. A new
  version of the catalog has another digest, so you look again.
- `hosts` must be exactly the hosts of the plugin, `bind` exactly its values.
- `ca_file` **replaces** the built-in certificate roots for this profile. Use it for
  a company proxy that inspects TLS. There is no option to skip the check of the
  certificate.

**3. A recipe** with one plugin, and resources with literal values. It has no host,
no variables, no `when` and no other resource types.

```yaml
version: 1
plugins:
  - { id: my_api, version: 0.1.0 }
resources:
  - id: mode
    type: my_api.project_mode
    with: { project: site, mode: strict }
```

**4. Look.**

```sh
sinter validate recipe.yaml --api example   # contacts nothing
sinter plan recipe.yaml --api example
sinter audit recipe.yaml --api example      # exit code 7 when something differs
```

Sinter first asks the service whom the token belongs to, as the plugin's
`identity` says. When that is not confirmed, nothing else is read (exit code 3).

| Result (`plan` / `audit`) | Meaning |
|---|---|
| `no_difference` / `PASS` | Everything was read completely and is as declared |
| `different` / `DRIFT` | At least one value differs |
| `not_determined` / `ERROR` | Not read completely: an error, an incomplete list, or several matches. **Never read as "no difference"** (exit code 4 / 6) |

`--format json` and, for `audit`, `--format junit` work too. `apply --api` is refused.

What Sinter does by itself:

- Only `GET`, only to the hosts of the profile, only to public addresses. It follows no
  redirect and uses no proxy, whatever the environment says.
- A request that was refused for now (429, 502, 503, 504, or no connection) is
  repeated at most twice. A `Retry-After` up to 30 seconds is followed; when the
  service asks for more, the run stops asking and says so.
- An answer over 1 MiB, one that is not the declared JSON or XML, or one that repeats the
  token is an error. The token and the text of an answer are in no output; only
  the values of the declared attributes are shown (not for `sensitive: true`).

MCP, the tunnel, `sinter serve` and the runner go on refusing API plugins.

### Read from an AWS Emulator

[AWS Emulator](https://github.com/aws/aws-emulator) is a program of AWS that answers
like some AWS services on your own machine. Sinter can compare S3 buckets of it with a
recipe. The profile differs in three lines:

```toml
[api.emulator]
plugin = "aws_s3_read"
attest_reads = "SHA-256 of the catalog"
hosts = ["s3.us-west-2.amazonaws.com"]
bind = { account = "000000000000", region = "us-west-2" }
auth = { kind = "aws-sigv4", read = "secrets/emulator.age" }
emulator = "https://127.0.0.1:9297"
ca_file = "/path/of/the/emulator/ca.pem"
```

- `emulator` is `http://` or `https://`, a loopback address such as `127.0.0.1`, and a
  port. Every name (also `localhost`), every other address and every path is refused.
  The names in `hosts` are only written into the request; they are never looked up.
- `account` must be `000000000000`, the account of the emulator. Sinter asks the
  emulator for it (`sts:GetCallerIdentity`) before it reads a bucket.
- `secrets/emulator.age` is the file `emulator_credentials` that the emulator wrote,
  encrypted as above. A key whose id does not begin with `EMULATOR` is refused.
  **Never put a key of AWS there.**
- "Absent" is said only for the answer 404 with the code `NoSuchBucket`. A refusal,
  another Region or an answer that is not understood completely is `not_determined`.

A result here says nothing about AWS: the emulator checks permissions only in part.

### Change buckets of an AWS Emulator

*From v1.25.0, only in a Sinter built with the feature `api-emulator-write`. It is
not in the released programs.*

```sh
cargo build --release --features api-emulator-write
```

`sinter apply --api` can then make a bucket, set its versioning and delete it, with a
plugin such as `aws_s3`. The part of Sinter that writes can connect to a loopback address
only. **It cannot reach AWS.** The profile is the one above with two more lines:

```toml
attest_writes = "SHA-256 of the catalog"   # you looked at the writes and admit them
allow_delete = true                        # only when recipes may delete buckets
```

```yaml
version: 1
plugins:
  - { id: aws_s3, version: <version> }
resources:
  - id: logs
    type: aws_s3.bucket
    with: { bucket: example-logs, versioning: enabled }
  - id: old
    type: aws_s3.bucket_absent
    with: { bucket: example-old }
```

`sinter apply recipe.yaml --api emulator` reads everything, shows each request and asks,
in the [approval mode](/en/reference/cli/) of the command. Without a terminal only the
mode `auto` works. Then, for each write, Sinter reads the state again, sends the
request once and reads the state once more.

| Exit code | Meaning |
|---|---|
| 0 | Everything is as declared. A second run sends no write |
| 4 | Something could not be read, a bucket to delete is not empty, or you said no. **Nothing was written** |
| 5 | A write was refused, or the state changed after the plan. The rest was not attempted |
| 6 | **It is not known whether the last write was carried out**, for example because the answer was lost. It is not sent again. Look with `plan`, then apply again |

A bucket is deleted only when the recipe declares it absent, the profile has
`allow_delete = true`, you gave the code that is asked for, and there is no object, no old
version, no delete marker and no unfinished upload in it. Sinter never empties a bucket,
and removing a resource from the recipe deletes nothing.

## What you write

- **The catalog** names the hosts, the way to authenticate and each request:
  method, path, query, body, and how to recognise success, an error and the
  current state in the answer.
- **The plugin file** has the types and attributes, as in format 1, and
  `requires_core`, the abilities it needs from Sinter.
- **The manifest** is the one of format 1 with `plugin_format = 2` and `os = []`.

Every key is in the
[format 2 reference](/en/reference/plugin-format/#format-2-external-https-apis).
These rules shape a plugin most:

- **A recipe never supplies a host, a URL, a header or a credential.** Hosts are
  in the catalog. Values that differ per account, such as an account number,
  are `bind` values, which the administrator supplies in the profile.
- **No credential is ever in a file.** `auth` only names the scheme: `bearer` or
  `aws-sigv4`.
- **A plugin that changes something says whose credential it is.** With
  `bearer`, an `api.identity` entry compares an answer of the service with a
  `bind` value.
- **HTTP 200 is not enough.** Every operation says in `success` what a good answer
  looks like, and a changing operation lists in `rejected` only answers that prove
  that nothing was changed.

## What a "read" declaration means

Every observe operation has a `read` entry: whether the service documents an
effect, and a link to the service's own description.

```toml
read = { effect = "none", reference = "https://docs.example.com/api#mode-get" }
```

**It is your statement, not a proof.** Sinter cannot know what a service does with
a request, also with `GET`. It refuses contradictions it can see, such as a
`POST` read whose action is called `DeleteThing`, and shows the rest as
`declared by the author, not verified`. It never opens the link. If a read is
counted, logged or billed in a way that matters, say so with
`effect = "documented"` and `effect_note`.

## Sign and install

Signing and publisher keys are those of
[Your First Plugin](/en/guides/plugin-quickstart/#4-sign). Installing stores the
files and the signature. It allows no operation, and `permit` is refused because
there is nothing to run yet. For a new version use `sinter plugin update` without
`--keep-mutate` and `--allow-mutate`, which are refused for the same reason. (`check.sh` of
the other starter is for format 1 only.) `list` and `verify` show:

```text
installed (external API plugin: checked, execution not available)
```

A Sinter that can read with the plugin shows `execution read only`. Without
`--api`, a recipe that names the plugin is refused with exit code 2 by `validate`,
`plan`, `apply` and `audit`, before anything is contacted. Other plugins in the same
plugin root are not affected.

## Names and older versions

- The ids `aws` and `cloudflare` are reserved for Sinter's own plugins. Choose another
  one, for example `aws_api`. A plugin with such an id that is already installed keeps
  working and can be removed, but it cannot be updated under that id.
- Sinter before v1.22.0 refuses an API package:
  `compat.plugin_format 2 is not supported`. Write `sinter = ">=1.22.0, <2.0.0"` in
  `[compat]`.
- Format 1 plugins do not change. You do not need to convert them.
