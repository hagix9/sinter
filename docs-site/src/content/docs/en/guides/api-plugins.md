---
title: Plugins for External HTTPS APIs
description: Describe a web API as a Resource Plugin (format 2, transport https) and have Sinter check it. In this version Sinter checks, signs and installs such a plugin; it cannot run it and sends nothing.
---

*From v1.22.0: checking only.*

An API plugin describes requests to a web service instead of programs on a
host. It is the first stage of a feature: **no operation of an API plugin can
run in this version.** Sinter has no HTTPS operations for plugins, reads no
credential for them and contacts no service. You cannot manage a service with
one yet.

You can already write the files, have every rule checked, sign the package and
let others look at it. The files may need changes when later stages arrive.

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
  are `bind` values, which an administrator will supply outside the recipe.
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

A recipe that names the plugin is refused with exit code 2 by `validate`, `plan`,
`apply` and `audit`, before anything is contacted. Other plugins in the same
plugin root are not affected.

## Names and older versions

- The ids `aws` and `cloudflare` are reserved for Sinter's own plugins. Choose another
  one, for example `aws_api`. A plugin with such an id that is already installed keeps
  working and can be removed, but it cannot be updated under that id.
- Sinter before v1.22.0 refuses an API package:
  `compat.plugin_format 2 is not supported`. Write `sinter = ">=1.22.0, <2.0.0"` in
  `[compat]`.
- Format 1 plugins do not change. You do not need to convert them.
