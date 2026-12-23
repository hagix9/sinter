# Plugin format 2 for external HTTPS APIs: Stage 1 specification

Status: **Stage 1 approved by the Owner on 2026-12-23** (v1.22.0 Phase 3-A; OD-X1, X3, X5, X7). Stages 2-4 of
[ADR 0012](../../adr/0012-external-api-plugins.md) are **not** approved. This is the one normative description of the
files; where the [design](external-api-plugins.md) §4.3-4.5 differs, this document applies. The Core verifier, the
plugin repositories and the author guide all follow it.

**Stage 1 reads and checks files. It sends nothing**: no HTTP or TLS code, no credential, no new dependency. No
operation of a format-2 plugin can run, and every command that shows one says so.

## 1. Principles

1. A plugin is data. No code, program, URL, host, port, scheme, header name or credential comes from a recipe.
2. Core knows protocols (HTTPS, bearer, SigV4, JSON, XML), never services. Service facts are in the plugin.
3. Every file denies unknown keys. A rule that fails names the file, the operation or type, the key and what is allowed.
4. Format-1 files, digests, grants, records and results do not change by one byte.

## 2. Package

| File | Key | Value |
|---|---|---|
| `sinter-plugin.toml` | `format` | `1` (manifest layout, unchanged) |
| | `compat.plugin_format` | `2` |
| | `compat.sinter` | as today, for example `">=1.22.0, <2.0.0"` |
| | `compat.os` | `[]`: an API plugin has no target host |
| | `permissions` | every observe and mutate operation id of the catalog, as today |
| `catalogs/<id>-<version>.catalog.toml` | `format = 2`, `transport = "https"` | both mandatory |
| `plugins/<id>-<version>.plugin.toml` | `format = 2`, `transport = "https"`, `requires_core = [...]` | all mandatory |

A plugin uses only its own catalog (same id and version). The three format statements must agree. Signing, containers,
size limits and key handling are those of format 1.

**Installed record.** The pin in `third-party.toml` (or `dev/dev.toml`) is written with `plugin_format = 1`: there the
number is the layout of the record, which did not change. A Sinter before 1.22.0 refuses the **whole** store when a pin
has another number or an unknown key, so that no plugin of that root could be used or removed any more. With `1` such a
Sinter refuses only the API plugin, when it reads the pinned file, and lists, runs and removes the others. The record of
an API plugin is recognised by its catalog approval, which has no program and no attested operation (a format-1 catalog
always has a program), and by the absence of a mutate grant. The kind itself is read from the pinned plugin file; a
record that does not fit the file is refused as inconsistent.

## 3. Capabilities

`requires_core` lists `name@N`, where N is decimal digits without a leading zero. Core reads it **before** the rest of the plugin and catalog, so that an unknown
capability is reported by name and not as an unknown key.

| Capability | Needed when |
|---|---|
| `api.https@1` | always |
| `api.auth.bearer@1` | `api.auth = "bearer"` |
| `api.auth.aws_sigv4@1` | `api.auth = "aws-sigv4"` |
| `api.body.json@1` | an operation has `body.json`, or reads a JSON answer |
| `api.body.xml@1` | an operation has `body.xml`, or reads an XML answer |
| `api.read_post@1` | an observe operation uses `POST` |

A needed capability that is not listed is refused and named. A capability or version this Sinter does not have is refused
and named, with the list it has. Each known capability has two properties: `schema` (Stage 1: yes) and `execution` (Stage
1: **no**). Names reserved for later and refused today: `api.observed` (a value observed by one operation used in the
request of another), `api.value.map`, `api.value.list`.

## 4. Catalog

```toml
format = 2
transport = "https"
id = "example_api"
version = "0.1.0"

[api]
auth = "bearer"                       # "bearer" | "aws-sigv4"

[api.bind]                            # values the administrator's API profile must supply (Stage 2)
zone_id = { class = "hex", max_len = 32 }
zone_name = { class = "name", max_len = 253 }

[[api.host]]
id = "main"
name = "api.example.com"              # may contain {bind.x} as one whole label
# signing_name = "s3"                 # aws-sigv4 only, mandatory there

[[api.identity]]                      # "whom does this credential act as"; see §4.4
op = "zone_details"
pointer = "/result/name"
equals = "{bind.zone_name}"
```

### 4.1 `[api]`

- `bind`: 0-8 names `[a-z][a-z0-9_]*`, each a slot class of §4.3 except `text` and `bool`. `{bind.x}` may be used in a host
  name (whole label; class `label` only), a path segment, a query value, an allowed header value and a body. It never
  comes from a recipe. With `aws-sigv4` the names `account` (`digits`, 12) and `region` (`label`) are mandatory.
- `host`: 1-4 entries; `id` as an operation id, `name` a lowercase DNS name of 2-8 labels `[a-z0-9-]`, at most 253 bytes.
  Refused: IP literals, a port, wildcards, `localhost`, names below `localhost`, `local`, `internal`, `home.arpa`, `lan`,
  `intranet`, `corp`, and credential hosts (any label `sts`, `sso`, `oidc`, `portal`, `iam` or `signin`, also with
  `-fips`, below a label `amazonaws` or `aws`; `169.254.169.254`; `metadata.*`). The rightmost two labels must be
  literal. A label that is a `{bind.x}` can only be checked when the profile supplies it: Stage 2 must repeat this check
  on the resolved name. `signing_name` cannot be one of these labels, `sso-oauth`, `awsssoportal` or `awsssooidc`.
- Every host must be used by an operation.

### 4.2 Operation

| Key | Class | Rule |
|---|---|---|
| `id`, `class` | both | `observe` or `mutate`; ids as in format 1; at most 48 operations |
| `host` | both | an `api.host` id |
| `method` | both | observe: `GET`, `HEAD`, or `POST` with §4.5; mutate: `PUT`, `PATCH`, `POST`, `DELETE` |
| `path` | both | list of 0-16 segments: literal `[A-Za-z0-9._~-]+`, not `.` or `..`; or one whole `"{slot}"` / `"{bind.x}"`, of which no enum value is `.` or `..`. `[]` is `/` |
| `query` | both | at most 8; literal key; value literal (may be empty), `"{slot}"` or `"{bind.x}"` |
| `headers` | both | closed list: `accept`, `content-type` (`application/json`, `application/x-amz-json-1.0`, `application/x-amz-json-1.1`, `application/xml`, `text/xml`). With `aws-sigv4` also `x-amz-target` (literal) and `x-amz-expected-bucket-owner` (exactly `"{bind.account}"`). Names lowercase |
| `body` | not GET, HEAD | `{ json = {...} }` or `{ xml = "..." }`, §4.3; at most 16 KiB |
| `body_digest` | with a body | `"content-md5"`: Core computes that header |
| `timeout_secs` | both | 1-60 |
| `slots` | both | at most 8, each used at least once |
| `status` | both | codes `200`-`299`, `404`, `410` (observe) or `200`-`299` (mutate). observe: code → state name (format-1 rule, §4.7), or for a `2xx` code with `extract` exactly `"ok"` (the state or value comes from the extraction); mutate: code → `"ok"` |
| `success` | both | **mandatory**, §4.6 |
| `error_code` | both | `{ json = "/pointer" }` or `{ xml = "Error/Code" }`, optional `after = "#"` (keep what follows the last one) |
| `error_map` | observe | `"400:Code" = "state"`; needs `error_code` |
| `rejected` | mutate | list of `"409"` or `"400:Code"` that **prove** that nothing was applied. `408`, `425`, `429`, any 5xx and any 3xx are refused here, also with a code; `400` and `403` need a code |
| `extract` | observe | §4.7 |
| `read` | observe | **mandatory**, §4.5 |

### 4.3 Slot classes and bodies

| Class | Keys | Values |
|---|---|---|
| `ident` | `max_len` 1-128 | the operand rule of format 1 |
| `name` | `max_len` 1-253 | DNS name, lowercase, `_` allowed as the first byte of a label |
| `label` | `max_len` 1-63 | one DNS label `[a-z0-9-]` |
| `hex` | `max_len` 1-64 | `[0-9a-f]+` |
| `digits` | `max_len` 1-32 | `[0-9]+` |
| `int` | `min`, `max` | decimal integer in `i64` |
| `bool` | | `true`, `false` |
| `enum` | `values` 1-32 | the listed literals `[A-Za-z0-9._-]{1,64}` |
| `text` | `max_len` 1-2048 | UTF-8 without control, bidi-control characters or NUL. Only in a JSON body |

JSON body: a table. A string that is exactly `"{slot}"` becomes the typed value (`int` → number, `bool` → boolean, others
→ string). A string with placeholders between literals becomes a string (not with `text`). Keys are literal; depth at most
8; arrays allowed. XML body: a literal template of at most 4 KiB, well formed, one root, no DTD, no processing
instruction, no CDATA, no entity other than the five predefined, no U+FFFE or U+FFFF; white space between names and
outside the root is only space, tab, CR and LF; placeholders only as element text and not with `text`.
A literal `{` or `}` is not possible in this version.

### 4.4 Identity

A catalog with a mutate operation must say how the credential's identity is known:

- `aws-sigv4`: Core's own caller-identity check against `bind.account`; `api.identity` is refused.
- `bearer`: at least one `api.identity` entry. `op` is an observe operation whose slots are none and whose placeholders
  are only `bind`; `pointer` a JSON Pointer; `equals` a literal or `{bind.x}`; at least one entry must compare a `bind`
  value.

### 4.5 `read`: what "read" means (OD-X5)

```toml
read = { effect = "none", reference = "https://docs.example.com/api#get-thing" }
read = { effect = "none", action = "GetQueueUrl", reference = "https://..." }     # POST
```

- `effect`: `"none"` (the service documents no change) or `"documented"` with `effect_note` (1-200 characters), for a read
  the service documents as having an effect such as a counter or an access log entry.
- `reference`: an `https` URL (at most 300 bytes) of the service's own description. Core never opens it; it is shown.
- `action`: mandatory for `POST`; must be the last part of `x-amz-target`, or, without that header, the last literal path
  segment.
- Refused although declared: for `POST`, an action, the last literal path segment or the last path segment that begins
  (any case) with a changing verb:
  `create`, `put`, `set`, `update`, `delete`, `remove`, `add`, `tag`, `untag`, `send`, `receive`, `purge`, `start`,
  `stop`, `cancel`, `enable`, `disable`, `attach`, `detach`, `modify`, `register`, `deregister`, `assume`, `change`,
  `move`, `terminate`, `destroy`, `reboot`, `run`, `revoke`, `reset`, `replace`, `invoke`, `publish`, `import`,
  `restore`, `upload`, `write`, `insert`, `drop`, `reject`, `accept`, `approve`, `transfer`, `rotate`. A verb counts as
  a whole word: a lower-case letter must not follow it (`set`, `set-mode`, `SetMode`; not `settings`, `address`,
  `tags`). `create`, `update`, `delete`, `remove`, `terminate` and `destroy` also count with a lower-case word joined to
  them (`deletequeue`), except their own forms (`updates`, `created`, `creator`). A placeholder of class `enum` counts with each of its values. For `GET` and `HEAD` the same path segments
  give a **warning**, not a refusal.
- An action outside the path: the value of a key `action`, `_method`, `method`, `op` or `operation` (any case) in the
  query or at the top level of a JSON body that begins with such a verb is refused for `POST` and a warning for `GET` and
  `HEAD`. For every observe method it is refused when it is the last part of `x-amz-target` or the value of the key
  `Action`. A placeholder of another class as the value of such a key gives a warning, because its values are not known.
  The check knows only these words: `setmode`, `BatchDelete` or `queue.delete` pass it.

**None of this proves that an operation only reads.** The method, the words and the declaration are the author's
statement plus a check for contradictions. Core therefore reports `read_only = "declared"` with `basis = "method"`
(GET, HEAD) or `"action"` (POST) and never `verified`. The statement is part of the operation digest. Installing records
**no** attestation in Stage 1: the administrator's attestation is a separate, explicit act of Stage 2, made when the
operation can run.

### 4.6 `success`

One of `{ empty = true }`, `{ json_equals = { pointer = "/success", value = true } }`,
`{ json_object = { has = ["/QueueUrl"], without = ["/__type"], empty_ok = false } }`, `{ xml_root = "Tagging" }`. It
applies to `200`-`299` answers. It must fit the body kind that `extract`, `error_code` and `identity` read;
`extract.xml` must begin with the same root element as `xml_root`. `HEAD` needs
`empty`.

### 4.7 `extract`

`{ pointer = "/a/b", as = "..." }` or `{ xml = "Root/Child", as = "..." }` (element names, depth at most 8; repeated
elements are an error). `as` is a slot class. `as = "enum"` needs `value_map` (literal → state) and gives a state;
the other classes give a value. `absent_if_missing = true` makes a missing element the state `absent`. An operation without
`extract` gives only the states of `status` and `error_map`. With `extract`, every `2xx` code maps to `"ok"`, because the
extracted value gives the result; another name there would never be reported and is refused.

**State names follow the rule of format 1**: a lowercase letter, then lowercase letters, digits or `_`, at most 32 bytes.
This holds for `status`, `error_map` and the right side of `value_map`; `differs` is reserved. The left side of
`value_map` is the literal of the service and is free. A value such as `1.2` therefore cannot be a state: map it to one
(`"1.2" = "v1_2"`), and the recipe then writes `v1_2`; or, when recipes should write `1.2` itself, extract a value (for
example `as = "ident"`) and use a value facet (§5).

## 5. Plugin

```toml
format = 2
transport = "https"
id = "example_api"
version = "0.1.0"
requires_core = ["api.https@1", "api.auth.bearer@1", "api.body.json@1"]
catalog = { id = "example_api", version = "0.1.0" }

[[type]]
name = "example_api.zone_setting"
fields = { setting = { kind = "enum", values = ["ssl"] }, value = { kind = "enum", values = ["off", "full"] } }
deny = []

[[type.facet]]
name = "value"
observe = "setting_get"
want = "field:value"
ensure = { off = "setting_set", full = "setting_set" }
```

- `fields`: a slot class of §4.3 as `kind`, with the same keys. All fields are mandatory (no defaults in this version).
- A slot is filled by the field of the same name. Class must be equal; limits of the field must not exceed those of the
  slot; `enum` may also fill `ident`.
- `precheck` as in format 1 (state), over observe operations.
- State facet: `want` is a state or `field:<enum field>`; `ensure` maps each **wanted** state to a mutate operation, as in
  format 1.
  Wanted states are state names (§4.7), so an `enum` field used as `want` can only have values of that form. One
  operation for several values of the field that has no slot of that name gives a warning: it would send the same request
  for each of them.
- Value facet: `observe` extracts a value; `want = "field:<field>"` of the same class; `ensure = { absent = "<op>",
  differs = "<op>" }`, at least one. A case without an operation is a difference that apply cannot remove. The only
  state such an operation may report beside its value is `absent`.
- `deny` as in format 1, over scalar values.
- Every observe and mutate operation must be reachable from a type, a precheck or `api.identity`; an unused one is a
  warning.
- No `expand`, `config`, validator, handler, notify or sensitive field.

## 6. Operation digest

SHA-256 over `sinter-api-op-def/1\n` and the canonical JSON (sorted keys, no whitespace) of the operation with every
default written out, the resolved host entry, `api.auth`, the `bind` definitions it uses and `api.identity`. In an
identity entry `op` is not the name but the canonical definition of that operation, without an `identity` of its own: a
change of what it asks changes the digest of every operation, a new name for it does not. The operation id is not
included, as in format 1. A change of meaning changes it; order of keys and of the lists without an order (`identity`, `rejected`, `has`, `without`, enum `values`), comments,
table style and the `id` of a host entry do not.
The format-1 domain `sinter-plugin-op-def/1` is untouched.

## 7. Commands in Stage 1

| Command | Behaviour |
|---|---|
| `plugin describe` | full check, with every independent problem; hosts; of every operation the method, path, query, headers, body template, `status`, `success`, `extract` with its `value_map`, `error_code`, `error_map` and `rejected`; POST reads, auth scheme, bindings, identity, capabilities with `schema`/`execution`; warnings; one line that no operation can run in this Sinter. At most 25 problems are listed and the number of further ones is given (JSON `problems_not_listed`). Every text of the package is escaped, also in an error message |
| `plugin install`, update | same check and view; signature and publisher trust as format 1; stores the files and the pin. Records **no** observe attestation and **no** mutate grant; a request to allow mutate operations is refused |
| `plugin verify`, `list` | verifies the stored bytes and rules; kind `api`, execution `not available`; the text says `checked` only for a plugin without a reason for refusal |
| `plugin remove`, `revoke`, `rotate` | as format 1; local records only |
| permit of mutate operations | refused: nothing to permit yet |
| recipe that enables an API plugin (`validate`, `plan`, `apply`, `audit`), MCP, tunnel, `serve`, runner | refused before any contact, exit 2: the plugin is installed and valid, this Sinter has no HTTPS operations, nothing was sent |

MCP, tunnel, `serve` and the runner refuse every recipe with `plugins:`, of either format, before they read a plugin.

A plugin that is refused in a recipe never affects other plugins of the same root. An API plugin pinned by hand in
`trust.toml` is refused: that file is for first-party plugins.

## 8. Reserved ids

`aws` and `cloudflare` are reserved for first-party use. Installing or updating a third-party or development plugin with
such an id is refused, with the advice to choose another (`aws_api`). A plugin with such an id that is **already
installed** keeps working and can be verified and removed; `list` and `verify` print a notice. No other id is affected.

## 9. Tests

Every refusal has a control that passes when the offending element is removed. Format-1 suites pass unchanged, with
fixed digests. A test shows that no code path of Stage 1 opens a socket and that `Cargo.toml` and `Cargo.lock` did not
change. The two plugin repositories run their packages through the real binary (`plugin describe`, signed `install`,
`verify`, `remove`) in a disposable `HOME`.
