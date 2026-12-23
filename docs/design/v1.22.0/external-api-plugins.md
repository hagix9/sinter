# v1.22.0 design: external HTTPS API operations for third-party plugins

Status: **DESIGN.** Stage 1 (files only, nothing is sent) approved 2026-12-23 and specified in
`external-api-stage1-spec.md`, which wins where it differs from §4.3-§4.5. Everything that sends a request is
Proposed, awaiting independent audit, and not implemented. 2026-12-21, v1.22.0 Phase 1 track C. Decision record:
`docs/adr/0012-external-api-plugins.md`. No product code, `Cargo.toml` or
`Cargo.lock` changes with this document. Everything marked *draft* (schema
keys, examples, CLI spellings) is a proposal for review, not an interface.

Evidence markers used below:

- **[C]** checked in the code at `2b271e6e` (file:line given);
- **[M]** measured in this task (scratch projects outside the repository;
  raw output in the Phase 1 evidence directory of track C);
- **[D]** stated only in a design record or ADR;
- **[N]** NOT VERIFIED (general knowledge of external services; to be
  checked against official documentation before use).

## 1. Where format 1 stands (correction P0-F02)

The Phase 0 summary said "values are enum only" and could be read as
"external communication is completely impossible". Both are inaccurate.
The precise state:

| Topic | Fact | Evidence |
|---|---|---|
| Where operations run | On the target: `TargetFs::plugin_observe` / `plugin_mutate` send an `ExecRequest` to the run's executor, SSH or local | [C] `src/targetfs.rs:1258`, `:1276`, `:1291`; `src/engine.rs:2511-2514` |
| Which programs | Absolute path directly under `/usr/bin/` or `/usr/sbin/`, basename `[A-Za-z0-9._+-]` (≤64), not in `FORBIDDEN_PROGRAMS` (shells, interpreters, `env`, `sudo`, `ssh`, `scp`, `rsync`, `nc`, `socat`, `curl`, `wget`, `cp`, `mv`, `rm`, `tee`, `dd`, …) | [C] `src/plugin/verify.rs:39`, `:43-108`, `program_ok` |
| Argument values | Literals, a whole-token `{slot}` after a literal `--`, or `--option={slot}`; ≤16 tokens, ≤4 slots | [C] `verify.rs:921` (`parse_token`), `verify_op` |
| Slot classes | `ident` (max_len 1..=64), `port_spec` (1..=16), `ifname` (1..=15), `cidr` and `ifaddr` (1..=43) | [C] `verify.rs:233`, `:1111-1123` |
| Field kinds (format 1) | `ident`, `port_spec`, `port_single`, `enum`, `ifname`, `cidr`, `ifaddr` | [C] `verify.rs:627`, `:1509-1530` |
| Wanted values | A state name, or `field:<name>` of an **enum** field only | [C] `verify.rs:1566-1576` |
| Environment, input | `PATH`, `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `HOME`; no standard input | [C] `targetfs.rs:1011-1020`, `:1291-1305` |
| Observation | Closed exit map, optionally the whole output (trailing CR/LF trimmed) equal to one template of a closed `stdout_map`; standard error never read | [C] `src/plugin/exec.rs:201-245` |
| Unknown mutation outcome | Signal, timeout or lost connection after dispatch → `Mutated::Unknown` → Indeterminate, not retried | [C] `exec.rs:259-277` |
| Third-party limits | Plugin file format 1 only, own catalog, no validator | [C] `src/plugin/tier.rs:230`, `:237`; `src/plugin/package.rs:371` |
| Richer kinds exist, first-party only | Plugin file format 2 (`requires_core`, `fields.rs` kinds `name`, `int`, `bool`, `size`, `path_under`, `list`, `secret`, …) is accepted only for embedded first-party plugins | [C] `src/plugin/v2.rs:40`, `:44`; `src/plugin/fields.rs:32`, `:223` |

So a format-1 catalog **can** run a permitted program that talks to an API
(for example a cloud CLI installed under `/usr/bin` on the target).
External communication is therefore not impossible. What does not exist is
a **common, official and safe mechanism for HTTPS API operations**:

1. Sinter does not see or bind the endpoint, account, region or zone; the
   approval binds a host key, not a cloud identity.
2. Credentials can only be found by the program itself (files under
   `HOME`, instance metadata); argv would expose them; there is no other
   channel.
3. CLI exit codes do not separate "absent", "forbidden" and "throttled",
   and outputs other than one closed template cannot be read.
4. Values other than closed states (a TTL, a timeout, a text) cannot be
   compared or set.

Side finding (documentation only, not fixed here): the refusal message in
`verify_type` (`verify.rs`, `_ =>` arm of the field-kind match) and the doc
comments of `FieldDef.kind` and `SlotDef.class` in `src/plugin/format.rs`
list fewer kinds than the code accepts (`ifname`, `cidr`, `ifaddr` are
missing). Behaviour is correct; the texts are stale.

## 2. Requirements

| Id | Requirement |
|---|---|
| R-1 | API requests are sent from the controller only, over HTTPS, never from a target. |
| R-2 | Observe and mutate stay strictly separated; plan and audit can never send a mutate request, enforced structurally (types and the mutation permit), not by convention. |
| R-3 | Endpoint (host), operation (method, path), account, region and zone are bound to the permissions (L2/L3) and to approvals. |
| R-4 | Auth profiles: Bearer token; AWS SigV4 with STS AssumeRole, AssumeRoleWithWebIdentity and an OIDC token file; short-lived credentials refreshed before expiry. |
| R-5 | Minimal type extensions. |
| R-6 | Reuse the existing distribution, signing and trust (ADR 0011). |
| R-7 | What an approval shows is exactly what apply sends (hash binding). |
| R-8 | Limits on response size, time and retries. |
| R-9 | Unknown results are Indeterminate and never re-sent. |
| R-10 | Idempotency and a state re-read after every change. |
| R-11 | Secrets are redacted everywhere: argv, logs, plan, audit, approvals, evidence, errors. |
| R-12 | SSRF, redirects, DNS rebinding and credential forwarding to other origins are prevented; TLS verification is mandatory. |
| R-13 | Not a generic arbitrary-URL, arbitrary-HTTP or arbitrary-program mechanism. |
| R-14 | Format 1 stays compatible and unchanged. |

## 3. Options compared

### 3.1 A — controller-side declarative HTTPS operation class (proposed)

A catalog of a new kind declares HTTPS operations as data; Core executes
them with its own client and auth code. Plugins stay data-only (ADR 0008
decision 1) and the existing E3-H model (Core enforces, data declares) is
extended by one generic capability (ADR 0008 decision 2).

- + Third parties publish and update API plugins without a Sinter release,
  with the existing signed-package trust (R-6).
- + Core sees host, method, path, account and region, so it can bind them
  (R-3, R-7) and classify statuses (404/403/429) correctly.
- + Credentials never leave Core and never reach a target or argv (R-11).
- − Core grows: HTTPS client, TLS, SigV4, STS, JSON/XML extraction. The
  growth is generic (not per service) but is a new trust boundary.
- − Expressiveness is deliberately limited (one page, no outputs across
  resources, no host slots): some APIs need a first-party design.

### 3.2 B — provider crate (ADR 0006 §3.2, ADR 0009 §2.2)

Service code in Rust (`sinter-provider-aws`) behind a cargo feature.

- + Strongest per-service review; the AWS SDK handles protocol details.
- − Bound to Sinter releases; each service is Core code (ADR 0008 D8 risk:
  product logic accumulates in Core, DESIGN §66.1); not an extension
  mechanism for third parties (register §62.3 asks for independent
  development).
- − The AWS SDK brings its own runtime and a large dependency tree; ADR 0009
  had to forbid `aws-config` and its credential chains explicitly.

Kept as an option for first-party integrations that need more than A
allows. Not the third-party mechanism.

### 3.3 C — external process (rejected)

The plugin ships an executable that Sinter starts on the controller and
talks to over a JSON protocol.

- Rejected: third-party code would run as the controller user, who can
  read SSH private keys, the SSH agent socket, the approval key, the age
  identity and every secret store. Without an OS sandbox per controller OS
  this breaks the trust model (ADR 0008 D5, ADR 0011 TG-09 "nothing in a
  package runs"). Signing shows who wrote the program, not that it is safe.
- It would also bypass every property of R-2, R-3, R-7 and R-12: Sinter
  could not know what the program sends or where.

### 3.4 D — target-side CLI through format 1 (status quo)

Possible today (§1) and acceptable only as a disposable PoC: the endpoint,
account and credentials are outside Sinter's control, `/usr/local/bin`
installs are refused by `program_ok`, and errors are not classified.

## 4. Proposed design (option A)

### 4.1 Pieces and names

| Piece | What it is | Where |
|---|---|---|
| API catalog | A catalog file of a new kind (`transport = "https"`), signed in a package like any third-party catalog | package `catalogs/` |
| API plugin | A plugin file whose types use an API catalog; it declares the Core capabilities it needs (`requires_core`) | package `plugins/` |
| API profile | Controller-side: which hosts, account, region, scopes and auth profile a run may use | controller config file (owner-only, 0600) |
| Auth profile | Controller-side: how to obtain credentials (bearer secret, STS role) | same file; secrets through the age secret store |
| HTTPS channel | The only code that sends requests; built by Core only | Core |

Naming (OD-X3): plugin file format 2 already exists for first-party plugins
(`v2.rs`). The catalog file format is a separate counter (`format.rs`
`FORMAT_VERSION = 1`). This design needs only "a catalog format value that
an older Sinter refuses"; it uses `format = 2` with a mandatory
`transport = "https"` in the drafts below, and the final name and number
are an Owner decision.

### 4.2 Execution domain

- An API resource runs against an API profile named on the command line
  (draft: `--api <profile>`), never against an SSH or local target, and
  never falls back to one (ADR 0009 §2.1, DESIGN §39 rule).
- A run contains either host resources or API resources (first version).
  A recipe that mixes them is refused before anything is contacted.
- MCP, the tunnel, `serve`, the runner and `--dev-plugins` on `serve` refuse
  API plugins (as for every third-party plugin today, ADR 0011 §9).
- One API identity lock per (profile host set, account, region) on the
  controller, taken for apply (provider-execution-model §8.1); there is no
  service-side lock (documented: two controllers can race).

### 4.3 API catalog (draft schema)

```toml
format = 2                       # draft; refused by every Sinter before this feature
transport = "https"              # mandatory for this kind
id = "example_cloudflare"
version = "0.1.0"

[api]
hosts = ["api.cloudflare.com"]   # 1..=4 exact host names; see the rules below
auth = "bearer"                  # "bearer" | "aws-sigv4"
# aws-sigv4 only: service = "s3"; region comes from the API profile

[[op]]
id = "get_ssl"
class = "observe"                # observe | mutate (no validator, no handler)
method = "GET"                   # observe: GET | HEAD (POST only with read_post = true)
host = "api.cloudflare.com"      # one of api.hosts
path = ["client", "v4", "zones", "{zone_id}", "settings", "ssl"]
query = {}                       # literal keys; values literal or "{slot}"
headers = {}                     # closed allow-list, see below
timeout_secs = 20                # 1..=60
slots = { zone_id = { class = "hex", max_len = 32, scope = "zone" } }
status = { "200" = "ok" }        # anything else: error (observe) / see §4.11 (mutate)
extract = { pointer = "/result/value", as = "enum" }   # one value
value_map = { "off" = "off", "flexible" = "flexible", "full" = "full", "strict" = "strict" }

[[op]]
id = "set_ssl"
class = "mutate"
method = "PATCH"                 # mutate: PUT | PATCH | POST | DELETE
host = "api.cloudflare.com"
path = ["client", "v4", "zones", "{zone_id}", "settings", "ssl"]
timeout_secs = 30
slots = { zone_id = { class = "hex", max_len = 32, scope = "zone" }, ssl = { class = "enum" } }
body = { json = { value = "{ssl}" } }
status = { "200" = "ok" }
error_code = "/errors/0/code"    # optional, shown when allow-listed (§4.13)
```

Core rules (all fail closed, checked by the verifier before anything runs):

- **Hosts.** Lowercase DNS names of 2..=8 labels, each `[a-z0-9-]` (no
  leading/trailing `-`), total ≤253; no IP literals, no port, no userinfo,
  no wildcard; not `localhost` or a name under `localhost`, `local`,
  `internal`, `home.arpa`, `lan`, `intranet`, `corp` (lint list); not a
  Core-reserved credential host (STS, SSO, OIDC, IMDS names, for example
  `sts.amazonaws.com`, `sts.<region>.amazonaws.com`,
  `portal.sso.<region>.amazonaws.com`). The single placeholder `{region}`
  may appear as one whole label and is filled only from the API profile
  (never from a recipe), so the full host is known before any request.
- **Path.** A list of segments: literal segments `[A-Za-z0-9._~-]`, or one
  whole-segment slot `"{name}"`. Core percent-encodes slot values (RFC 3986
  unreserved set kept, everything else encoded) and refuses `.`/`..`. A
  slot can never contribute `/`, `?`, `#` or `%`.
- **Query.** Literal keys `[A-Za-z0-9._~-]`; values literal or one whole
  `"{slot}"`; ≤8 pairs; Core encodes. AWS S3 subresources such as
  `?versioning` are literal keys with empty values.
- **Headers.** Only from a closed allow-list: `accept` and `content-type`
  (values from a fixed list: `application/json`,
  `application/x-amz-json-1.0`, `application/xml`, `text/xml`),
  `x-amz-target` (literal `Service.Action`, `[A-Za-z0-9_.]`). Core sets
  `host`, `authorization`, `x-amz-date`, `x-amz-security-token`,
  `x-amz-content-sha256`, `content-length`, `user-agent`,
  `accept-encoding: identity`, and the Core-bound headers of §4.8. Any
  other header name is refused (in particular `authorization`, `cookie`,
  `proxy-*`, `forwarded`, `x-forwarded-*`, `host`, `transfer-encoding`).
- **Body.** None, `json` (a TOML table rendered as JSON; a string value that
  is exactly `"{slot}"` becomes the typed value, a string with embedded
  `{slot}` placeholders becomes an interpolated JSON string; the serializer
  escapes), or `xml` (a literal template ≤4 KiB; placeholders only for
  `enum`, `name`, `hex`, `int`, `bool` slots, XML-escaped). ≤16 KiB rendered.
  `GET`/`HEAD` have no body.
- **Status map.** Keys are decimal codes 200..=599; values `ok` (mutate) or
  state names (observe). 3xx codes are refused in the map (redirects are
  never followed or accepted).
- **Error map (observe only, optional).** `error_map = { "400:QueueDoesNotExist" = "absent" }`:
  a status plus an error code extracted by `error_code`; only for mapping a
  documented "not found" answer to a state.
- **Extraction (observe only).** One value per operation: `pointer` (RFC
  6901 JSON Pointer) or `xml_path` (element names only, no attributes, no
  namespaces, no wildcards, depth ≤8), with `as` = `enum` (then `value_map`
  to states, closed, like `stdout_map`), `int`, `bool`, `text` or `name`
  (a value facet, §4.5). `absent_if_missing = true` maps a missing element
  to the state `absent` (S3 versioning never enabled).
- **Slot classes (new kind only).** `ident`, `name`, `hex` (lowercase
  `[0-9a-f]`, for Cloudflare-style ids), `int{min,max}`, `bool`, `enum`,
  `text{max_len}`. A slot may carry `scope = "zone" | "account" | "region"`
  (§4.8). There is no URL, host, header-name or path slot class.
- **Limits.** ≤48 operations, ≤8 slots per operation, timeout 1..=60 s,
  file ≤64 KiB (as format 1).
- **read_post.** An observe operation may use `POST` only with
  `read_post = true` and an `x-amz-target` (AWS JSON protocol). Install and
  describe show it as "POST read (attested)". A lint refuses targets whose
  action does not start with `Get`, `List`, `Describe` or `Head`; the lint is
  a second line only (as today's observe lint, DESIGN §38.11); the user
  attests read-only behaviour as for every observe operation (OD-X5).

### 4.4 API plugin (draft)

The plugin file keeps the format-1 structure (`[[type]]`, `fields`,
`precheck`, `facet`, `deny`) and adds:

- `requires_core = ["api.https@1", "api.auth.bearer@1"]` (or
  `api.auth.sigv4@1`); an older Sinter refuses an unknown capability before
  contacting anything (exit 2), the same mechanism as format 2
  (`v2.rs:44`).
- Field kinds: format-1 kinds plus `name`, `int{min,max}`, `bool` (reused
  from `fields.rs`), `hex{max_len}` and one new `text{max_len ≤ 256}`:
  UTF-8 without control characters, NUL, bidi controls or unpaired
  surrogates, compared byte for byte. `list` and `map` are not in the first
  version.
- A field fills slots of the same name; kind/class pairs must match
  (`text` fills only `text` slots, never path segments; `int` fills `int`
  slots; `enum` fills `enum` and `ident` slots).

### 4.5 Facets

- **State facet** (as today): the observe operation reports a closed state
  (status map, `error_map`, or `value_map` over an extracted enum); `want`
  is a state or `field:<enum field>`; `ensure` maps states to mutate
  operations.
- **Value facet** (new): the observe operation extracts an `int`, `bool`,
  `text` or `name`; `want = "field:<field>"` names a field of the same
  kind; equality is typed (integers by value, `bool` by value, `text` and
  `name` byte for byte). `ensure = { set = "<mutate op>" }` names the one
  operation that sets the value. A missing value is the state `absent`.
- Prechecks may compare an extracted value with a profile value:
  `precheck = [{ op = "zone_account", expect = "{api.account}" }]`.

### 4.6 Request lifecycle (observe and mutate)

```
recipe values ──check kinds──▶ slot values ──render──▶ RequestPlan (canonical)
                                                     │  method, host, path, query,
                                                     │  allowed headers, body bytes
                                                     ▼
            ObserveCall / MutateCall (only from a VerifiedApiOp of the class,
            enabled by L2/L3; MutateCall also needs &MutationPermit)
                                                     ▼
                         HTTPS channel (Core): resolve → vet addresses → connect
                         → TLS verify → sign (auth profile) → send → read ≤ limit
                                                     ▼
                         classify: status map / error map / extract → state/value
```

`RequestPlan` is a value type built only by Core from a verified operation
and checked slot values; the channel accepts no URL or header list. Its
canonical form (sorted keys, no whitespace, body as SHA-256) is what plan
output, approvals and apply compare (§4.10).

### 4.7 Auth profiles (controller-side)

```toml
# draft: controller API profile file (0600, owner-only directory)
[[api]]
name = "cf-test"
hosts = ["api.cloudflare.com"]
account = "<CLOUDFLARE_ACCOUNT_ID>"
scopes = { zone = ["<ZONE_ID>"] }
auth = "cf-token"

[[auth]]
name = "cf-token"
kind = "bearer"
token = { secret: "secrets/cf-token.age" }   # existing age secret store

[[api]]
name = "aws-test"
hosts = ["s3.{region}.amazonaws.com", "sqs.{region}.amazonaws.com"]
account = "<AWS_ACCOUNT_ID>"
region = "<REGION>"
auth = "aws-ci"

[[auth]]
name = "aws-ci"
kind = "aws-sigv4"
source = "web-identity"                      # web-identity | assume-role | static
role_arn = "arn:aws:iam::<AWS_ACCOUNT_ID>:role/<ROLE>"
token_file = "<PATH_TO_OIDC_TOKEN_FILE>"     # e.g. CI OIDC token written by the CI
session_name = "sinter"
duration_secs = 900                          # 900..=3600
```

- **Bearer**: the token comes only from the age secret store; Core sends
  `Authorization: Bearer <token>` to profile hosts only.
- **AWS SigV4**: Core signs with SigV4 (service from the catalog, region
  from the profile), using the existing HMAC-SHA256
  (`src/risk/approval.rs:110`, RFC 4231 tested) and `sha2`; every signed
  request carries `x-amz-content-sha256`.
- **STS** (Core-owned operations, not catalog data):
  `AssumeRoleWithWebIdentity` (token read from `token_file` at each
  refresh; the token is a secret: never logged) and `AssumeRole` (source
  credentials from the secret store, optional `external_id`). Requests go
  to `sts.<region>.amazonaws.com` through the same HTTPS channel and network
  policy. The returned `Arn`/account must match the profile account, or the
  run stops before any plugin request.
- **Static keys** (`source = "static"`): refused unless the profile sets
  `allow_long_lived_key = true`; every run then prints a warning (OD-X6).
- **Refresh**: credentials are held in `Zeroizing` memory with their
  expiry; Core refreshes when less than 5 minutes remain before a request.
  A refresh failure before a mutate request stops the run with nothing sent
  for that request; after earlier mutations it is reported like any later
  failure (no retry of the earlier ones).
- **Never used**: environment variables (`AWS_*`, `CLOUDFLARE_*`; present
  names are reported, values never read), `~/.aws`, credential processes,
  SSO caches, IMDS/ECS endpoints, the target's files.

### 4.8 Network policy (SSRF, redirects, rebinding, forwarding, TLS)

| Threat | Control |
|---|---|
| Arbitrary destination | The request host must be in the catalog's `api.hosts` **and** the profile's `hosts`; both are fixed strings (only `{region}` from the profile); no recipe value reaches the host. Scheme is always `https`, port always 443 (not configurable). |
| Internal addresses | Core resolves the host once per connection with the system resolver, refuses the request if **any** returned address is not global unicast (loopback, `0.0.0.0/8`, RFC 1918, `100.64.0.0/10`, link-local incl. `169.254.169.254`, `fc00::/7`, `fe80::/10`, multicast, broadcast, documentation and benchmark ranges, IPv4-mapped/compatible IPv6, NAT64 well-known prefix), and connects only to a vetted address (no second resolution: closes the DNS-rebinding window). |
| Redirects | Never followed; a 3xx is an error (observe) or Unknown (mutate, §4.11). |
| Proxies | No proxy support is configured; `HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY` are ignored (and their names reported). |
| Credential forwarding | Auth headers are computed per request for the request host only, after the host check; there are no redirects, retries to another host or cookies. SigV4 binds the host into the signature. |
| TLS | TLS 1.2 or 1.3 only; certificate chain and host name always verified against the root store (OD-X4); no option to disable; SNI = host. A handshake failure is "not sent". |
| Account/zone confusion | Profile `account` is checked by an identity precheck (STS caller identity for AWS; zone → account for Cloudflare) before any resource; slots with `scope = "zone"` must be in the profile's `scopes.zone` list; S3 requests carry `x-amz-expected-bucket-owner: <account>` set by Core [N]. |
| Downgrade by response | Compression is not requested and a `content-encoding` other than identity is an error; `transfer-encoding` chunked is read with the same byte limit. |

Mock/emulator mode for tests only (ADR 0006 §3.5 pattern): a profile
`mode = "mock"` accepts only `https://127.0.0.1:<port>` / `[::1]` with a
per-run CA file and labels every result "mock (not a real API)". It is
available in tests and to an explicit CLI flag, never by default.

### 4.9 Plan, apply, audit

- Plan and audit: identity precheck, type prechecks, observe operations of
  every facet; output current/desired summaries and `would_send=` with the
  canonical request records (method, host, path, query, body SHA-256);
  nothing mutating is constructible without a permit (`MutationPermit`,
  `src/targetfs.rs:642`, `:1180`; the API channel takes `&MutationPermit`
  for mutate calls exactly like `plugin_mutate`).
- Apply: C1 gate (refuse resources that could need a mutate operation the
  user did not allow) → identity precheck → observe → for each differing
  facet: render, check against the approval (§4.10), send under the permit,
  classify, then **re-observe the same facet** (bounded settle: ≤5 attempts,
  ≤5 s apart, declared per operation) and succeed only when it matches.
- Errors stop the resource (fail-fast) as today.

### 4.10 Approval binding (approval content = API operations sent)

- The applied digest (`approved_plan.rs`, schema `sinter-applied-resource/1`)
  gains, for API resources, the canonical `RequestPlan` of every mutate
  request the plan would send, plus the API identity `{profile name, host
  set, account, region, auth profile name, mode}` in place of the host key.
- Apply recomputes every `RequestPlan` with the same function and refuses
  before sending (`approved_plan_mismatch`) when one differs, when a request
  not in the approval would be sent, or when the identity differs.
- Mutate grants (L3) keep binding to `def_sha256`
  (`src/plugin/tpstore.rs:572`); its canonical input is extended with
  `transport`, `method`, `host`, `path`, `query`, `headers`, `body`,
  `status`, `error_map` and `extract` so any change of the API operation is
  a new definition.

### 4.11 Limits, retries, unknown outcomes

| Item | Value (draft) |
|---|---|
| Connect timeout | 10 s; total per request = operation `timeout_secs` (1..=60) |
| Response headers | ≤64 KiB, ≤100 fields |
| Response body | ≤1 MiB (operation may lower it); larger = error (observe) / Unknown (mutate) |
| Observe retries | GET/HEAD: ≤3 attempts on connect failure, 429, 502, 503, 504; a `POST` read is not repeated once it was sent; backoff 1 s, 2 s, 4 s; `Retry-After` honoured up to 30 s; total ≤ 2 × timeout |
| Mutate retries | none |
| Concurrency | one request at a time per run |

Mutate classification (ADR 0009 §2.5, provider-execution-model §8.2):

| Outcome | Class | Result |
|---|---|---|
| Refused before sending (rule, approval, scope, address check, DNS failure, TCP connect failure, TLS handshake failure) | not sent | failed, nothing changed |
| Status in the map (`ok`) | sent, succeeded | re-observe |
| Status or `status:code` the operation lists under `rejected` | sent, rejected | failed (`may have been partly made` wording kept), not retried |
| Every other answer: 3xx, 5xx, any 4xx not listed (408, 429 and throttling answers with 400 or 403 included), a 2xx whose body fails the success predicate, timeout or connection loss after the request was written, unreadable or oversized response | **unknown** | Indeterminate, re-observe for the report, never re-sent, no further mutate request in this run |

(Corrected 2026-12-23: the first draft classed every 4xx outside the map as
rejected. The success predicate, the `rejected` list, the identity check and
the approval record are specified in `external-api-approval-package.md` §3;
the examples of §9 predate it and lack the `success` and `rejected` keys.)

### 4.12 Idempotency and re-read

- Prefer set-semantics operations (`PUT`, `PATCH` of one setting); every
  change is followed by a re-observation (§4.9).
- Creates (`POST`, S3 `PUT bucket`) are preceded by an observation by
  natural key in the same run; if a create's outcome is unknown, the next
  plan observes again (no automatic retry).
- Where an API supports an idempotency key, the operation may declare
  `idempotency_header = "<allow-listed name>"`; Core fills it with
  `hex(sha256(approval digest ‖ resource id ‖ operation id))` (never a
  recipe value).

### 4.13 Redaction

- No argv, no environment: nothing exists to leak through a process list.
- Logs and evidence record per request: operation id, method, host, path
  with `scope`/`text` slot values shown only when the resource is not
  sensitive, status, byte counts, duration. Never headers, bodies,
  credentials, tokens, signatures or STS responses.
- Errors: status code plus an extracted service error code only when it
  matches `[A-Za-z0-9._:-]{1,64}`; never the response body or message text.
- Plan/approval records: body as SHA-256 when the resource is sensitive;
  otherwise the rendered JSON body may be shown in `--verbose` (OQ-6).
- `Debug` of credential types prints `[redacted]`; credential buffers are
  zeroized (the rustls advisory RUSTSEC-2026-0346 about `Debug` of session
  values is fixed in the proposed version, §7).

### 4.14 Distribution, signing and trust (reused)

- Package layout, manifest, SSHSIG signing, `third-party.toml`, L1 keys,
  L2 catalog approval, L3 grants, `--keep-mutate`, revoke, rotate,
  tombstones and the development store stay as in ADR 0011 §9.
- Manifest: `compat.plugin_format` names the API plugin format (OD-X3);
  `[permissions]` lists observe and mutate operations as today.
- Install/describe additionally show the host set, every operation's
  method and path, `read_post` operations, the auth scheme and the scopes
  the operations use. `NEW` marks a host that no installed catalog uses.

### 4.15 Compatibility

- Format-1 files, rules and behaviour are unchanged (no new keys in
  format 1; `deny_unknown_fields` stays).
- An older Sinter refuses an API catalog (unknown format) and an API plugin
  (unknown capability or format) before contacting anything.
- First-party plugins and `trust.toml` are unaffected.

### 4.16 Explicitly not provided

No arbitrary URL, host, port, scheme, method or header; no plain HTTP; no
redirects; no proxies; no websockets, streaming or uploads of files; no
pagination beyond one page (a response that signals more pages is an
error); no outputs to other resources; no host slots (so no S3
virtual-hosted addressing); no sensitive recipe fields in the first
version (only auth credentials are secrets); no MCP/tunnel/runner use; no
program execution.

## 5. Requirement traceability

| Req | Mechanism (section) | Tests (§8) |
|---|---|---|
| R-1 | Separate API domain, Core channel on controller (4.2, 4.6) | XE-01, XE-02 |
| R-2 | `ObserveCall`/`MutateCall` types, `&MutationPermit`, plan/audit never build mutate calls (4.9) | XE-03…XE-06 |
| R-3 | Host sets, scopes, identity precheck, `def_sha256` extension, approval identity (4.3, 4.8, 4.10) | XP-01…XP-06, XN-10 |
| R-4 | Auth profiles, STS, refresh (4.7) | XA-01…XA-12 |
| R-5 | `text`, `hex` + reused `int`/`bool`/`name`; value facets (4.4, 4.5) | XV-20…XV-26 |
| R-6 | Package/trust reuse (4.14) | XT-01…XT-05 |
| R-7 | Canonical `RequestPlan` digest at approval and apply (4.10) | XP-01…XP-06 |
| R-8 | Limits table (4.11) | XN-20…XN-27 |
| R-9 | Unknown classification (4.11) | XE-10…XE-16 |
| R-10 | Re-observe, settle, idempotency header (4.9, 4.12) | XE-20…XE-23 |
| R-11 | Redaction rules (4.13) | XS-01…XS-08 |
| R-12 | Network policy (4.8) | XN-01…XN-19 |
| R-13 | Closed schema (4.3, 4.16) | XV-01…XV-19 |
| R-14 | Format separation (4.15) | XC-01…XC-04 |

## 6. Threat model

### 6.1 Assets

A1 API credentials (bearer tokens, STS session credentials, OIDC tokens,
static keys); A2 cloud resources and their configuration (DNS, TLS
settings, buckets, queues); A3 the controller's local secrets (SSH keys,
agent, approval key, age identity); A4 internal networks reachable from the
controller (metadata services, LAN, loopback services); A5 integrity of
approvals and audit records; A6 confidentiality of response data.

### 6.2 Actors

T1 malicious or careless plugin author (signed package); T2 network
attacker (on-path, DNS spoofing); T3 malicious or compromised API endpoint
or DNS owner; T4 recipe author with less privilege than the operator (or a
recipe from an untrusted source); T5 a local user on the controller; T6 the
operator making mistakes (wrong profile, wrong account).

### 6.3 Trust boundaries

B1 plugin package (data) → Core verifier; B2 recipe values → slot
rendering; B3 controller → network (DNS, TLS, API host); B4 API response →
Core classifier; B5 auth profile/secret store → HTTPS channel; B6 plan →
approval → apply.

### 6.4 STRIDE table

| # | Cat. | Threat | Boundary | Mitigation | Residual |
|---|---|---|---|---|---|
| X-01 | S | Catalog names an attacker host to collect tokens | B1 | Host must be in profile hosts too; auth only for profile hosts; install shows hosts; reserved credential hosts refused | A user who adds the attacker host to the profile and approves it |
| X-02 | S | DNS spoofing / rebinding to an internal address | B3 | Address vetting of every result, connect to the vetted address only, TLS name verification | Compromised public CA or root store |
| X-03 | S | Wrong account or zone (operator mistake) | B6 | Identity precheck, scope allow-lists, identity in approval, `x-amz-expected-bucket-owner` | Two zones/accounts both listed in the profile |
| X-04 | T | Plugin update silently changes an operation | B1 | `def_sha256` covers the whole API operation; L3 not carried on change; re-approval | User approves without reading |
| X-05 | T | Recipe value injects path, query, header or body structure | B2 | Whole-segment slots, encoding, typed classes, JSON serializer, XML escape, no header slots | — |
| X-06 | T | Apply sends something other than what was approved | B6 | Canonical `RequestPlan` digest re-checked before each send | Server-side state changed between approval and apply (re-observed; mismatch → refusal) |
| X-07 | T | Response forges a state to make Sinter skip or repeat a change | B4 | Closed status/value maps, typed extraction, re-observe after change; unknown never re-sent | A malicious real endpoint can lie about its own state |
| X-08 | R | Changes without a record | B6 | Existing ledger/approval records; per-request log lines (no secrets) | Service-side audit is outside Sinter |
| X-09 | I | Token in logs, plan, errors, evidence, `Debug` | B5 | Redaction rules, zeroize, no bodies/headers logged, allow-listed error codes | Memory dump of a running process |
| X-10 | I | Token forwarded on redirect or to another origin | B3 | No redirects, per-request host check, SigV4 host binding | — |
| X-11 | I | SSRF to metadata/LAN to read data | B3 | Address vetting incl. `169.254.169.254`, no proxies | Public services reachable anyway (by design) |
| X-12 | I | Response body with secrets stored | B4 | Only extracted values kept; sensitive resources redacted | Extracted values of non-sensitive resources are shown |
| X-13 | D | Huge, slow or compressed responses | B4 | Size/time limits, identity encoding, bounded headers | Rate limits on the service side |
| X-14 | D | XML entity expansion / deep JSON | B4 | `roxmltree` with DTD disallowed and a node limit; JSON depth/size limits | — |
| X-15 | D | Retry storms against an API | B3 | Bounded observe retries, no mutate retries, sequential requests | — |
| X-16 | E | Plan/audit performs a change | B6 | Structural separation + the run-time `MutationPermit` gate; observe methods GET/HEAD; POST read only attested | A server that changes state on GET (cannot be proven by Sinter; attested) |
| X-17 | E | Plugin runs code on the controller | B1 | Data only; no program, no external process (option C rejected) | — |
| X-18 | E | Recipe from an untrusted source chooses a powerful profile | B2/B6 | Profile is a CLI choice of the operator, not a recipe value; approvals show identity | Operator runs an untrusted recipe with `--api` |
| X-19 | S | Stolen OIDC token file or static key reused elsewhere | B5 | Short-lived STS credentials, static keys opt-in with warning; file checks (owner, mode, no symlink) | Token file protection is the CI's |
| X-20 | T | TLS downgrade or verification bypass | B3 | rustls, TLS ≥1.2, no disable option, no custom verifier outside mock mode | Root store contents (OD-X4) |
| X-21 | I | Mock/emulator mode used against real data | B3 | Mock only with loopback + own CA; labelled results | — |

### 6.5 Residual risks (accepted only with the Owner)

- Sinter cannot prove that a server keeps `GET` (or attested `POST`
  reads) free of side effects (X-16).
- A user can approve a malicious host or operation; signatures show who
  wrote it, not that it is safe (as ADR 0011).
- Two controllers may race on the same cloud resource (no service-side
  lock).
- Root store trust (public CAs) and the HTTPS stack's own defects (§7).

## 7. HTTP/TLS dependency comparison

Measured in scratch projects outside the repository [M] (target
`x86_64-unknown-linux-gnu` for dependency trees; normal and build edges;
compared with Sinter's own tree at `2b271e6e`, which has 189 crates and
already contains `serde_json`, `sha2` 0.10, `zeroize`, `libc`, `log`,
`base64`, `openssl-sys` (through `libssh2-sys`) and an HMAC-SHA256 of its
own). "New" = a crate name not in Sinter's tree; "dup" = a second,
semver-incompatible version of a crate already present.

| Candidate (features) | New | Dup | Size Δ [M]* | RustSec history (advisory-db 2026-12-20) [M] | Notes |
|---|---|---|---|---|---|
| **`ureq` 3.6 (`rustls-no-provider`, `rustls-webpki-roots`) + `rustls` 0.23.49 (`ring`, `std`, `tls12`) + `webpki-roots` 1.0.12** | 13 | 1 (`getrandom` 0.2) | +1.38 MB | `ureq`, `ureq-proto`: none; `rustls`: 7 (all patched ≤0.23.46); `ring`: 1 + 2 informational; `rustls-webpki`: 6 (patched ≤0.103.16); `webpki-roots`: 1 (patched 1.0.10) | blocking, small; `ureq`/`ureq-proto` `#![forbid(unsafe_code)]`; **defaults must be overridden**: proxy from environment (`Proxy::try_from_env`) and 10 redirects (`config.rs:1073-1075`); custom resolver API is in `unversioned` (not semver-stable) |
| `reqwest` 0.13 (`rustls-no-provider`, `blocking`) + `rustls` (`ring`) | 58 | 1 | +2.02 MB | `reqwest`: none; brings `tokio` (7), `hyper` (7 historical), `rustls-platform-verifier` | async runtime, tower, ICU/IDNA; system proxy by default in default features |
| `hyper` 1 + `hyper-util` + `hyper-rustls` (`ring`, `webpki-roots`) + `tokio` | 25 | 1 | +1.49 MB | `hyper`: 7 historical (smuggling etc., old versions); `tokio`: 7 | more code to own (connector, limits) |
| `rustls` + `webpki-roots` only, own HTTP/1.1 | 6 | 1 | +1.04 MB | as rustls | a hand-written HTTP parser is new attack surface; rejected |
| `openssl` 0.10 (reuses linked system OpenSSL) + own HTTP/1.1 | 4 | 0 | +0.02 MB (dynamic) | `openssl`: 18 historical | C TLS stack, depends on the distro's OpenSSL and CA paths; own HTTP parser; rejected |
| AWS SDK for Rust (option B) | n/a | n/a | n/a | — | per-service code; not a generic mechanism |

\* Stripped, `lto = true`, `codegen-units = 1`, release build of a minimal
program doing one GET, on macOS aarch64, minus a baseline program
(`sha2` only, 319,296 bytes). The Linux x86_64 release artefact was not
built (Linux size NOT VERIFIED). `cargo deny check advisories` on each
scratch lockfile against the same advisory database: "advisories ok" for
all five [M].

Licences of the recommended set [M]: MIT/Apache-2.0 for most;
`ring` Apache-2.0 AND ISC; `rustls-webpki`, `untrusted` ISC; `subtle`
BSD-3-Clause (already in Sinter's tree through `age`); `webpki-roots`
CDLA-Permissive-2.0 (new licence for the project's licence list). Crates
with `build.rs`: `ring` (C/assembly, `cc`), `rustls`, `httparse`, `libc`.

XML: `roxmltree` 0.21 — 0 dependencies, MIT OR Apache-2.0,
`#![forbid(unsafe_code)]`, DTD disallowed by default, node limit option, no
RustSec advisories [M]. `quick-xml` has 2 advisories in 2026 [M]. JSON:
existing `serde_json`. SigV4: existing `sha2` 0.10 and
`risk::approval::hmac_sha256` (no new crypto crate).

**Recommendation:** `ureq` 3 + `rustls` 0.23 (`ring`) + `webpki-roots`,
`roxmltree`; all exact-pinned (`=`) like `flate2` and `age`; behind a cargo
feature (draft name `api`) off by default until the independent audit and
acceptance (OD-X2). Notes for implementation: set `proxy(None)`,
`max_redirects(0)`, no gzip/brotli/cookies/json features, HTTP/1.1, a
Core resolver that vets addresses (§4.8), a rustls `ClientConfig` with only
the chosen roots and protocol versions; record `aws-lc-rs`, `aws-lc-sys`,
`openssl` (crate), `native-tls`, `rustls-native-certs` as forbidden in the
tree (build test, as ADR 0009 §2.2). The ring maintenance status
(RUSTSEC-2025-0007 was withdrawn; 0.17 is maintained) should be re-checked
at implementation [N].

## 8. Contract test plan (mock HTTPS server)

### 8.1 Harness

- An in-process HTTPS server on `127.0.0.1:0` per test, TLS with a CA and
  leaf certificate generated **at test time** into a private 0700
  temporary directory and deleted afterwards (KEY-1; never in Git or
  evidence). Generator: a dev-dependency (for example `rcgen`) or
  `openssl`/`ssh-keygen`-style CLI at test time — open question OQ-4.
- Scriptable responses per request: status, headers, body, delays, partial
  writes, connection drop after reading the request, oversized and
  compressed bodies, redirects, `Retry-After`.
- Records every received request (method, path, query, headers, body) so
  tests assert exactly what Sinter sent, and how many times.
- A stub resolver (test-only seam) returns chosen addresses to test the
  address policy without real DNS.
- Profiles use `mode = "mock"` (loopback + test CA only).
- Tests run on macOS and Linux without network access; no real API, no
  account, no paid service.

### 8.2 What the tests must prove

Verifier (`XV`):

| Id | Test |
|---|---|
| XV-01 | Unknown keys anywhere are refused (`deny_unknown_fields`). |
| XV-02 | Host with IP literal, port, userinfo, wildcard, uppercase, single label, `localhost`, reserved credential host → refused. |
| XV-03 | `{region}` anywhere but a whole label, or any other placeholder in a host → refused. |
| XV-04 | Op host not in `api.hosts` → refused. |
| XV-05 | Path segment with `/`, `..`, `%`, `?`, `#`, partial-segment slot → refused. |
| XV-06 | Header outside the allow-list (incl. `authorization`, `cookie`, `host`, `proxy-authorization`, `x-forwarded-for`) → refused. |
| XV-07 | Observe with PUT/PATCH/POST/DELETE (without `read_post`) → refused; `read_post` without `x-amz-target` or with a mutating-looking action → refused (lint). |
| XV-08 | Mutate with GET/HEAD → refused; GET/HEAD with a body → refused. |
| XV-09 | 3xx in a status map → refused; status outside 200..=599 → refused. |
| XV-10 | Extraction on a mutate operation, `value_map` without `as = "enum"`, XML path with attributes/namespaces/wildcards → refused. |
| XV-11 | Slot declared but unused, used but undeclared, used twice → refused. |
| XV-12 | `text` slot in a path segment or query key → refused. |
| XV-13 | Body over 16 KiB, XML template with a `text` placeholder → refused. |
| XV-14 | Timeout 0 or >60, >48 ops, >8 slots → refused. |
| XV-15 | `validator` class or `role = "handler"` in an API catalog → refused. |
| XV-16 | Format-1 catalog keys (`program`, `argv`, `exit`, `stdout_map`) in an API catalog, and API keys in a format-1 catalog → refused. |
| XV-17 | `scope` on a slot class other than `ident`/`hex`/`name` → refused. |
| XV-18 | `idempotency_header` not in the allow-list → refused. |
| XV-19 | Mixed `transport` within one catalog → refused. |
| XV-20…26 | Field kinds `text`/`hex`/`int`/`bool`/`name`: boundary values accepted, control characters, bidi controls, overlong, out-of-range and wrong types refused without showing the value; value facets require matching kinds; `want = "field:x"` on a kind mismatch → refused. |

Rendering (`XR`):

| Id | Test |
|---|---|
| XR-01 | Every slot value is percent-encoded per segment; `a/b`, `..`, `%2e`, Unicode → encoded or refused as specified; the mock sees the exact expected path. |
| XR-02 | JSON body: typed values (int stays a number, bool stays a bool), interpolated strings escaped (`"`, `\`, control characters refused upstream). |
| XR-03 | XML body: placeholders escaped (`<`, `&`, `"`). |
| XR-04 | Canonical `RequestPlan` is stable (same inputs → same bytes) and changes on any single field change. |

Network policy (`XN`):

| Id | Test |
|---|---|
| XN-01 | Request host not in the profile hosts → refused before any connection (mock records zero requests). |
| XN-02…07 | Stub resolver returns 127.0.0.1, 10.0.0.1, 169.254.169.254, `::1`, `::ffff:127.0.0.1`, `fd00::1` (outside mock mode) → refused, zero connections. |
| XN-08 | Resolver returns one public and one private address → refused (all must pass). |
| XN-09 | Rebinding: resolver answers change between calls → the connection goes only to the first vetted address (resolver called once per connection). |
| XN-10 | Slot with `scope = "zone"` and a value outside `scopes.zone` → refused before sending. |
| XN-11 | Redirect 301/302/307/308 on observe → error, no second request; on mutate → Unknown, no second request. |
| XN-12 | `HTTPS_PROXY`/`ALL_PROXY` set to a recording proxy → proxy receives nothing; variable names reported. |
| XN-13 | Certificate from an unknown CA, wrong host name, expired, not yet valid → refused (handshake failure = not sent). |
| XN-14 | Server offering only TLS 1.0/1.1 → refused. |
| XN-15 | Plain HTTP server on the port → refused. |
| XN-16 | Auth header never sent to the mock when the host check fails; never present in a request to a host outside the auth profile's hosts. |
| XN-17 | `content-encoding: gzip` response → error/Unknown, not decoded. |
| XN-18 | Response header over 64 KiB or >100 fields → error/Unknown. |
| XN-19 | Mock mode refuses a non-loopback address and requires its CA file. |
| XN-20…23 | Body over the limit (with and without `content-length`, chunked endless stream) → error/Unknown within the time limit. |
| XN-24 | Slow-loris response (1 byte/s) → timeout within `timeout_secs`. |
| XN-25 | Observe: 429 with `Retry-After: 2` → retried after ≥2 s, at most 3 attempts; `Retry-After: 3600` → capped, attempts bounded. |
| XN-26 | Observe: 503 three times → error after exactly 3 requests. |
| XN-27 | JSON nesting deeper than the limit, XML with a DTD/entity → error. |

Auth (`XA`):

| Id | Test |
|---|---|
| XA-01 | Bearer token from the age store reaches the mock only in `Authorization`; never in query/body. |
| XA-02 | SigV4: signatures equal the published AWS test-suite vectors (run offline as fixtures with synthetic keys). |
| XA-03 | SigV4 signs `host`, `x-amz-date`, `x-amz-content-sha256`; payload hash matches body. |
| XA-04 | `AssumeRoleWithWebIdentity` against the mock STS: token file read per refresh; synthetic token never logged. |
| XA-05 | `AssumeRole` with `external_id`; source credentials from the secret store. |
| XA-06 | STS response with another account → run stops before any plugin request. |
| XA-07 | Credentials expiring in <5 min are refreshed before the next request; a refresh failure before a mutate → nothing sent. |
| XA-08 | Static key without `allow_long_lived_key` → refused; with it → warning on every run. |
| XA-09 | `AWS_ACCESS_KEY_ID`, `AWS_PROFILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `~/.aws/credentials` present (synthetic) → not used, names reported. |
| XA-10 | Token file that is a symlink, group/world-readable or owned by another user → refused. |
| XA-11 | Catalog cannot name an STS host (refused by the verifier) and STS operations are not callable from plugin data. |
| XA-12 | `Debug`/`Display` of every credential type prints no secret (unit test). |

Execution semantics (`XE`):

| Id | Test |
|---|---|
| XE-01 | API resources never reach `TargetFs`/executor (fake executor records zero calls). |
| XE-02 | A recipe mixing host and API resources is refused before contact. |
| XE-03 | `plan` sends only observe requests (mock records only GET/HEAD/attested POST reads). |
| XE-04 | `audit` sends only observe requests and cannot obtain a permit. |
| XE-05 | A mutate call needs `&MutationPermit`, and a read-only engine refuses to hand one out (structure plus run-time gate, as `src/targetfs.rs`; not a compile-time proof): plan and audit engines send zero mutate requests. |
| XE-06 | A mutate operation not allowed by L3 → resource refused before contact (C1). |
| XE-10 | Mutate: connection dropped after the request was read → Indeterminate, exactly one request recorded. |
| XE-11 | Mutate: 500, 502, 503, 429 → Indeterminate, exactly one request. |
| XE-12 | Mutate: timeout after headers were sent → Indeterminate, one request. |
| XE-13 | Mutate: unparsable / oversized response → Indeterminate. |
| XE-14 | Mutate: a listed `rejected` status or `status:code` → failed; 400/403/404/408/429 not listed → Indeterminate; one request each, no retry, and no later mutate request in the run. |
| XE-15 | Mutate: TLS handshake failure → failed as "not sent", zero requests reach the handler. |
| XE-16 | A second facet's unknown outcome keeps the first facet's change reported as changed (as `run_tests.rs` does for commands). |
| XE-20 | After a successful mutate, the facet is re-observed; mismatch after the settle attempts → Indeterminate, not failure. |
| XE-21 | Second apply against an unchanged mock → no mutate request (idempotence). |
| XE-22 | `idempotency_header` value is derived from approval digest, resource and operation id, never from recipe values. |
| XE-23 | A response saying "more pages" → error. |

Approvals (`XP`):

| Id | Test |
|---|---|
| XP-01 | Approval contains the canonical request records and the API identity. |
| XP-02 | Changing a recipe value after approval → refused before sending (`approved_plan_mismatch`). |
| XP-03 | Changing the profile's account, region or hosts after approval → refused. |
| XP-04 | Server state changed between approval and apply so that another request would be needed → refused. |
| XP-05 | A plugin update that changes method/path/body template → L3 not carried; `def_sha256` differs. |
| XP-06 | `--keep-mutate` carries only operations whose full API definition is unchanged. |

Secrets (`XS`):

| Id | Test |
|---|---|
| XS-01…04 | Synthetic token/secret key/session token/OIDC token never appear in stdout, stderr, `--json` plan/apply/audit output, approval records, ledger, evidence files or error messages (search for the synthetic values in every output). |
| XS-05 | Mock echoes the `Authorization` header in its error body → Sinter output still contains no token. |
| XS-06 | Service error message text never printed; allow-listed error code printed; non-matching code replaced. |
| XS-07 | Sensitive resource: plan diff redacted, body digest only. |
| XS-08 | No temporary file contains credentials (temporary directory scanned after the run). |

Compatibility and trust (`XC`, `XT`):

| Id | Test |
|---|---|
| XC-01 | All existing format-1 tests pass unchanged. |
| XC-02 | An API catalog fed to the format-1 verifier (and the reverse) is refused with a clear message. |
| XC-03 | A plugin requiring `api.https@2` (unknown version) → refused, exit 2. |
| XC-04 | A build without the `api` feature refuses API catalogs and plugins cleanly. |
| XT-01 | Install/describe show hosts, methods, paths, `read_post`, auth scheme and scopes. |
| XT-02 | Tampered catalog (one byte) → signature/digest refusal. |
| XT-03 | Revoked key → API plugin refused from the next run. |
| XT-04 | MCP, tunnel, `serve`, runner refuse API plugins. |
| XT-05 | Development store API plugins load only with `--dev-plugins` and print the warning. |

Negative controls: for each refusal test, the same test with the
offending element removed must pass, so a test cannot pass because of an
unrelated refusal.

## 9. Examples (draft only)

All examples are **drafts for schema review**. The API facts marked [N]
were not verified against official documentation in this task; plugin
authors must verify them. Ids use `example_` prefixes so they do not
prejudge OD-X7.

### 9.1 Cloudflare zone setting `ssl`

```toml
# catalogs/example_cloudflare-0.1.0.catalog.toml  (DRAFT)
format = 2
transport = "https"
id = "example_cloudflare"
version = "0.1.0"

[api]
hosts = ["api.cloudflare.com"]
auth = "bearer"

[[op]]   # zone -> owning account, for the identity precheck [N]
id = "zone_account"
class = "observe"
method = "GET"
host = "api.cloudflare.com"
path = ["client", "v4", "zones", "{zone_id}"]
timeout_secs = 20
slots = { zone_id = { class = "hex", max_len = 32, scope = "zone" } }
status = { "200" = "ok" }
extract = { pointer = "/result/account/id", as = "name" }

[[op]]
id = "get_ssl"
class = "observe"
method = "GET"
host = "api.cloudflare.com"
path = ["client", "v4", "zones", "{zone_id}", "settings", "ssl"]
timeout_secs = 20
slots = { zone_id = { class = "hex", max_len = 32, scope = "zone" } }
status = { "200" = "ok" }
extract = { pointer = "/result/value", as = "enum" }
value_map = { "off" = "off", "flexible" = "flexible", "full" = "full", "strict" = "strict" }

[[op]]
id = "set_ssl"
class = "mutate"
method = "PATCH"
host = "api.cloudflare.com"
path = ["client", "v4", "zones", "{zone_id}", "settings", "ssl"]
timeout_secs = 30
headers = { "content-type" = "application/json" }
slots = { zone_id = { class = "hex", max_len = 32, scope = "zone" }, ssl = { class = "enum" } }
body = { json = { value = "{ssl}" } }
status = { "200" = "ok" }
error_code = "/errors/0/code"
```

```toml
# plugins/example_cloudflare-0.1.0.plugin.toml  (DRAFT)
format = 2
id = "example_cloudflare"
version = "0.1.0"
catalog = { id = "example_cloudflare", version = "0.1.0" }
requires_core = ["api.https@1", "api.auth.bearer@1"]

[[type]]
name = "example_cloudflare.zone_setting_ssl"
fields = { zone_id = { kind = "hex", max_len = 32 }, ssl = { kind = "enum", values = ["off", "flexible", "full", "strict"] } }
precheck = [{ op = "zone_account", expect = "{api.account}" }]

[[type.facet]]
name = "ssl"
observe = "get_ssl"
want = "field:ssl"
ensure = { off = "set_ssl", flexible = "set_ssl", full = "set_ssl", strict = "set_ssl" }
```

```yaml
# recipe (DRAFT)
version: 1
plugins:
  - { id: example_cloudflare, version: 0.1.0 }
resources:
  - id: zone-ssl
    type: example_cloudflare.zone_setting_ssl
    with: { zone_id: "<ZONE_ID>", ssl: strict }
```

`sinter plan recipe.yaml --api cf-test` shows `would_send=PATCH
api.cloudflare.com /client/v4/zones/<ZONE_ID>/settings/ssl body_sha256=…`.

### 9.2 AWS S3 bucket (existence and versioning)

```toml
# catalogs/example_aws_s3-0.1.0.catalog.toml  (DRAFT)
format = 2
transport = "https"
id = "example_aws_s3"
version = "0.1.0"

[api]
hosts = ["s3.{region}.amazonaws.com"]   # path-style addressing only [N]
auth = "aws-sigv4"
service = "s3"

[[op]]
id = "head_bucket"
class = "observe"
method = "HEAD"
host = "s3.{region}.amazonaws.com"
path = ["{bucket}"]
timeout_secs = 20
slots = { bucket = { class = "name", max_len = 63 } }
status = { "200" = "present", "404" = "absent" }   # 403/301 -> error [N]

[[op]]
id = "create_bucket"
class = "mutate"
method = "PUT"
host = "s3.{region}.amazonaws.com"
path = ["{bucket}"]
timeout_secs = 30
headers = { "content-type" = "application/xml" }
slots = { bucket = { class = "name", max_len = 63 } }
body = { xml = "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>{api.region}</LocationConstraint></CreateBucketConfiguration>" }
status = { "200" = "ok" }   # 409 BucketAlreadyOwnedByYou -> failed, next plan observes [N]

[[op]]
id = "get_versioning"
class = "observe"
method = "GET"
host = "s3.{region}.amazonaws.com"
path = ["{bucket}"]
query = { versioning = "" }
timeout_secs = 20
slots = { bucket = { class = "name", max_len = 63 } }
status = { "200" = "ok" }
extract = { xml_path = "VersioningConfiguration/Status", as = "enum", absent_if_missing = true }
value_map = { "Enabled" = "enabled", "Suspended" = "suspended" }

[[op]]
id = "put_versioning"
class = "mutate"
method = "PUT"
host = "s3.{region}.amazonaws.com"
path = ["{bucket}"]
query = { versioning = "" }
timeout_secs = 30
headers = { "content-type" = "application/xml" }
slots = { bucket = { class = "name", max_len = 63 }, versioning_xml = { class = "enum" } }
body = { xml = "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{versioning_xml}</Status></VersioningConfiguration>" }
checksum = "sha256"   # Core adds x-amz-checksum-sha256 [N]
status = { "200" = "ok" }
```

Notes: the bucket type has fields `bucket` (`name`) and `versioning`
(`enum`: `enabled`, `suspended`); the enum-to-XML spelling (`Enabled`)
needs a per-field rendering map (`render = { enabled = "Enabled", … }`),
an open schema point (OQ-7). Tags, public access block and default
encryption need `map` or more XML; not in the first version. Deleting a
bucket is irrecoverable when it has data and is not offered.

### 9.3 AWS SQS queue (visibility timeout)

```toml
# catalogs/example_aws_sqs-0.1.0.catalog.toml  (DRAFT)
format = 2
transport = "https"
id = "example_aws_sqs"
version = "0.1.0"

[api]
hosts = ["sqs.{region}.amazonaws.com"]
auth = "aws-sigv4"
service = "sqs"

[[op]]
id = "get_queue_url"
class = "observe"
method = "POST"
read_post = true
host = "sqs.{region}.amazonaws.com"
path = []
headers = { "content-type" = "application/x-amz-json-1.0", "x-amz-target" = "AmazonSQS.GetQueueUrl" }
timeout_secs = 20
slots = { queue = { class = "name", max_len = 80 } }
body = { json = { QueueName = "{queue}", QueueOwnerAWSAccountId = "{api.account}" } }
status = { "200" = "present" }
error_code = "/__type"
error_map = { "400:com.amazonaws.sqs#QueueDoesNotExist" = "absent" }   # [N]

[[op]]
id = "get_visibility_timeout"
class = "observe"
method = "POST"
read_post = true
host = "sqs.{region}.amazonaws.com"
path = []
headers = { "content-type" = "application/x-amz-json-1.0", "x-amz-target" = "AmazonSQS.GetQueueAttributes" }
timeout_secs = 20
slots = { queue = { class = "name", max_len = 80 } }
body = { json = { QueueUrl = "https://sqs.{api.region}.amazonaws.com/{api.account}/{queue}", AttributeNames = ["VisibilityTimeout"] } }
status = { "200" = "ok" }
extract = { pointer = "/Attributes/VisibilityTimeout", as = "int" }   # string-encoded integer [N]

[[op]]
id = "set_visibility_timeout"
class = "mutate"
method = "POST"
host = "sqs.{region}.amazonaws.com"
path = []
headers = { "content-type" = "application/x-amz-json-1.0", "x-amz-target" = "AmazonSQS.SetQueueAttributes" }
timeout_secs = 30
slots = { queue = { class = "name", max_len = 80 }, visibility_timeout = { class = "int", min = 0, max = 43200 } }
body = { json = { QueueUrl = "https://sqs.{api.region}.amazonaws.com/{api.account}/{queue}", Attributes = { VisibilityTimeout = "{visibility_timeout}" } } }
status = { "200" = "ok" }
error_code = "/__type"
```

The queue URL is built from profile values and a typed field, never
captured from a response, so no URL slot class is needed. `as = "int"` on a
string-encoded JSON number needs an explicit `int_from_string = true`
(OQ-7). Queue creation (`CreateQueue`) follows the same pattern and is
left out of the draft.

## 10. Implementation stages (proposal, after audit and OD-X1/OD-X2)

1. Schema and verifier only (`sinter plugin verify/describe` read API
   catalogs and plugins; nothing executes). Plugin repositories can write
   catalogs and run `describe` against it.
2. HTTPS channel, network policy, bearer auth, status/JSON classification,
   Indeterminate, approval binding; mock tests XV/XR/XN/XA-01/XE/XP/XS/XC/XT.
3. SigV4, STS (web identity, assume role), XML extraction, read retries.
4. Real-service acceptance after OD-X8 (paid, separate approval).

## 11. Open questions

| Id | Question | Needs |
|---|---|---|
| OQ-1 | Catalog kind name and format number (OD-X3). | Owner |
| OQ-2 | `POST` reads with attestation (OD-X5); otherwise SQS waits. | Owner + audit |
| OQ-3 | Root store: `webpki-roots` vs OS store (OD-X4); how root updates reach users (Sinter release cadence). | Owner + audit |
| OQ-4 | Test certificate generation: a dev-dependency (`rcgen`, which itself depends on a crypto provider) or a CLI at test time. | Audit |
| OQ-5 | API profile file location and CLI spelling (`--api`), and whether one run may use several profiles. | Owner |
| OQ-6 | Whether non-sensitive rendered JSON bodies may be shown in `--verbose` plan output. | Audit |
| OQ-7 | Enum-to-wire rendering maps and string-encoded integers (S3/SQS) — needed for AWS, optional for Cloudflare. | Audit |
| OQ-8 | Whether `ureq`'s `unversioned` resolver/connector API is acceptable, or Core should resolve and pass a fixed `SocketAddr` through a connector of its own. | Audit |
| OQ-9 | Whether the identity precheck is a Core rule (every API resource) or a plugin-declared precheck (as drafted). Proposed 2026-12-23: a Core rule (approval package, F04-4). | Audit |
| OQ-10 | Plugin ids `aws`/`cloudflare` and the ADR 0006 `aws.*` namespace (OD-X7). | Owner |
| OQ-11 | Feature default and release artefacts (OD-X2). | Owner |
| OQ-12 | All [N] API facts of §9 must be checked against official Cloudflare and AWS documentation before the plugin repositories rely on them. | Plugin authors |
