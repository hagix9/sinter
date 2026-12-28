---
title: Recipe Format
description: Complete recipe schema — top-level fields, expressions, probes, interpolation, and which features each path accepts.
---

Recipes may be written in YAML or TOML; both compile to the same semantic
model. The YAML examples below apply equally to TOML.

## Skeleton

```yaml
version: 1                    # required

vars:                         # optional
  <name>: { value: ..., sensitive: <bool>, required: <bool> }

include: [...]                # optional list of recipe files

resources: [...]              # optional list of resources

handlers: [...]               # optional list of handlers

targets: { hosts: [...], groups: [...] }   # optional, v1.1.0+ (inventory runs)

backup: { paths: [...] }      # optional, v1.1.0+ (copied before apply)

env: { NAME: value }          # optional default environment for package/command

plugins: [{ id, version }]    # optional, v1.9.0+ (top-level recipe only)
```

Top-level fields allowed: `version`, `vars`, `include`, `resources`,
`handlers`, (from v1.1.0) `targets` and `backup`, `env` and (from v1.9.0)
`plugins`. Anything else is a schema error. (The top-level
`allow_writable_parents` of earlier versions was replaced in v1.22.0 by the
resource-level [`accept_risk`](#accept_risk-v1220): see
[Migrating to `accept_risk`](#migrating-to-accept_risk-v1220).)

## env

A map of environment variables given by default to every `package` and
`command` resource in the recipe. It exists so a setting that applies to all of
them — most often an HTTP(S) proxy — is written once.

```yaml
version: 1

env:
  HTTP_PROXY: "http://proxy.example.com:3128"
  HTTPS_PROXY: "http://proxy.example.com:3128"
  NO_PROXY: "localhost,127.0.0.1,.internal.example.com"

resources:
  - id: install
    type: package
    with: { name: curl, state: present }
  - id: one-off
    type: command
    with:
      program: /usr/local/bin/fetch
      env: { HTTPS_PROXY: "http://other-proxy:3128" }  # overrides for this resource
```

- **Scope.** Only `package` and `command` resources receive it — they are the
  only resources that run an external process with an environment. It is never
  passed to a connection step, a package query, a service, or a file operation.
- **Precedence.** A resource's own `env` overrides the recipe `env` for each
  name it sets; other recipe names still apply. A resource value is never
  replaced by the default.
- **Names are case-sensitive**, as on Linux: `HTTP_PROXY` and `http_proxy` are
  different variables and both are passed exactly as written. dnf and apt honor
  both spellings; Sinter does not fold case.
- **Reserved names** `PATH`, `LANG`, `LC_ALL` and `HOME` are rejected; Sinter
  always sets the baseline itself.
- **Values** may interpolate `vars`/`facts` (for example
  `"{{ vars.proxy }}"`), exactly like a resource `env`. A value derived from a
  `sensitive` variable makes each resource that inherits it sensitive, so the
  value is redacted everywhere.
- `env` may be declared only in the recipe that is run, not in an included
  file.

There is no per-host `env`: the inventory defines hosts, ports and credentials
only, with no host variables (`/en/reference/cli/#multiple-hosts`). A per-host
proxy is expressed by running a different recipe (or an included fragment with
its own resources) for that host.

## targets

*Available from Sinter v1.1.0.*

```yaml
targets:
  groups: [web]        # inventory group names
  hosts: [db01]        # inventory host names (union with the groups)
```

Names the inventory hosts this recipe may run on when it is used with
`--inventory`. At least one name is required; names are static. `targets` is
allowed only in the recipe that is run, not in an included file. With
`--inventory`, a recipe **without** `targets` is an error — inventory
membership never authorizes execution. Without an inventory (`--host` or
localhost), `targets` is ignored and the single-target behavior is unchanged.
See [Multiple hosts](/en/reference/cli/#multiple-hosts).

## backup

*Available from Sinter v1.1.0.*

```yaml
backup:
  paths:
    - /etc/ssh/sshd_config
    - /etc/nginx
```

Static absolute paths that `apply` copies on each selected target before it
changes anything; a failed backup stops the apply before any resource runs.
`plan` only lists them; `audit` ignores them. Paths may come from included
files but must be unique; `/` is rejected. See
[Backups before apply](/en/reference/cli/#backups-before-apply).

*From v1.18.0.* **Backups that overlap known secrets are refused**, unless (from v1.24.0) the
secret is a single file and `recipients` is given: see [`recipients`](#recipients-and-encrypt). An ordinary
copy is plaintext on the target (mode 0700 is not encryption). `plan` and `apply` refuse a recipe
(exit 2, `backup_covers_secret`, before anything is contacted, read, copied
or changed) when a `backup.paths` entry is, contains or lies inside a known
secret:

- the path of a `file`, `template`, `file_merge`, `systemd_timer`, `sysctl`
  or `dnf_repository` resource that is `sensitive: true`, uses a sensitive
  variable, has secret content (`{ secret: … }`), or uses the register or
  result of such a resource; every file of a `kernel_module` resource with
  the same condition;
- `/etc/shadow` and `/etc/shadow-` for a `user` resource with
  `password_hash`;
- where a resource can write a secret into a file Sinter does not know. For a
  sensitive `hostname`, `locale`, `timezone`, `tuned`, `crypto_policy`,
  `nm_connection`, `dnf_module` or `selinux_*`: the files of that type
  below `/etc` (the message lists them), `/var`, `/run` and `/boot`. For a
  `postgresql_role` with `password_verifier`, which is stored in the cluster's
  data directory: everything outside `/etc`, and names with `postgres`,
  `pgsql`, `pgdata` or `pg_`. Up to v1.23.0 such a recipe could not declare any
  backup;
- the host's own secrets, with or without a resource: the shadow files
  and the SSH host private keys (so `/`, `/etc` and `/etc/ssh` are refused;
  `/etc/security` is refused only on a host whose `/etc/security/opasswd`, the
  old password hashes, is not empty;
  `/etc/ssh/sshd_config` is not), and a path named like a secret
  (`ssh_host_*`, `id_*`, a file in a `.ssh` directory, `*.key`,
  `*.p12`, `*.pfx`, `*.jks`, `*.keystore`), except public keys
  (`*.pub`, `authorized_keys`, `known_hosts`), a `.ssh` directory itself, and a path
  in a directory named `private` (such as `/etc/pki/tls/private`).
- From v1.21.1 a path named `*.pem` or `*.pub` (and not refused by a rule
  above) is decided by its content: plan and apply read the file on the
  target before anything is copied, and it is backed up only when it holds
  nothing but public certificates (one or a chain), CRLs, public keys or SSH
  public keys, with LF or CRLF line ends. A private key, a certificate
  together with its key, a corrupt or unknown block, a file that cannot be
  read or that is not a regular file is refused. Before v1.21.1 every
  `*.pem` was refused and every `*.pub` passed by its name. Sinter does not
  check a certificate's trust, expiry or signature.

`state: absent`, `when`, `--skip-resource` and `--skip-recipe` do not lift
the refusal (an earlier apply may have written the secret). In a bundle, a
recipe's backup is also checked against the secrets of the other recipes run
on the same host. `validate` warns (each recipe on its own); `audit` is not
affected. There is no override: name `recipients` and exactly that file, remove
the path, or list narrower ones that leave the secret out, for example the configuration files under `/etc`
instead of `/etc`.

**Limits: this checks for known secrets; it is not a secret detector.**
Backups keep a copy of what `apply` is about to change. Only the files it
finds, and those with `encrypt: true`, are encrypted. The check uses the
recipe's declarations and the classes above only: it does not read or
classify the files below a declared directory. It can miss:

- a secret written by an earlier, separate run, or by a recipe that is not
  part of this run;
- a secret written by `command`, a plugin or a package, or a key under a name
  not listed above;
- a user's private key below a backed-up directory (for example a home
  directory);
- another path to a secret through a hard link or bind mount made outside
  Sinter.

The name rule can both refuse a public file named like a key (for example a
certificate saved as `*.key`) and miss a secret under another name (for example a PostgreSQL `.pgpass`). Do not work around
a refusal by declaring a wider directory: the directory is copied whole, and
any secret in it is copied in plaintext. Before declaring a backup path, make
sure it holds no secret, or name the secret file itself with `encrypt: true`.

*From v1.10.0.* A recipe may say where the copies go:

```yaml
backup:
  directory: /var/backups/sinter/web      # the store of this file's paths
  paths:
    - /etc/nginx/nginx.conf
    - path: /var/lib/pgsql/data/postgresql.conf   # a store of its own
      directory: /var/backups/sinter/pg
```

A path's `directory` comes first, then `backup.directory` of the same file (an included file does
not inherit it), then the project file's, then the default store. A store is static, absolute and
on each target, may not overlap a declared path or contain another store, and is checked as the
default store is. `plan` lists each path with its store: read it before running someone else's
recipe. Do not use a directory a service reads as a store: a service that includes every entry of
a directory can fail on the directory it finds there.

`timestamp` (from v1.23.0): `true` keeps a dated directory per run below the
host's name; `false`, **the default from v1.24.0**, keeps each state once below
`<store>/<host>/latest/`, with the newest copy under the original name. (Before,
the default was `<store>/<run-id>/`.) A recipe's value
goes before the project file's; an included file has its own. See
[A directory per host, and each state kept once](/en/reference/cli/#a-directory-per-host-and-each-state-kept-once).

```yaml
backup:
  directory: /data/backups/sinter
  timestamp: true
  paths:
    - /etc/ssh/sshd_config
```

### `recipients` and `encrypt`

*From v1.24.0.* `recipients` is a list of age public keys (`age1…`), written in
the recipe or in the project file. Files that would be refused as a secret are
then kept encrypted; `encrypt: true` on a path asks for it for any other file.

```yaml
backup:
  recipients: [age1...]
  paths:
    - /etc/pki/tls/private/web.key
    - { path: /etc/app/settings.ini, encrypt: true }
```

Never write a private key here: it is refused. `encrypt: true` without
`recipients` is refused too. What stays refused, and how it works:
[Encrypted backups](/en/reference/cli/#encrypted-backups).

A path may also say which resources it is for:

```yaml
backup:
  paths:
    - path: /var/lib/app/data
      resources: [migrate]        # ids of resources of this recipe
    - /etc/app/app.conf
```

```toml
[backup]
paths = [
  { path = "/var/lib/app/data", resources = ["migrate"] },
  "/etc/app/app.conf",
]
```

`resources` changes nothing in a full run: every declared backup is taken. It matters only for a
[partial run](/en/reference/cli/#partial-runs): the backup is taken when one of the named resources
runs, and left out (reported as skipped) when all of them are excluded with `--skip-resource`. An id
names a resource, or a loop (all its instances). Without `resources`, Sinter keeps a backup unless
it can tell from the paths that nothing that runs can touch it.

## vars

```yaml
vars:
  port:
    value: 8080
    sensitive: false
  token:
    value: abc123
    sensitive: true
```

- `value` is a literal — variables may not interpolate other variables, so
  forward references and cycles cannot exist.
- `required: true` (*from v1.10.0*) means a variables file must give it a value;
  `value` still gives the type. It cannot be combined with `sensitive: true`.
- `sensitive: true` redacts the value — and everything derived from it — in
  all output and diagnostics.
- A variables file (`--vars-file`) can give a declared variable another
  `value` for a run, an inventory group or one host; a `sensitive` variable
  cannot be set that way. See
  [Host and group variables](/en/reference/cli/#host-and-group-variables)
  (available from v1.6.0).

### Typed variables (*v1.18.0+*)

```yaml
vars:
  app_port: { type: int, min: 1, max: 65535, value: 8080 }
  db_host: { type: string, format: fqdn, required: true }
  extra_opts: { type: map, values: { type: string }, optional: true }
```

- `type` is one of `string`, `int`, `float`, `bool`, `list`, `map`; values are never
  converted (`8080` is not `"8080"`, `1` is not `1.0`). Without `type` the type comes
  from `value`, as before, and no constraint may be written.
- Constraints: `min` / `max` / `enum` for `int`; `enum` / `format` for `string`
  (`name`, `fqdn`, `ipv4`, `ipv6`, `ip`, `cidr`, `abs_path`, `port`, `duration`);
  `items` / `max_items` for `list`; `fields` (only these keys; a field may say
  `optional: true`) or `values` (any key) for `map`.
- With `type`, a `required` variable may leave out `value`; an `optional: true`
  variable without a value from any layer is *absent*: read it only through
  `defined(vars.x)` or `vars.x ?? default`. Any other reference is refused when the
  recipe loads (`absent_unguarded`).
- The final value (after the bundle, environment and variables files and `--var`) is
  checked before any host is contacted: `schema_type_mismatch`, `schema_enum`,
  `schema_range`, `schema_format`, `schema_unknown_field`, `schema_missing_field`,
  `schema_limit`, `required_missing`. Messages never show the value.
- A typed value is bounded: 8 levels of nesting, 1024 list elements or map keys,
  64 KiB per string and 256 KiB for the whole value (`schema_limit`).
- A local approval binds each typed variable's schema with its value, and binds an
  absent variable as absent: giving it a value, or changing its schema, after
  `sinter approve` makes `apply --approval` stop before contact
  (`approval_vars_mismatch`).

## probes (*v1.18.0+*)

Closed, read-only observations of the target, declared by name and read in
expressions as `probes.<name>.<field>`. A probe never runs a command, a shell
or an argv from the recipe: each type is one fixed observation.

```yaml
version: 1
probes:
  data: { type: directory, path: /srv/app/data }
  token: { type: file, path: /etc/app/token, read: { max_bytes: 128 } }
  nginx: { type: package, name: nginx }
resources:
  - id: seed
    type: command
    when: probes.data.kind == "absent" || probes.data.empty
    with: { program: /usr/local/bin/app-seed }
```

| type | keys | fields |
|------|------|--------|
| `path`, `file`, `directory`, `symlink` | `path`, `read`, `digest`, `refresh` | `kind` (`absent`, `file`, `directory`, `symlink`, `other`), `uid`, `gid`, `mode`, `size`, `mtime`, `empty` (directories), `target` (links); `content` with `read: { max_bytes: N }` (1..65536), `sha256` with `digest: true` |
| `package` | `name`, `refresh` | `installed`, `instances` |
| `service` | `name`, `refresh` | `exists`, `load_state`, `active_state`, `enabled` |
| `mount` | `path`, `refresh` | `is_mountpoint`, `source`, `fstype`, `options` (from `/proc/self/mountinfo`) |
| `free_space` | `path`, `refresh` | `avail_bytes`, `size_bytes`, `fstype` (`stat -f`) |
| `postgresql_data_dir` | `path`, `major_version` (required), `owner`, `group` (both `postgres` by default), `refresh` | `state`, `initialized`, `pg_version`, `uid`, `gid`, `mode` |

- Paths are observed without following a symbolic link (a link is reported as
  `kind: symlink`), after the same parent check as file resources; a path
  under a missing directory is `absent`. `content` and `sha256` are read only
  from a regular file, between two `lstat`s that must agree.
- A probe that cannot be taken is **unavailable**, never `absent`: permission
  denied, an untrusted parent, a timeout, too large, not UTF-8, changed while
  read. As with facts, the expression is unknown (`probe_unavailable`): plan
  shows the resource as unknown, apply fails it before its change, audit
  reports an error for it.
- `postgresql_data_dir` classifies a PostgreSQL data directory, in this
  order: `symlink` (the directory itself is a link), `not_empty_unrecognized`
  (not a directory), `absent`, `bad_ownership` (owner or group not the
  expected one, or a mode other than `0700` / `0750`; the contents are then
  not looked at), `running` (`postmaster.pid` is there), `empty`,
  `version_mismatch` (`PG_VERSION` is another version), `initialized`
  (`PG_VERSION` is `major_version`, `global/pg_control` is a regular file) and
  otherwise `not_empty_unrecognized`. `initialized` is true for an
  initialised directory, also while it is `running`. When any part cannot be
  observed the probe is unavailable, so a condition such as
  `probes.pg.state == "absent" || probes.pg.state == "empty"` is unknown, never
  false: an initdb guarded by it is never skipped silently, it fails. Nothing
  re-checks the directory right before the guarded resource runs, and a state
  that should be an error (`version_mismatch`, `bad_ownership`) only skips
  it; keep `creates:` as a second guard. When resources before it change the
  host (installing the server package, for example), give the probe
  `refresh: on_use`: otherwise the snapshot is stale and the guarded resource
  fails on a new host; with it apply reads the directory again right before
  that resource (still a separate observation, not one step with it). A directory at the top of a mount
  point is `not_empty_unrecognized` because of `lost+found`: put the data
  directory below the mount point. A dedicated PostgreSQL cluster resource
  (`postgresql_cluster`) is not available in v1.18.0.
- Probes are taken once with the facts, before any resource (the snapshot
  plan and apply share). A resource that changes or may change something
  makes the probes it may affect **stale** (`probe_stale`, "known after
  apply"): a `file`, `directory`, `link` or `template` those on, above or
  below its path; any other type every probe. `refresh: on_use` reads the
  probe again in apply right before each resource that reads it.
- `content` and `sha256` are sensitive: only a `when` may read them (a `with`
  value, a template body or `changed_when` is refused when the recipe loads)
  and they are never printed. The JSON output lists each probe in
  `probe_records` (source, identity, generation, status, the other fields).
- Limits: 64 probes, 64 KiB per `content`, 30 s per observation; no probe
  starts after 120 s of collecting, and no `refresh: on_use` re-read starts
  after 256 re-reads or 120 s of re-reading in a run (a probe already started
  finishes, so a probe of many observations can go past 120 s; a probe not
  started is unavailable, `budget_exhausted`). One after the other. Only the top-level recipe may declare
  probes.
- **Plain CLI only.** A recipe that declares probes cannot be used on an
  approval path in v1.18.0: `plan --approval-request`, `apply --approval`
  and the tunnel's request tool, approver and runner refuse it before any
  contact (`refused_until_approved_plan_binding`), because probe values are
  not bound to an approval yet. MCP `plan_host` and `audit_host` accept
  probes only inside the target profile's `probe_paths` (empty by default)
  and only in a `when`, refuse `read` and `digest`, and never return a probe
  value; the canned `sinter_plan` refuses probes.

## checks (*v1.23.0+*)

What `sinter audit` looks at in the running system, beside the resources. `plan`
and `apply` read the declaration and do nothing with it. A check never runs a
command of yours and never changes anything.

```yaml
version: 1
resources:
  - { id: nginx, type: service, with: { name: nginx, state: running, enabled: true } }
checks:
  web_port:    { type: port, port: 8443, service: nginx }
  web_process: { type: process, program: /usr/sbin/nginx }
  data:        { type: mount, path: /data, fstype: xfs, options: [rw] }
  uplink:      { type: interface, name: eth0, address: 192.0.2.10 }
  db_name:     { type: dns, name: db.example.com, addresses: [192.0.2.20] }
  db:          { type: tcp, host: db.example.com, port: 5432, timeout_seconds: 3 }
  health:      { type: http, url: "https://app.example.com:8443/health", status: 200 }
```

| Type | Fields | `PASS` when |
|---|---|---|
| `port` | `port`; `protocol` (`tcp`, the default, or `udp`), `address`, `service` | something listens on it; with `service`, only processes of that unit do |
| `process` | `program` (absolute path) | a process runs that file |
| `mount` | `path`; `fstype`, `options` | it is a mount point with that type and all those options, of the mount or of its file system; `rw` fails when the kernel made the file system read-only |
| `interface` | `name`; `address` | it is up and has the address |
| `dns` | `name`; `addresses`, `timeout_seconds` | the target resolves it, to at least those addresses |
| `tcp` | `host`, `port`; `timeout_seconds` | the target can connect; nothing is sent |
| `http` | `url`; `status` (200), `timeout_seconds` | one GET from the target gets that status |

- Every value is known when the recipe is loaded: variables may form it, facts,
  registers and sensitive values may not. At most 64 checks; `timeout_seconds` is
  1 to 60 (10 when left out). No check starts after 180 seconds of checking.
- Nothing is assumed: only the port, address and URL you write are looked at.
- `dns`, `tcp` and `http` send traffic from the target, once each, to the named
  destination only. `http` follows no redirect, uses no proxy, always verifies the
  certificate, keeps neither the body nor the headers, and shows a query as `?...`.
  A URL with a user name or password is refused. A GET is sent: name a URL whose
  GET changes nothing.
- `port` with `service`, and `process`, need `--sudo` or root to see the processes
  of other accounts. Without it they are `NOT_CONFIRMED`.
- `UNHEALTHY` needs an observation that worked. A program that failed, or an answer
  that may be incomplete, gives `NOT_CONFIRMED`. `dns` cannot tell a name that does
  not exist from a name server that failed: both mean that the target does not
  resolve it. Addresses of a family (IPv4 or IPv6) that the target itself does not
  use are left out by its resolver, and give `NOT_CONFIRMED`.
- `process` also counts a process in a container on the target that runs a file of
  the same path.
- Programs used on the target: `ss`, `systemctl`, `find`, `readlink`, `ip`, `cat`,
  `head`, `getent`, `timeout`, `bash`, `curl`. A missing one makes the check
  `NOT_CONFIRMED`; Sinter does not install it.
- Only the top-level recipe may declare checks. MCP and the Tunnel refuse a recipe
  that has them.

What the results mean: [Reading audit output](/en/reference/cli/#reading-audit-output).

## plugins

*Available from v1.9.0.* Enables [Resource Plugins](/en/reference/resource-plugins/) by
`id` and `version`. Allowed only in the top-level recipe; an included file that
declares `plugins` is rejected.

## accept_risk (*v1.22.0+*)

A few of Sinter's safety rules protect against a real risk that an
administrator may still have to take on purpose: an internal mirror without
package signatures, a weaker system crypto policy for an old peer, a whole file
published in a directory other accounts can write to. For those rules (and
only those), Sinter has one limited administrator allowance. It takes **two
halves**, and only both together have an effect:

1. the resource declares it, beside `with` (like `when`):
   `accept_risk: [<rule>, …]`;
2. the run enables it on the terminal: `sinter plan … --accept-risk <rule>`
   and `sinter apply … --accept-risk <rule>` (repeatable).

```yaml
version: 1
resources:
  - id: internal-mirror
    type: dnf_repository
    accept_risk: [package-trust]
    with:
      name: internal
      baseurl: https://mirror.example.invalid/el9/
      gpgcheck: false
```

```toml
[[resources]]
id = "internal-mirror"
type = "dnf_repository"
accept_risk = ["package-trust"]
[resources.with]
name = "internal"
baseurl = "https://mirror.example.invalid/el9/"
gpgcheck = false
```

```sh
sinter plan  site.yaml --accept-risk package-trust
sinter apply site.yaml --accept-risk package-trust
```

The rules (a closed list; an unknown one is a load error that lists these):

| Rule | What it allows | Types it may be declared on |
|---|---|---|
| `package-trust` | a change that switches package signature or transport checks off in DNF, YUM, RPM or APT configuration (see [Package trust](#package-trust-v1220)) | `file`, `template`, `file_merge`, `ini_file`, `dnf_repository` |
| `crypto-policy-weaker` | a `crypto_policy` change Sinter would otherwise refuse as possibly weakening cryptography (see [crypto_policy](/en/reference/resources/crypto_policy/)) | `crypto_policy` |
| `writable-parent` | publishing or removing a whole file directly in a directory other accounts can write to (see [below](#writable-parent)) | `file`, `template`, `file_merge`, `ini_file`, `directory`, `link` (only `file`, `template` and `file_merge` can use it; the others are still refused there) |

Rules of the field and the flag:

- `accept_risk` is a literal list of distinct rule identifiers: no `{{ }}`,
  no variable, not empty. A rule declared on a type it does not apply to is a
  load error. A loop copies the declaration to every item; a handler may not
  declare it.
- `--accept-risk` exists only on `sinter plan` and `sinter apply`; elsewhere
  (`audit`, `validate`, …) it is a usage error. It is not a project default
  and not an environment variable.
- Per resource and per rule, the allowance is in effect only when both halves
  are present. With one half only, the rule refuses exactly as without an
  allowance, and the refusal says which half is missing. Plan and apply also
  add a note per rule for a declaration the run does not enable ("declared but
  not enabled for this run") and for a flag no resource declares ("enabled but
  no resource declares it").
- Every use is listed. Plan and apply (text) print one line per use,
  `allowance package-trust on internal-mirror (host web01): …`; JSON has
  `"allowances": [{"rule", "resource", "host", "reason"}]`. A run that uses
  none prints nothing new and its JSON has no `allowances` key.
- With `plan --approval-request` / `apply --approval`, the declarations and
  the enabled rules are bound into the approved plan: applying with other
  `--accept-risk` flags, or with a changed declaration, is
  `approved_plan_mismatch` before any change. A plan that uses no allowance
  has the same digest as before v1.22.0.
- MCP manifests and tunnel requests refuse any resource that carries
  `accept_risk`, and neither can pass `--accept-risk`: an allowance only comes
  from someone running the terminal CLI with the operator's credentials.
  Sinter cannot tell a person at the terminal from a program using the same
  account; where a human decision is required, use the approval flow, which
  binds the allowances.

### Package trust (*v1.22.0+*)

The content rule `package-trust` decides, for every writer of these files,
whether a change switches package trust off:

| Format | Paths |
|---|---|
| DNF/YUM INI | `/etc/dnf/dnf.conf`, `/etc/yum.conf`, `/etc/dnf/libdnf5.conf.d/*.conf`, `/etc/yum.repos.d/*.repo`, `/etc/distro.repos.d/*.repo`, `/etc/dnf/repos.override.d/*.repo` |
| RPM macros | `/etc/rpm/macros`, `/etc/rpm/macros.*` |
| APT one-line sources | `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` |
| APT deb822 sources | `/etc/apt/sources.list.d/*.sources` |
| APT configuration | `/etc/apt/apt.conf`, `/etc/apt/apt.conf.d/*` |

(`*` is one path component.) What weakens trust (a "finding"):

- DNF/YUM: `gpgcheck`, `pkg_gpgcheck`, `localpkg_gpgcheck`, `repo_gpgcheck` or
  `sslverify` with a false value (`0`, `false`, `no`, `off`, any case) in any
  section; also removing one of these keys that was true (DNF's defaults are
  not all true).
- RPM: `%_pkgverify_level` set to `none` or `digest`.
- APT one-line: `trusted=yes`, `allow-insecure=yes`, `allow-weak=yes` or
  `allow-downgrade-to-insecure=yes` in the `[...]` options of a `deb` /
  `deb-src` line.
- APT deb822: `Trusted`, `Allow-Insecure`, `Allow-Weak` or
  `Allow-Downgrade-To-Insecure` set to `yes`.
- APT configuration: `Acquire::AllowInsecureRepositories`,
  `Acquire::AllowDowngradeToInsecureRepositories`,
  `Acquire::AllowWeakRepositories` or `APT::Get::AllowUnauthenticated` true;
  `Acquire::https::Verify-Peer` or `Verify-Host` (also per host) false; in the
  flat and in the nested `{ }` form.
- A file of one of these formats that Sinter cannot read with certainty and
  that names one of these settings (for example unbalanced braces in
  `apt.conf.d`, an `#include`, lines before the first section of a DNF file).

The decision compares the file before the change (the current content; empty
when absent) with the content after it. Only findings the change **adds**
need the allowance: weak settings already in the file that the change does
not touch never block it, and a change that only strengthens or removes weak
settings is ordinary. Sinter decides in `plan` (exit 4, "plan: Sinter's
package trust check would refuse this change at apply") and again in
`apply` on the content it actually publishes; a literal `gpgcheck: false` of
`dnf_repository` is decided when the recipe is loaded. The refusal names the
file, the section, entry or key and the rule, never a value:

```text
ini_file /etc/dnf/dnf.conf: [main] gpgcheck would switch package signature checking off (rule package-trust). Declare accept_risk: [package-trust] on this resource and run with --accept-risk package-trust if you mean it.
```

For a `sensitive` resource the path is left out as well. DNF files are read
with the same INI parser `ini_file` uses, so the check and the edit read the
file the same way. Every other path, including the rest of `/etc/dnf`,
`/etc/yum`, `/etc/rpm`, `/etc/pki/rpm-gpg`, `/etc/apt` and NetworkManager's
files, is ordinary configuration: `file_merge` and `ini_file` edit it like any
other file (from v1.22.0; earlier versions refused partial edits there).

### writable-parent

Sinter normally refuses a path whose parent directory other accounts can write
to without the sticky bit (mode `0777`, `0775` with a shared group, …): another
account could swap an entry there between Sinter's check and its change. With
`writable-parent` declared and enabled, the resource may still **publish a
whole file or remove one** directly in such a directory:

```yaml
version: 1
resources:
  - id: drop_conf
    type: file
    accept_risk: [writable-parent]
    with:
      path: /opt/myapp/drop/app.conf
      content: "level = 2\n"
```

Rules:

- `sinter validate` shows one warning per resource that declares it.
- The directory is accepted only as the **direct parent** of the path, only
  when it is a real directory (not a symbolic link) owned by root (or, without
  `--sudo`, by the connecting user), not inside another account's directory,
  without an ACL, every directory above it passing the usual checks, and only
  when the run is as root (a root login or `--sudo`).
- Only `file`, `template` and `file_merge` use it, and only to create or replace
  the whole file (with its owner, group and mode) or to remove it
  (`state: absent`). Refused there, in plan and in apply: a change of owner,
  group or mode alone, a `validate` command, `directory` (also the parents
  `parents: true` would create), `link`, `ini_file`, any other resource type,
  and a `backup` of a path in the directory (a backup never has an allowance).
- The existing entry must be absent, or a regular file owned by root (or the
  connecting user without `--sudo`) with one hard link; a symbolic link or a
  file of another account is refused. An existing file larger than 256 KiB is
  refused (it is read without following links, up to that size). Each read
  must see the very file that check passed (same device, inode and change
  time, still one hard link, still owned by root): a file renamed or linked
  in after the check is refused, never read.
- The existing content of a file in the directory is **never shown**: another
  account can rename any file it can reach on the same file system (a
  root-only one included) into the managed name, and to the check above it
  looks like a file Sinter wrote. Plan shows the sizes ("… bytes, content
  differs (not shown)") with the note "content diff not shown: …", also for a
  resource that is not `sensitive`; audit never shows content anyway.
- `file_merge` keeps the existing content, so in such a directory it refuses
  (in plan and in apply, with the same message) a publication that would make
  an existing file readable by more accounts: a declared `mode` that adds a
  read bit the existing mode lacks (`0600` → `0644`), or a declared `owner` or
  `group` other than the existing one. Leave them unset (the existing values
  are kept) or declare the existing ones; a narrower mode is allowed. When the
  file does not exist yet, the declared `owner`, `group` and `mode` apply.
- Every result that used the allowance carries the note "parent … is writable
  by other accounts; allowed by accept_risk writable-parent" (text and JSON),
  and the run lists it among its allowances. Each
  publication removes its own empty `.sinter-stage.*` directory: Sinter removes
  only the one entry with that name that is empty and has the staging
  directory's owner (root), random group and inode, which no other account can
  make. If another account renamed, filled or replaced it in the meantime, it is
  left and a note says where (the publication stands; remove it when
  convenient). If another account swaps an empty directory of its own into that
  name in the instant between Sinter's check and the removal, that empty
  directory is removed instead; that account could remove it itself, and a
  directory with anything in it is never removed. This removal has not yet been measured on a real host (GNU
  `find -inum -empty -delete`, the link count of a removed directory).

What you accept with `writable-parent`: any account that can write to it can
replace, rename or remove the file after Sinter wrote it, can read what the
file's mode allows, and can put another file under the managed name (Sinter
then replaces it, or `file_merge` edits it without widening who can read it).
Sinter only guarantees that root does not write, change, follow a link to or
remove anything outside the directory because of it, that it never shows (and
`file_merge` never makes more widely readable) the content of a file found in
it, and that what it published was the declared content. Without the allowance, `sinter audit` still observes such
a path read-only (see [audit](/en/reference/cli/)).

## Migrating to `accept_risk` (*v1.22.0*)

v1.22.0 replaced two earlier switches by `accept_risk` and keeps no
compatibility form: a recipe that still uses one fails to load with a message
that names the new form. Recipes that use neither are unaffected.

`crypto_policy` `allow_weaker` — before:

```yaml
  - id: legacy-peers
    type: crypto_policy
    with:
      policy: LEGACY
      allow_weaker: true
```

after (and run `sinter plan|apply … --accept-risk crypto-policy-weaker`):

```yaml
  - id: legacy-peers
    type: crypto_policy
    accept_risk: [crypto-policy-weaker]
    with:
      policy: LEGACY
```

The old field now fails with "allow_weaker was replaced in v1.22.0: declare
accept_risk: [crypto-policy-weaker] on this resource and run with
--accept-risk crypto-policy-weaker".

Top-level `allow_writable_parents` — before:

```yaml
allow_writable_parents: [/opt/myapp/drop]
```

after (and run with `--accept-risk writable-parent`): declare the allowance on
each resource that publishes a whole file directly in such a directory:

```yaml
version: 1
resources:
  - id: drop_conf
    type: file
    accept_risk: [writable-parent]
    with:
      path: /opt/myapp/drop/app.conf
      content: "level = 2\n"
```

The old key fails with "allow_writable_parents was replaced in v1.22.0 (it
lists …): declare accept_risk: [writable-parent] on each resource …". Unlike
the old list, the allowance is bound into approved plans.

Newly possible, and newly checked:

- `dnf_repository` with `gpgcheck: false` (refused outright before):
  declare `accept_risk: [package-trust]` and run with
  `--accept-risk package-trust`.
- A `file` or `template` that writes `gpgcheck=0` into a `.repo` file, or a
  `file_merge` that adds `[trusted=yes]` to an APT source (accepted without a
  check before): now refused by `package-trust` unless the same two halves
  are present.
- `file_merge` and `ini_file` on `/etc/dnf/dnf.conf`, `*.repo`, RPM macros
  and NetworkManager configuration (refused at load before): ordinary partial
  edits; only a change that weakens package trust needs the allowance.

## resources

| Field | Required | Type | Notes |
|-------|----------|------|-------|
| `id` | yes | string | Unique; also used by `depends_on`, `notify`, `registers`. |
| `type` | yes | string | One of the 26 built-in types — [`file`](/en/reference/resources/file/), [`directory`](/en/reference/resources/directory/), [`link`](/en/reference/resources/link/), [`template`](/en/reference/resources/template/), [`command`](/en/reference/resources/command/), [`package`](/en/reference/resources/package/), [`service`](/en/reference/resources/service/), [`systemd_timer`](/en/reference/resources/systemd_timer/), [`nm_connection`](/en/reference/resources/nm_connection/), [`group`](/en/reference/resources/group/), [`user`](/en/reference/resources/user/), [`postgresql_role`](/en/reference/resources/postgresql_role/), [`file_merge`](/en/reference/resources/file_merge/), [`ini_file`](/en/reference/resources/ini_file/), [`dnf_repository`](/en/reference/resources/dnf_repository/), [`dnf_module`](/en/reference/resources/dnf_module/), [`crypto_policy`](/en/reference/resources/crypto_policy/), [`sysctl`](/en/reference/resources/sysctl/), [`hostname`](/en/reference/resources/hostname/), [`tuned`](/en/reference/resources/tuned/), [`timezone`](/en/reference/resources/timezone/), [`locale`](/en/reference/resources/locale/) and [`kernel_module`](/en/reference/resources/kernel_module/) (and, from v1.22.0, [`selinux_boolean`](/en/reference/resources/selinux_boolean/), from v1.25.0, [`selinux_fcontext`](/en/reference/resources/selinux_fcontext/) and [`selinux_port`](/en/reference/resources/selinux_port/)) — or a `<plugin>.<name>` type from an enabled [Resource Plugin](/en/reference/resource-plugins/) (from v1.9.0). |
| `with` | yes | map | Type-specific parameters (see each resource page). |
| `when` | no | string | Boolean expression gating this resource and dependents. |
| `loop` | no | list | Expand once per item; `{{ item }}` in fields. |
| `depends_on` | no | list | Resource ids that must complete first. From v1.20.0 the id of a [loop](/en/concepts/resources/#loops) means all its instances. From v1.18.0 an entry may also be `{ id: <id>, allow_skipped: true }` (see [Resource results and `allow_skipped`](#resource-results-and-allow_skipped-v1180)). |
| `notify` | no | list | Handler ids triggered on change. |
| `sensitive` | no | bool | Redact all of this resource's values. |
| `accept_risk` | no | list | From v1.22.0: the administrator allowances this resource declares, a literal list of rule ids; each takes effect only when the run also passes `--accept-risk <rule>` (see [accept_risk](#accept_risk-v1220)). |

## handlers

| Field | Required | Notes |
|-------|----------|-------|
| `id` | yes | Unique across resources and handlers. |
| `type` | no | Handler type; default `service`. `service`, `ca_trust`, `command` and (from v1.15.0) `plugin` are implemented; any other value is rejected at validation. |
| `service` | yes (type `service`) | Target service. Not allowed on the other types. |
| `action` | yes (type `service`) | `restart` or `reload`. Not allowed on the other types. |
| `with` | yes (type `command`) | `program` (absolute path), `args` (list of strings) and `timeout_seconds` (1–3600). Not allowed on the other types. |
| `plugin` | yes (type `plugin`) | Id of an enabled [Resource Plugin](/en/reference/resource-plugins/#firewalld-030) (`[a-z0-9_-]`, 1–64 bytes). Not allowed on the other types. |
| `op` | yes (type `plugin`) | A handler operation of that plugin's catalog, allowed in the trust file (same characters). Not allowed on the other types. |
| `sensitive` | no | Redact handler details. |

Handlers run once at apply end, only when a changed resource notified them.

Before each handler runs, Sinter synchronizes the systemd system manager
(`systemctl daemon-reload`) if a managed unit input changed or the unit reports
`NeedDaemonReload=yes`, then observes the unit again, runs the action, and
verifies it. A reload is not a restart: to apply a changed unit file to a
running process, notify a `restart` handler. Sinter does not reorder
resources, so a resource that writes a unit file must come before the service
that uses it (`depends_on` or declaration order). See
[service](/en/reference/resources/service/#automatic-manager-synchronization).

## Interpolation

Strings may embed `{{ expression }}`:

```yaml
content: "listen = {{ vars.port }}"
```

When a whole field is one `{{ ... }}` token, the typed value is preserved
(ints stay ints, etc.).

## Expressions

Used in `when`, `changed_when`, and interpolation:

- Inputs: `vars.<name>`, `facts.hostname`, `facts.os.name`,
  `facts.os.family`, `facts.os.version`, `facts.os.version_major`,
  `facts.arch`, `registers.<name>.<field>`, `item`, `result.<field>` (in
  `changed_when`), `registers.<name>.observed.<field>` / `.result.<field>` for
  every resource type ([from v1.18.0](#registers-on-every-resource-type-v1180)), and from v1.18.0 `resources.<id>.<field>` (see
  [Resource results and `allow_skipped`](#resource-results-and-allow_skipped-v1180)).
- `facts.os.version_major` (v1.5.1) is an **integer**: the part of
  `VERSION_ID` before the first `.` (`8.10` → `8`, `24.04` → `24`). It exists
  only when `VERSION_ID` is a plain numeric version; otherwise using it is an
  error (never a guessed number). Combine it with the family:
  `when: "facts.os.family == 'redhat' && facts.os.version_major < 10"`.
- More facts (*v1.18.0+*): `facts.os.id`, `facts.os.id_like` (a list),
  `facts.kernel.release`, `facts.kernel.version`, `facts.cpu.count`,
  `facts.memory.total_bytes`, `facts.swap.total_bytes`, `facts.swap.free_bytes`,
  `facts.virtualization.type`, `facts.virtualization.container` (`none` when
  there is none), `facts.boot.firmware` (`uefi` or `bios`),
  `facts.uptime_seconds` and `facts.boot.id`. They are read with fixed
  read-only commands only when a resource references them. A fact the target
  does not give is **unavailable**: the expression is unknown
  (`fact_unavailable`), plan shows the resource as unknown, apply fails it
  before its change, audit reports an error for the resource (in `when`, in a
  `with` value or in a template body). It is never read as false: an
  expression stays unknown while its result depends on the fact (`x || true`
  is still true). After a
  `hostname` resource changes the name, `facts.hostname` is unknown
  (`fact_stale`) for the rest of the run. The JSON output lists each collected
  fact in `fact_records`. The MCP outputs of a real host (`sinter_plan_host`
  and the tunnel's `sinter_get_run`) never show the value of `boot.id`: its
  record keeps the status and says `"value_withheld": true` (the CLI output
  shows the value; a `boot.id` read only to prove the host is never listed).
  A local approval (`plan --approval-request`,
  `apply --approval`) accepts these facts: its apply uses the facts and the
  controller files (template bodies, `file` `source`) of the re-plan that was
  compared with the approval and stops before any change when the target
  rebooted or its hostname differs (`snapshot_host_changed`). It refuses
  `uptime_seconds` and `swap.free_bytes` anywhere in a resource
  (`refused_volatile_fact`), and a template or `source` that is a symbolic
  link, larger than 16 MiB or changed while read (`refused_controller_file`).
  Since AB1 tunnel approvals follow the same rules (request
  `sinter-operate-request/3`, approval `sinter-approval/4`); each approval
  also binds what every resource will apply and the facts it read, and the
  apply checks them right before each change (`approved_plan_mismatch`).
- `&&` and `||` short-circuit: the right operand is not evaluated when the
  left one decides the result.
- Operators: `==` `!=` `<` `<=` `>` `>=` `&&` `||` `!` and parentheses; from
  v1.18.0 also `in` / `not in` (a list element, a map key or a substring),
  `??` (a default for a missing key, a list index past the end, or null) and
  `is null` / `is not null`.
- References may read into structured values (*v1.18.0+*):
  `vars.cfg.vhosts[0].server_name`, `vars.limits["nofile"]`, `item.name`,
  `template.backends[1].addr`. A missing key or index is an error
  (`missing_key`, `index_out_of_range`) unless it is read through
  `defined(...)` or `??`. Subscripts are literal: `vars.m[vars.k]` is not
  available.
- Functions (*v1.18.0+*, a closed list): `defined`, `length`, `lower`,
  `upper`, `trim`, `starts_with`, `ends_with`, `version_compare`, `keys`,
  `values`, `items`. No user-defined functions; no bare identifiers; no
  arithmetic and no implicit type conversion.
- Limits (*v1.18.0+*): one expression is at most 4 KiB with at most 32 levels
  of parentheses and `!` (`expression_too_deep`, `expression_too_long`); one
  evaluation at most 10,000 steps, and all evaluation of one load, or of one
  run on one host, at most 20,000,000 work units (`evaluation_limit`). Plan
  and apply are budgeted separately, so a run that planned successfully can
  stop in apply with `evaluation_limit` before the resource being evaluated
  changes (earlier resources stay applied).
- `outputs` is a reserved name (*v1.18.0+*).
- `when`/`changed_when` must produce a boolean — no truthiness coercion.
- Ordering comparisons apply only to numbers and strings; equality requires
  same-type operands (int/float may compare numerically).
- Comparison against an unknown value yields unknown — the resource becomes
  indeterminate rather than guessed.

## Conditions, registers and dependencies

How `when`, `register` and `depends_on` combine (the behavior is unchanged in
v1.5.1; this section states it in one place):

| Situation | Result |
|-----------|--------|
| `when` is false | The resource is `skipped_by_condition`. Its own condition is evaluated before its dependencies. |
| A dependency was skipped by its `when` | The dependent is **blocked** (a skipped resource does not satisfy `depends_on`), unless the dependent's own `when` is false first, or (from v1.18.0) the `depends_on` entry says `allow_skipped: true`. |
| A `command` skipped by its `creates`/`removes` guard | Counts as **satisfied** for dependents; its `register` holds a not-executed result (`executed: false`, `exit_code: null`). |
| A `when` reads `registers.<name>` of a producer skipped by its own `when` | From v1.18.0 this is **not an error**: the register exists (`status` is `skipped`, `skipped` is true, a `command`'s `executed` is false; `observed` / `result` and a `command`'s `exit_code` are null), so the `when` is evaluated normally. The reading resource is then **blocked** by its plain `depends_on` on the skipped producer (`dependency_blocked`); with `allow_skipped: true` it runs. Comparing a null value with a string or number is an error, so test `registers.<name>.skipped` first. Before v1.18.0: **error** (`undefined register`): apply failed that resource and stopped; plan exited with a plan error. |
| Plan | Commands do not run, so a `when` that reads a register is Unknown and the resource is reported unknown. |

Safe per-release branching (for example a step that exists only on EL8/EL9):

- A resource that reads a release-specific step's register must list that
  step directly in `depends_on` (`validate` requires it) and must carry the
  same release condition first in its own `when`. Its own condition is
  evaluated before its dependencies, so on other releases it is skipped
  instead of blocked, and the register is only read when the step ran:
  `when: "facts.os.version_major < 10 && registers.state.exit_code == 1"`.
- A resource that only needs the release-specific steps to have run (for
  example a `package` installed after a module-enable step) should not list
  them in `depends_on`, because on other releases the skipped step would block
  it. Declare it **after** those steps instead: declaration order and
  fail-fast keep them in order, and a failure stops the run.
- See [`examples/recipes/postgresql-os.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/postgresql-os.yaml) and [`epel-crb.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/epel-crb.yaml).

### Resource results and `allow_skipped` (*v1.18.0+*)

```yaml
version: 1
vars:
  legacy: { type: bool, value: false }
resources:
  - id: legacy_conf
    type: file
    when: "vars.legacy"
    with:
      path: /etc/example/legacy.conf
      content: "legacy = true\n"
  - id: app_conf
    type: file
    depends_on:
      - { id: legacy_conf, allow_skipped: true }
    with:
      path: /etc/example/app.conf
      content: "legacy_conf = {{ resources.legacy_conf.status }}\n"
  - id: reload_marker
    type: file
    when: "resources.app_conf.changed"
    depends_on: [app_conf]
    with:
      path: /etc/example/reload-needed
      content: "app.conf changed\n"
```

- `resources.<id>.<field>` (or `resources.<id>["field"]`) reads the result of
  a resource that the run processed before this one. The fields are closed:
  - `status`: `succeeded`, `failed`, `indeterminate`, `skipped`,
    `guard_satisfied` or `blocked`;
  - `changed`: a boolean;
  - `skipped_reason`: `"when_false"` when the resource was skipped by its own
    `when`, otherwise null.

  Any other field is refused when the recipe loads (`unknown_field`), and so
  is `resources` or `resources.<id>` used as a value.
- **To test for a skip, write `resources.<id>.status == "skipped"`.** Do not
  write `resources.<id>.skipped_reason == "when_false"`: when the resource was
  not skipped the value is null, a null cannot be compared with a string, and
  the condition fails with an error (plan reports that resource failed, apply
  stops there). If you need the reason itself, write
  `(resources.<id>.skipped_reason ?? "") == "when_false"` or
  `resources.<id>.skipped_reason is null`.
- The id must be listed directly in this resource's `depends_on` (the rule
  for registers); otherwise the recipe is refused at load (exit 2). A loop
  instance (`x[0]`) and a resource that a plugin expands cannot be named. A
  condition never reads its own result or a later one.
- A reference may be written in `when`, in a `with` value (`{{ }}`) and in a
  template body (`{{ }}` with syntax 1, every expression with syntax 2;
  `{% raw %}` and comments are text). `changed_when` may not read one
  (`changed_when may not reference resources.*`): it reads only its own
  `result`.
- **Plan reads only what it can know.** A skip, a block and a satisfied guard
  are decided in plan, and `changed` is the plan's prediction (a `file` whose
  content differs: `true`). The `status` of a resource that will run is
  Unknown in plan (`apply_time_value`): only apply knows whether it succeeds.
  Every field of a resource whose plan is unknown (a `command` plan does not
  run) or failed is Unknown as well. A condition that depends on such a value
  makes the resource unknown (`POSSIBLE`) in plan; apply decides it with the real
  result.
- The values of a sensitive resource are sensitive. Audit has no resource
  results: a `when` that reads one makes the resource `not_auditable`.
- **`allow_skipped`.** A `depends_on` entry `{ id: <id>, allow_skipped: true }`
  (only these two keys) treats only a skip of that dependency by its own
  `when` (`skipped_by_condition`) as satisfied. A dependency that failed, is
  indeterminate, blocked or unknown still blocks the dependent. A skipped
  resource notifies no handler. A plain string entry keeps its meaning; an id
  listed both as a map and again is refused.
- **Condition records.** In the plan and apply JSON and in the MCP plan,
  every resource whose `when` was evaluated has a
  [`condition`](/en/reference/cli/#plan-and-apply) object. The text output is
  unchanged.
- **Type errors are found at load.** In a `when`, a comparison whose two
  sides have known, incompatible types (`resources.a.changed == "yes"`), a
  non-boolean operand of `&&`, `||` or `!`, and a non-boolean condition
  (`when: "resources.a.status"`) are refused by `validate`, `plan` and
  `apply` (exit 2). Before v1.18.0 such a recipe loaded and failed when the
  condition was evaluated. Values whose type is known only when evaluated
  (map values, facts, registers, `skipped_reason`) are checked then.
- **A `when` error no longer stops the whole plan.** A `when` that cannot be
  evaluated in plan (a missing key, an index past the end, a run-time type
  error, the step limit) makes that resource `failed` with
  `condition.result` `error`; the resources that depend on it are
  `blocked_by_dependency`, every other resource is still planned, and the
  plan ends `plan_error` (exit 4). Before v1.18.0 the plan stopped at that
  resource. The run-wide `evaluation_limit` still stops the whole plan, and
  apply is unchanged (the run stops at the failing resource).
- **Not on an approval path.** A resource that reads `resources.<id>.*`, or a
  `depends_on` entry with `allow_skipped`, is refused with
  `refused_until_approved_plan_binding` before any host is contacted, on all
  four approval paths:
  - `plan --approval-request`: no request is written;
  - `sinter approve`: it sees only the request, not the recipe, and refuses
    the `unbound:resources.<id>` or `unbound:allow_skipped.<id>` marker the
    request writer puts in it (an older Sinter refuses it as an unknown
    fact). This refusal rests on the marker, not on the recipe. A request
    without the marker (hand-made with the controller key) is still stopped:
    by the static check of `apply --approval` before any contact (the
    approval stays unused), by the engine's own guards, by the content
    digest (the re-plan's content carries the marker, so it differs from
    the unmarked approval) and, on the tunnel, by the approver, co-sign and
    runner, which read the request's recipe again;
  - `apply --approval`: the approval stays unused;
  - Tunnel apply: the request tool (no request is stored), the approver,
    co-sign and the runner.

  Use plain `plan` and `apply` for such a recipe. A plan with a `when` error
  is never approved either (`approval_unusable` with `plan_failed`
  locally; the tunnel refuses it after the plan, before a request is stored
  and before anything is changed).

### Registers on every resource type (*v1.18.0+*)

```yaml
version: 1
resources:
  - id: app_conf
    type: file
    with:
      path: /etc/example/app.conf
      content: "mode = production\n"
      register: app_conf
  - id: first_install_note
    type: file
    depends_on: [app_conf]
    when: "registers.app_conf.observed.kind == 'absent'"
    with:
      path: /etc/example/first-install
      content: "app.conf was created by this run\n"
```

- `with.register: <name>` may be written on every built-in resource type,
  not only `command`. It is refused on plugin types and handlers (unknown
  field). The existing rules hold for every type: names are unique across
  types, no register inside a loop, and a resource that reads a register
  lists its producer directly in `depends_on`.
- `registers.<name>` has a closed set of fields:
  - for every type: `status` (`succeeded`, `failed`, `indeterminate`,
    `skipped`, `guard_satisfied`, `blocked`), `changed` (a boolean),
    `skipped` (true only for a skip by the producer's own `when`) and
    `reason` (null, or one of the codes `when_false`, `dependency_blocked`,
    `guard_satisfied`, `execution_failed`, `execution_indeterminate`,
    `verification_failed`);
  - per type, `observed.<field>` (taken right before the producer) and
    `result.<field>` (right after it):

    | Producer type | `observed` / `result` fields |
    |---------------|------------------------------|
    | `file`, `template` | `kind` (`file`, `directory`, `symlink`, `absent`, `other`), `sha256` (null when not a regular file) |
    | `directory` | `kind` |
    | `link` | `kind`, `target` (null when not a symbolic link) |
    | `package` | `installed` |
    | `service` | `active_state` |
    | every other type | none |

  - `command` keeps `executed`, `exit_code`, `stdout`, `stderr`,
    `stdout_complete`, `stderr_complete` and `execution`, and gains the
    common fields.

  A field the producer's type does not have is refused when the recipe loads
  (exit 2, `unknown_field`), wherever it is written. `registers.<name>.observed`
  alone is not a value.
- Test a skip with `registers.<name>.skipped`. `reason` and the
  `observed` / `result` fields can be null, and a null cannot be compared
  with a string or a number; write `(registers.<name>.reason ?? "")` or
  `is null` when you need them.
- A producer is observed only when some resource reads its register, with
  the read-only observations Sinter already uses (no command is run for
  it). A value that cannot be taken, or a string over 4 KiB or a list over
  1,024 elements, is unavailable (Unknown, `register_field_unavailable`),
  never truncated. A producer that did not run (skipped, blocked, a
  satisfied guard) has null `observed` / `result`; a `command` has its
  not-executed result (`execution` `not_run` when skipped or blocked).
- **Plan** knows `observed.*`, unless an earlier resource of the run is
  planned to change it, is unknown or failed (a `file`, `directory`, `link`
  or `template` on, above or below the producer's path; any other type; for
  `package` and `service`, any earlier change): then it is Unknown
  (`apply_time_value`). Plan also knows a predicted `changed` and a skip, a
  block or a satisfied guard. `result.*`, the `status` of a resource that
  runs and command output are Unknown (`apply_time_value`,
  `register_not_run`). A resource that needs an Unknown value is unknown
  (`POSSIBLE`) in plan; a template body whose rendering is Unknown now makes the
  resource unknown instead of failing the plan. **Audit** knows only
  `observed.*`; a resource that needs another field is `not_auditable`.
  Plan and audit never run a command for a register.
- The register of a sensitive producer is sensitive, and so is every value
  computed from it.
- **`register_limit_bytes`** (`command` only, with `register`): a literal
  integer from 1024 to 1048576, default 65536 (64 KiB), the bytes of stdout
  and of stderr the register keeps. Longer output is null with its
  `*_complete` flag false, and using it is an error. Before v1.18.0 a
  register kept up to the 1 MiB capture limit; write
  `register_limit_bytes: 1048576` for that. `result.stdout` in `changed_when`
  is unchanged.
- **Not on an approval path.** A resource that reads `registers.<name>.*`
  (any producer type, any field, anywhere) is refused with
  `refused_until_approved_plan_binding` before any host is contacted, on
  the same four paths as resource results: `plan --approval-request` (no
  request is written), `sinter approve` (through the
  `unbound:registers.<name>` marker in the request), `apply --approval` (the
  approval stays unused) and Tunnel apply (request tool, approver, co-sign,
  runner). Registers will not be accepted through the tunnel after AB1
  either. A producer whose register nobody reads is not refused.
- Compatibility (v1.18.0): an unknown field of a `command` register is now a
  load error (exit 2) instead of failing when evaluated; the default register
  limit is 64 KiB instead of 1 MiB; a template body that is Unknown in plan
  makes the resource unknown instead of failing the plan; reading the register
  of a producer skipped by its own `when` is no longer an `undefined register`
  error: the reading resource is blocked by its dependency on the skipped
  producer instead of failing (it runs with `allow_skipped: true`).
- Known limitations (v1.18.0): a `registers.*` reference in the recipe-level
  `env:` is not checked for a direct `depends_on` on its producer when the
  recipe loads (it is merged into `with.env` later), so such a resource can
  fail at run time with `undefined register` depending on order; declare
  `depends_on` on the producer. In a bundle plan, the staleness of
  `observed.*` does not take into account changes planned by an earlier
  recipe of the bundle on the same host (the same limit as probes and
  facts), so a plan may show a known value that apply will observe
  differently; apply always observes for itself.

## Where each v1.18.0 feature can be used

The plain CLI (`validate`, `plan`, `apply`, `audit`) supports everything on
this page. The approval paths, the read-only MCP tools and Tunnel apply
accept less. Every refusal below happens before anything on a host is
changed, and a signed or local approval does not lift it.

| Feature | Plain CLI | Local approval (`plan --approval-request`, `sinter approve`, `apply --approval`) | MCP (`sinter mcp`, read-only) | Tunnel apply (request tool, approver, runner) |
|---------|-----------|------------------------------------------------------------------------------------|-------------------------------|-----------------------------------------------|
| Environments, `--var`, bundle `vars` | yes | yes; the environment and every resolved variable are bound (`approval_vars_mismatch`) | no project file, variables file or `--var` (a manifest only) | the environment comes from the operate policy; no `--var`; a published variables file passes a static gate (`vars_refused`) |
| Typed variables | yes | yes; each schema and value is bound | yes (recipe defaults) | yes; checked in the static gate |
| Expressions (`in`, `??`, functions, structured references) | yes | yes; what each resource will apply is bound (AB1) | yes | yes, but the values the tunnel's rules judge (`state`, `mode`, account names, groups and shells, a kernel parameter name, a `link` `target`, a `user` `home`) must be written without `{{ }}`; a `path` built from variables is judged by its applied value |
| Facts added in v1.18.0 | yes | yes, except `uptime_seconds` and `swap.free_bytes` (`refused_volatile_fact`) | `sinter_plan_host` / `sinter_audit_host` read them; the value of `boot.id` is withheld | as local approval |
| [probes](#probes-v1180), including `postgresql_data_dir` | yes | refused (`refused_until_approved_plan_binding`) when the request is made and by `apply --approval`; `sinter approve` does not check probes itself | `sinter_plan_host` / `sinter_audit_host` only inside the target's `probe_paths`, path types only (`package` and `service` refused), only in a `when`, no `read` / `digest`, no value returned; `sinter_plan` refuses them | refused (request tool, approver, runner) |
| `template` with `syntax: 2` | yes | yes; the syntax, template text and output are bound | refused (templates need `source:`) | refused (templates need `source:`) |
| Resource Plugins (`nginx`, `apache`, `firewalld`) | yes | yes; each resource's applied content and its plugin origin are bound | refused (also for read-only plan and audit) | refused, including resources expanded from a plugin |
| A resource whose plan is unknown (for example a `command` that would run) | yes | refused (`approval_unusable`): apply it without an approval | — | refused |
| [Registers](#registers-on-every-resource-type-v1180) (`registers.<name>.*`, any producer type) | yes | refused (`refused_until_approved_plan_binding`) before contact by `plan --approval-request`, `sinter approve` (through the `unbound:registers.<name>` marker) and `apply --approval` | yes (plan never runs a command; command fields are Unknown) | refused before contact (request tool, approver, co-sign, runner); not planned to change after AB1 |
| [Resource results](#resource-results-and-allow_skipped-v1180) (`resources.<id>.*`) and `allow_skipped` | yes | refused (`refused_until_approved_plan_binding`) before contact by `plan --approval-request` (no request written), `sinter approve` (through the `unbound:` marker in the request) and `apply --approval` (the approval stays unused) | yes; the plan records each `condition` | refused before contact (request tool, approver, co-sign, runner) |
| A plan with a `when` error (the resource is `failed`, exit 4) | yes (exit 4) | refused (`approval_unusable`, `plan_failed`) | reported like the CLI | refused after the plan, before a request is stored or anything is changed |

`when` and `register` keep the behaviour described in
[Conditions, registers and dependencies](#conditions-registers-and-dependencies).

## Restore fields (*v1.18.0+*)

*Released in v1.18.0.* The expiry fence that `password_locked` and `password_aging` need works on the measured systems from v1.20.0 on; the linux-x86_64 binaries up to v1.19.0 refuse it on every supported OS (see [Supported platforms](/en/guides/migration/#supported-platforms)). `sinter secrets
restore-recipe` writes candidate recipes that use these fields (see
[Migration and recovery](/en/guides/migration/)); they can also be written by
hand. Each accepts only a literal (no `{{ }}`), so the value that runs is the
value written.

| Field | On | Values | Meaning |
|---|---|---|---|
| `on_conflict` | `file`, `directory`, `link` | `replace` (default) or `refuse` | What happens when the object already exists and differs. `replace` (the behaviour of earlier versions; existing recipes are unchanged) replaces a differing content, owner, group, mode or link target. It does **not** replace an object of a different type (for example a symbolic link where a `file` is declared, or a file where a `directory` is): that is refused with either value, and the run fails for that resource. With `refuse`, if any managed dimension differs (content, owner, group, mode or link target), `plan` reports a conflict and `apply` fails that resource **before any change**; an object that is already equal is unchanged, so re-applying after a successful restore changes nothing. |
| `selinux_relabel` | `file`, `directory` | `true` or `false` (default) | Marks the resource for a read-only SELinux **type** check (only the type is compared; user, role and range differences match). `audit` compares the current label with the policy default (`matchpathcon`) and reports a difference as drift on `selinux_type`. After a `/usr/sbin/restorecon` command resource of the same recipe succeeds (`restorecon -v -- <paths>`, or the older `-R -v --` form), `apply` checks that each marked path it named carries the policy type and fails that command if not. The field never changes a label; only the `restorecon` command does. Where SELinux does not apply (SELinux disabled, or a non-EL target) the label is not compared: a note says so and the verdict is unchanged. An unknown SELinux mode or OS family, or a label that cannot be read, is an error. `restore-recipe --selinux-relabel` writes it on every restored file and directory. Without the field `audit` shows a difference as the finding [`selinux_type`](/en/reference/cli/#selinux_type), not as drift (*v1.25.0+*). |
| `source_host` | `file` whose `content` is a secret reference | Same host: `{ ssh_host_key_sha256: "SHA256:…", machine_id: <secret path> }`. Rebuilt host: `{ ssh_host_key_sha256: "SHA256:…", machine_id: null, recovery: { target_ssh_host_key_sha256: "SHA256:…" } }` (no other keys; the two fingerprints differ) | Written by restore-recipe for host-identity files only (SSH host keys, `/etc/krb5.keytab`): binds the file to a machine. Same host: `plan` requires the target's host key to be the recorded one and the machine id to `match`; a different key, a `mismatch` or an `unavailable` machine id refuses (the value is never shown). Rebuilt host (`--rebuilt-host-recovery`): `plan` requires the target's host key to be the pinned one, does not compare the machine id, and prints a WARNING that the same server is not proven cryptographically. |
| `password_locked` | `user` (with or without `password_hash`, *v1.22.0+*) | `true` or `false` | `true`: the account ends locked (`usermod -L`). `false`: the hash Sinter sets is usable. **Sinter never removes an existing lock**: a desired `false` on an account locked with a different hash is refused; on one locked with the same hash, `plan` notes that nothing is applied and `audit` reports drift on `password_locked`. |
| `password_aging` | `user` (with or without `password_hash`, *v1.22.0+*) | with `password_hash`: a map of exactly `last_change`, `min_days`, `max_days`, `warn_days`, `inactive_days`, `expire_date`; without it: one or more of `min_days`, `max_days`, `warn_days`, `inactive_days`, `expire_date` (not `last_change`); when `expires` is declared (*v1.25.0+*), always without `expire_date`; each an integer 0–2147483647, or `-1` / `null` for an empty field | The shadow aging and expiry fields 3–8 (days since 1970-01-01 for `last_change` and `expire_date`). Compared per field; shown by name and value (they are not secret). From v1.25.0 `expire_date` has the [protections of `expires`](/en/reference/resources/user/#account-expiry): a day that is not in the future is refused unless the host already has it. |

```yaml
version: 1
resources:
  - id: app_config
    type: file
    sensitive: true
    with:
      path: /opt/myapp/config.toml
      content: { secret: secrets/app-config.age }
      owner: root
      group: root
      mode: "0600"
      on_conflict: refuse
  - id: alice
    type: user
    with:
      name: alice
      password_hash: { secret: secrets/alice-hash.age }
      password_locked: false
      password_aging: { last_change: 20400, min_days: 0, max_days: 99999, warn_days: 7, inactive_days: null, expire_date: null }
```

How a `user` with `password_locked` or `password_aging` is applied:

- **Expiry fence.** When the hash, lock or aging differs, apply runs
  `chage -E 1` (the account is expired: no login of any kind), then
  `chpasswd -e` (only when the hash differs), `usermod -L` (when locked),
  `chage -d -m -M -W -I` and finally `chage -E <expire_date>`. No intermediate
  state is password-loginable. A failure after the first step leaves the
  account expired and the user failed; fix the cause and run `apply` again
  (do not lift the fence by hand with `chage -E -1`). Nothing runs when every
  dimension is already equal. A new account is created first (without a
  password, so locked) and then goes through all the steps.
- **Refused accounts (no override).** `plan` refuses any change that needs
  the fence for the account Sinter connects as (by name or uid), the `--sudo`
  invoker, any uid 0 account, and when the connection account cannot be
  determined: the fence would lock Sinter out. Their password, lock and aging
  cannot be restored by Sinter; use another administrative account or the
  console.
- **Measured platforms only.** These two fields are applied only where the
  `chage` and `usermod -L` forms were measured (Rocky Linux 10 on aarch64 and, from v1.20.0, Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04 on x86_64 and, from v1.21.1, Rocky Linux 8 and AlmaLinux 8 on x86_64 as SSH targets (8.10 measured; not RHEL 8) and, from v1.22.0, RHEL 9 / 10 on x86_64 (9.9 and 10.3 measured));
  elsewhere, and when `/usr/bin/chage` (or, for `password_locked: true`,
  `/usr/sbin/usermod`) is missing, `plan` refuses the user and the hash is
  not applied either.
- A hand-written `user` may still use `password_hash` alone, with the
  behaviour described in [user](/en/reference/resources/user/#password-hash).
- *v1.22.0+:* without `password_hash` the two fields manage only the lock and
  the named aging fields, with `usermod -L` and `chage` and without the expiry
  fence (no password is set, so no step can make the account loginable). The
  refused accounts, the measured platforms, the never-unlock rule and the
  tunnel refusal above apply unchanged. See
  [user](/en/reference/resources/user/#lock-and-aging-without-password_hash).

Restore recipes hold secret references, so MCP and the tunnel refuse them as
they refuse any recipe with secrets. `on_conflict: refuse` only removes
behaviour (it can never cause a change that `replace` would not make).

## Strictness

- YAML front end rejects aliases/anchors, merge keys, duplicate keys, and
  non-finite floats.
- TOML front end rejects datetimes and non-finite floats.
- Duplicate resource or handler ids are rejected; a handler id colliding with
  a resource id is an error.
- Two stateful filesystem resources may not manage the same exact path.
