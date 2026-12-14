# v1.19.0 design: daily CLI usability, batch 1 (stream B1)

Status: **IMPLEMENTED on the development branch, not released, not
independently audited.** 2026-12-14. Owner requests: preserved request
`tunnel-usability-and-operations.md` §3, §3.1, §3.2, §3.3 (§3.4 YAML anchors
is not in this batch). Register entries: V19-UX-03 (`@all`), V19-UX-05 part
(confirmation value), V19-UX-02 (typed defaults), V19-UX-16 part (next-step
hints). Behaviour not named here is unchanged; DESIGN §39 and §40 stay
authoritative for everything else and need the additions of §6 when this is
integrated.

## 1. `@all` and several selector arguments (V19-UX-03)

Grammar (adds to DESIGN §39.2). A selector item that is exactly `@all` names
every host of the inventory the run uses. Nothing else ever means it:

| written | meaning |
|---|---|
| `@all` | every inventory host |
| `all`, `host:all` | the host called `all` (an error if there is none; for `all` the message says "write @all") |
| `group:all` | the group called `all` (an error if there is none) |
| `@ALL`, `@All` | a group of that name (names compare exactly) |
| `@all*`, `@*`, `*` | refused (no patterns) |
| no selector, an empty selector, `,` | unchanged: no "all", as before |

`@all` keeps every other rule of a selector:

- a recipe with `targets`: `@all` narrows to what `targets` select, and never
  widens (it is `--limit` of every host);
- one plain recipe without `targets`: the selector names the hosts, so `@all`
  runs on every inventory host. This is the one new authority, and it needs
  the literal `@all` on the command line;
- a recipe of a bundle without `targets`: still exit 2;
- `@all` with `--host` or `--limit`: exit 2, as any selector;
- the inventory is found as for any selector (`--inventory`, project
  `inventory`, environment binding, detection); environment binding, plan and
  apply binding, approvals and the `allow_implicit_apply` rule are untouched.
  An `apply` with `@all` on its command line names its hosts, as any
  selector does.

Collision with a user group named `all`: `@all` is refused (exit 2,
"ambiguous") whenever the inventory defines a group `all`, because it could mean
that group or every host. `group:all` still names the group, so such an
inventory keeps working; renaming the group makes `@all` available. Loading an
inventory with a group `all` is not refused (compatibility).

`default_target: "@all"` in a project file is refused (exit 2): every host is
selected only by a command line that says so. `group:all` stays valid there.

Several arguments. The space-separated form the Owner asked for
(`sinter plan site.yaml @web @db web01`) already existed (DESIGN §39.2: "one
or more arguments, each a comma-separated list"); it is now documented in the
help with that example and tested together with `@all`. The rule that keeps it
apart from recipe paths: the first positional argument is always the recipe;
every further argument is a selector item list. A selector item can never be a
path (`/` is not a name character), and an item that looks like a recipe file
(`other.yaml`) that is not an inventory host gets the hint "only the first
argument is a recipe, every further argument is a selector (run several recipes
as a bundle)". Several recipes on one command line are not introduced.

Union and order are unchanged: deduplicated by inventory host name, executed in
the inventory's order. Distinct inventory entries that resolve to one address
stay an error (existing check), never silently merged.

## 2. Confirmation value of an approval digest (V19-UX-05, part)

Where a human approves on a terminal, the full digest is shown and the value to
type is shown on its own labelled line:

```
content digest: 0123456789abcdef…(64 hex digits)
confirmation value: 0123456789abcdef (the first 16 hex digits of the content digest shown in full above)
type the confirmation value (the first 16 hex digits of the content digest) to approve:
```

- `sinter approve <request>` (local, DESIGN §43.4): `content digest` (as
  before) and the new `confirmation value` line.
- `sinter approve --sign` and `--cosign` (tunnel, ADR 0005): the rendering
  (unchanged, ending in `approval digest: …`) then the `confirmation value`
  line; `--show` prints it too, before "(shown only; nothing was signed)".

Unchanged: the comparison (exactly the first 16 hex digits, surrounding
whitespace ignored), the terminal requirement, the signature, the approval
body, the rendering text from `operate::approve`, JSON and machine-readable
output, and every stored or signed byte. Showing the value confirms nothing;
the approver still types it. A digest shorter than 16 characters now fails the
comparison instead of panicking. The lines are plain words without colour, so
`NO_COLOR` and non-terminal behaviour are unchanged.

`plan --approval-request` does not show a digest (it prints the request path)
and is unchanged.

## 3. Typed project defaults (V19-UX-02)

A project file (DESIGN §40.1) may have a `defaults` map:

```yaml
version: 1
inventory: inventory.yaml
defaults:
  user: deploy          # string: an SSH login name ([A-Za-z0-9_][A-Za-z0-9._-]{0,63})
  port: 2222            # integer 1..65535
  no_ssh_config: true   # boolean
  format: json          # text | json
  verbose: true         # boolean
  strict_vars: true     # boolean; the same as the top-level strict_vars
```

TOML: a `[defaults]` table with the same keys and types.

Closed set (reviewed allowlist): connection (`user`, `port`, `no_ssh_config`),
display (`format`, `verbose`) and the variables check `strict_vars` (it only
makes a run stricter). There are no command-specific defaults in this batch;
the keys apply to `validate`, `plan`, `apply`, `audit` and `vars explain`
where the option exists (`mcp`, `secrets`, `discover` and the other commands
never read a project file, as before).

Refused, each with its own message naming the key and what to do instead
(Owner OD-24 recommendation): `sudo`, `yes`, `approval`, `approvals`,
`approval_request`, `identity`, `identity_files`, `known_hosts`, `host`,
`inventory` (use the top-level field), `limit`, `selector` (use
`default_target`), `env`/`environment` (there is no default environment),
`var`, `vars_file`, `expect_vars_digest`, `config`, `no_config`,
`skip_recipe`, `skip_resource`, `plugin_root`, `management_path`,
`audit_policy`. The hyphenated spelling of a refused key is refused the same
way. Any other key is "unknown key K; allowed: …" (with "write no_ssh_config"
for a hyphenated allowed key). A key that is not a plain lower-case name is
not echoed. A wrong type or value names the key (`defaults.port must be an
integer from 1 to 65535`). `strict_vars` set both at the top level and in
`defaults` is refused ("keep one"). All of these are exit 2 before anything is
read or contacted, in every phase; `--no-config` ignores the file and its
defaults.

Precedence, strongest first:

1. an option on the command line (`-u`, `-p`, `--no-ssh-config`,
   `--format` — also `--format text` —, `--verbose`, `--strict-vars`);
2. for `user` and `port` only: the inventory host's own `user` / `port`;
3. `defaults` of the project file;
4. the OpenSSH client configuration (`ssh -G`), unless `no_ssh_config`;
5. built-in defaults.

Step 2 follows Ansible, where an inventory variable beats `ansible.cfg`: a
project-wide default never overrides what an inventory says about one host.
Booleans can only be switched on by a default: there is no negated flag
(`--ssh-config`, `--no-verbose`, `--no-strict-vars`) in this batch, so a run
that needs the built-in value uses `--no-config` (or the key is removed). This
matches the existing top-level `strict_vars`. `--format` is detected as
explicit from clap's value source, so `--format text` overrides a `json`
default.

Provenance. The defaults a run took (not the ones the command line overrode)
are shown with the other resolved settings before anything runs:

```
config: /work/sinter.yaml (auto-detected)
recipe: site.yaml (as given)
defaults: user=deploy, port=2222 (defaults of the project file; an option on the command line wins, and an inventory host's own user and port)
```

With JSON this line goes to stderr, and the `resolved` object gains
`"defaults": {"user": "deploy", "port": "2222"}` (string values) only when a
default is in effect, so every other document is unchanged. No value of the
closed set is secret; nothing is redacted.

Trust: `defaults` is part of the project file and so held to the existing
project-file trust rules (DESIGN §40.1: detected file ownership/mode, 1 MiB,
`--config` taken at its word). It adds no file, path, discovery, executable or
shell expansion. It cannot select hosts, an environment or a recipe, cannot
widen `targets`, grant privilege, approve, or name key or host-key material.

## 4. Next-step hints (V19-UX-16, part)

Text only; no selection, exit code or JSON changes:

- `all` that is not a host: "to select every inventory host write @all";
- an unknown host or group close to a defined one (edit distance 1 for names of
  up to 4 characters, else 2; at most three): "did you mean web01?",
  "did you mean @db or @web?";
- a selector item that looks like a recipe file, or contains `/`: "only the
  first argument is a recipe, every further argument is a selector";
- the selector syntax error lists `@all`;
- "recipe X declares no targets" with `--inventory` adds "For a single recipe,
  name the hosts after it instead: a host, @group, or @all for every host".

## 5. Not done in this batch

- Shell completion: needs `clap_complete` (a new crate); not added.
- Raw `args:` lists (§3.1 alternative) and command-specific defaults.
- Negated boolean flags (see §3).
- YAML anchors (§3.4).
- `@all` for `--limit` (it narrows already by omission) and for `discover`
  (exactly one host).

## 6. DESIGN.md additions needed at integration

- §39.2: `@all` grammar and meaning (§1 above), group-`all` collision, the
  first-argument rule; the "no implicit all" sentence becomes "no implicit
  all; only the literal `@all`".
- §40.1: the `defaults` field, keys, refusals, precedence, provenance (§3).
- §40.4: `default_target` may not contain `@all`.
- §43.4 / ADR 0005 §4.2 (text only): the confirmation value line.

## 7. Verification

macOS ARM64 native only (local unit and CLI integration tests with fake `ssh`
and closed loopback ports). Linux NOT VERIFIED in this batch (no Linux-specific
code changed). Independent audit: NOT DONE.
