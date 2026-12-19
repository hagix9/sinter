# First-party Resource Plugin files

These are the capability catalogs and plugin definitions that the Sinter
project has reviewed and confirmed on real hosts (DESIGN §38). A catalog is
usable only when the release's registry (`FIRST_PARTY_CATALOGS` in
`src/plugin/mod.rs`) lists its id, version and the SHA-256 of its exact
bytes. A test checks that every catalog file here is listed, with the same
digest, and that the registry lists nothing else.

Do not edit these files. Changing one byte changes the digest, and Sinter
then refuses the catalog. A change is a new version with new measurements
and a new registry entry.

| File | SHA-256 |
|---|---|
| `catalogs/firewalld-0.1.0.catalog.toml` | `27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff` |
| `plugins/firewalld-0.1.0.plugin.toml` | `47f33f171d239103cbb97450d17b57c857ce22436620ddf809fdd2be94948544` |
| `catalogs/firewalld-0.2.0.catalog.toml` | `d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641` |
| `plugins/firewalld-0.2.0.plugin.toml` | `e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a` |
| `catalogs/firewalld-0.3.0.catalog.toml` | `1ef3c8a18d99ef7f1bf8899f18d243095a03ab52868a43d45aa8e1d1d874989d` |
| `plugins/firewalld-0.3.0.plugin.toml` | `df3a558edef094e7d4ca8200cc6f7d1b03d392e81b06bde12a1324f8c74ff215` |
| `catalogs/nginx-0.1.0.catalog.toml` | `88be279f36b8c29a536f13a21b9fcb531606292f6725e4671be9c5095854be2b` |
| `plugins/nginx-0.1.0.plugin.toml` | `6e7ad077b42f2e364fa183dd8ea4608501d1fc8116d82e98d9ab0897294190ee` |
| `catalogs/nginx-0.1.1.catalog.toml` | `d617ef18021b364a1dc61b8f88cd788aa3c53f459737314a2209b74c52e8cc51` |
| `plugins/nginx-0.1.1.plugin.toml` | `c41f4d3d63aa8d3d1c038daa92bb13888556a7404f79363097c95edb7e2fa429` |
| `catalogs/apache-0.2.0.catalog.toml` | `c2276edc02df87b2cdcd101acfc2a3ff8a9775cc7cd7a84ebde063c92e0a5b96` |
| `plugins/apache-0.2.0.plugin.toml` | `661a1c7fa81bd50010b570c86bbc81f3d2ba830240bb45e15a170a52ee27c2b9` |

The registry has six entries: firewalld 0.1.0, 0.2.0 and 0.3.0 (plugin
file format 1), and, from v1.18.0, nginx 0.1.0 and apache 0.2.0 (plugin file
format 2), and, from v1.20.0, nginx 0.1.1 (0.1.0 with Rocky Linux 10 x86_64 in
its OS profile; the operations and types are the same). The firewalld versions can be pinned in the same trust file; a
recipe enables one of them (each plugin id at most once per run). firewalld
0.1.0 is available from Sinter v1.9.0 (published 2026-11-04), firewalld 0.2.0
from v1.12.0 (published 2026-11-12) and firewalld 0.3.0 from v1.15.0.
These files are kept in the source repository. Their exact bytes are also
embedded in the `sinter` executable, which `sinter plugin list` and
`sinter plugin verify` compare with a plugin root; they are not separate
files in the release archive. Embedding trusts or enables nothing.

## nginx 0.1.0 and apache 0.2.0 (plugin file format 2)

From v1.18.0. The OS profiles under `profiles/` are compiled into Sinter and
are not copied into a plugin root. Both plugins have a validator operation
(class `validator`), which only the controller owner can attest in
`trust.toml` (`attested_validator`); `sinter plugin install` therefore refuses
them, and they are set up by hand. Setup, recipes, supported systems and
limits: the Nginx and Apache plugin guides of the documentation
(`docs-site/src/content/docs/en/guides/nginx-plugin.md`,
`docs-site/src/content/docs/en/guides/apache-plugin.md`), and
`sinter plugin describe nginx@0.1.0` / `apache@0.2.0`. Plugin types are
refused through MCP and the tunnel, also for read-only plan and audit.

No other plugin is registered. Plugins for Samba, MariaDB, Squid or Caddy and
the generic `config.directive` editor are designed or proposed only and are
not part of v1.18.0.

## firewalld 0.2.0

Four resource types, each with a runtime and a permanent facet:

| Type | Fields | States |
|---|---|---|
| `firewalld.service` | `zone`, `service` | `present`, `absent` |
| `firewalld.port` | `zone`, `port` (one port: `80/tcp`) | `present`, `absent` |
| `firewalld.port_range` | `zone`, `port` (`8000-8099/udp`, or one port) | `present` only |
| `firewalld.protocol` | `zone`, `protocol` (`gre`, `icmp`, `ipv6-icmp`, ...) | `present`, `absent` |

`firewalld.service` with `state: present` behaves exactly as in firewalld
0.1.0, whose seven operations are carried over unchanged. `state: absent`
removes only the named service (or port, or protocol) from the named zone;
nothing else is touched, and nothing is reloaded.

`port` is checked by the Core operand class `port_spec`: a port 1–65535 or a
range LOW-HIGH with LOW < HIGH, in canonical decimal, then `/` and one of
`tcp`, `udp`, `sctp`, `dccp`. `firewalld.port` uses the field kind
`port_single`, which refuses a range.

### Ranges are present only

A range has no `absent`. Measured on real hosts, firewalld answers a query
for a range that is only partly allowed with "no", and removing such a range
succeeds without removing anything. `absent` for a range could therefore
report compliance while ports of the range stay open. To close ports, use
`firewalld.port` with `state: absent` for each port: firewalld splits a range
when one port inside it is removed, and the query for that port then answers
"no". firewalld merges overlapping ranges (not adjacent ones); a query for a
port inside an allowed range answers "yes".

### Refused combinations (SSH protection and its limits)

The plugin refuses, before anything runs:

- `firewalld.service` with `service: ssh` and `state: absent`
- `firewalld.port` with `port: 22/tcp` and `state: absent`

These would most likely cut the SSH connection Sinter itself uses. They are
exact matches and do not cover every way to lose access: an SSH server on
another port, the ssh service in another zone, a rich rule, a source or an
interface binding. Check what the target's management connection depends on
before removing anything.

### Operations

All through `/usr/bin/firewall-cmd`, and all need root (run Sinter as root on
the target or with `--sudo`).

| Operation | Class | Exit codes (anything else is an error) |
|---|---|---|
| `state`, `zone_defined`, `service_defined`, `query_service_runtime`, `query_service_permanent`, `add_service_runtime`, `add_service_permanent` | as in 0.1.0 | as in 0.1.0 |
| `remove_service_runtime`, `remove_service_permanent` | mutate | 0 ok |
| `query_port_runtime`, `query_port_permanent` | observe | 0 present, 1 absent |
| `add_port_runtime`, `add_port_permanent`, `remove_port_runtime`, `remove_port_permanent` | mutate | 0 ok |
| `query_protocol_runtime`, `query_protocol_permanent` | observe | 0 present, 1 absent |
| `add_protocol_runtime`, `add_protocol_permanent`, `remove_protocol_runtime`, `remove_protocol_permanent` | mutate | 0 ok |

A query answers 0 for yes and 1 for no; a change answers 0, including adding
an entry that is there and removing one that is not (both a warning). The
errors measured were 102 (invalid port), 103 (invalid protocol), 112 (unknown
zone), 101 (unknown service, runtime), 252 (not running) and 253 (not root).
They are not listed, so Sinter treats them as errors: an observation fails
before any change, and a change is reported as a failure that may have
changed something, never as success. firewalld accepts `0/tcp` and
`90-80/tcp`; Sinter refuses both. A permanent query of an unknown protocol
answers 1, but the runtime query answers 103, so the runtime facet stops such
a resource.

### Confirmed on real hosts (2026-11-09)

| OS | firewalld |
|---|---|
| Rocky Linux 9.8 | 1.3.4 |
| Rocky Linux 10.2 | 2.4.3 |
| Ubuntu 24.04.5 | 2.1.1 |

On each of them, in a test zone with no interface and no source:

- The 14 new operations were measured directly with `firewall-cmd` (158
  steps), with identical exit codes on all three. The observe operations left
  the other zones, `/etc/firewalld`, the nftables ruleset and the test zone
  unchanged (40 of 40).
- Through Sinter, with these plugin bytes: plan, apply, a second apply (no
  change) and audit for services, single ports, port ranges and protocols;
  runtime/permanent drift in both directions; removal; a port inside a range;
  the refused combinations and invalid input (refused before any command, the
  firewall state unchanged); a range with `absent` refused for both port
  types; an unknown zone or protocol and a stopped daemon never reported as
  success; firewalld 0.1.0 through the same build (37 of 37 checks passed on
  each OS).

### Not confirmed

- Other OS or firewalld versions. Sinter does not check the version.
- Sinter's own timeout on a real host (a mutation whose outcome is unknown).
- The release acceptance on its eight target labels.

### Not covered

Rich rules, sources, interfaces, masquerade, forward ports, zones, ipsets,
policies, ICMP blocks, helpers, the direct interface, lockdown and panic mode.

## firewalld 0.1.0

The resource type `firewalld.service` makes a service present in a zone,
separately in the runtime and the permanent configuration. It has seven
operations, all through `/usr/bin/firewall-cmd`:

| Operation | Class | Exit codes (anything else is an error) |
|---|---|---|
| `state` | observe | 0 running, 252 not running |
| `zone_defined` | observe | 0 defined, 112 undefined |
| `service_defined` | observe | 0 defined, 101 undefined |
| `query_service_runtime` | observe | 0 present, 1 absent |
| `query_service_permanent` | observe | 0 present, 1 absent |
| `add_service_runtime` | mutate | 0 ok |
| `add_service_permanent` | mutate | 0 ok |

It cannot reload, remove a service, or change a zone or an interface. The
plugin checks that the daemon runs, the zone exists and the service exists
before it observes anything. The service check is required: on a real host,
a permanent query of a service that does not exist answers 1 ("absent").

The operations need root. Run Sinter as root on the target or with `--sudo`.
As another user, `firewall-cmd` exits 253, which is an error.

### Confirmed on real hosts (2026-11-01)

| OS | firewalld |
|---|---|
| Rocky Linux 9.8 | 1.3.4 |
| Rocky Linux 10.2 | 2.4.3 |
| Ubuntu 24.04 | 2.1.1 |

On each of them:

- The exit codes above were measured directly with `firewall-cmd`. The
  observe operations left the runtime and permanent configuration and the
  nftables ruleset unchanged.
- Through Sinter: plan and audit made no change; apply observed again and
  reached the wanted state; a second apply changed nothing; a difference
  between runtime and permanent showed as drift; a stopped daemon, an unknown
  zone or service, and an unlisted exit code were never reported as success.
- With the daemon stopped by a signal during a mutation, `firewall-cmd`
  itself gave up (exit 254). Sinter reported a failure that may have changed
  something, did not retry, and stopped the run.
- The plugin root checks (owner, mode, symbolic links, POSIX ACLs) refused
  every unsafe root.

### Not confirmed

- Other OS or firewalld versions. Sinter does not check the version.
- Sinter's own timeout on a real host (a mutation whose outcome is unknown,
  reported as indeterminate). It is covered by tests only.
- The release acceptance on its other five target labels.
- POSIX ACLs on a macOS controller (they are not detected there).

## Using it

With a Sinter that has `sinter plugin install` (v1.12.0 and later; see
"Installing and removing" below), install the version you use.
Otherwise, copy its files into a plugin root on the controller and pin them in
the root's `trust.toml` (DESIGN §38.5). The root and
everything in it must be owned by you or by root and not writable by others,
and so must every directory above it.

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/firewalld-0.2.0.catalog.toml
  plugins/firewalld-0.2.0.plugin.toml
```

```toml
format = 1

[[catalog]]
id = "firewalld"
version = "0.2.0"
sha256 = "d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641"
attested_observe = ["state", "zone_defined", "service_defined", "query_service_runtime", "query_service_permanent", "query_port_runtime", "query_port_permanent", "query_protocol_runtime", "query_protocol_permanent"]
allowed_mutate = ["add_service_runtime", "add_service_permanent", "remove_service_runtime", "remove_service_permanent", "add_port_runtime", "add_port_permanent", "remove_port_runtime", "remove_port_permanent", "add_protocol_runtime", "add_protocol_permanent", "remove_protocol_runtime", "remove_protocol_permanent"]

[[plugin]]
id = "firewalld"
version = "0.2.0"
sha256 = "e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a"
```

For firewalld 0.1.0, pin `27741bcc…` (catalog) and `47f33f17…` (plugin) with
the five observe and two mutate operations of its table. Every observe
operation a resource type uses must be attested, or the plugin fails to load
as a whole. Mutate operations are separate (from Sinter v1.12.0; Sinter
v1.9.0 to v1.11.0 refuse the whole plugin instead): leave out the ones
you do not want run, for example the removal operations, or all of them for
audit only. The plugin still loads, `audit` works, and `plan` and `apply`
refuse, before contacting any host, every run with a resource that could need
an operation that is not allowed (a computed `state` counts as every value).
Allowing some operations never allows the others.

A recipe enables the plugin explicitly:

```yaml
version: 1
plugins:
  - { id: firewalld, version: 0.2.0 }
resources:
  - id: allow_https
    type: firewalld.service
    with: { zone: public, service: https, state: present }
  - id: close_8080
    type: firewalld.port
    with: { zone: public, port: 8080/tcp, state: absent }
  - id: app_ports
    type: firewalld.port_range
    with: { zone: public, port: 8000-8099/tcp, state: present }
  - id: allow_gre
    type: firewalld.protocol
    with: { zone: public, protocol: gre, state: present }
```

## Checking a plugin root

`sinter plugin list` and `sinter plugin verify` are available from Sinter
v1.12.0; Sinter v1.9.0 to v1.11.0 do not have them.

Both commands only read: they change no file, read no recipe and contact no
host. `--plugin-root` and the default root are as for `plan`.

```text
sinter plugin list            # embedded plugins and what the root holds
sinter plugin verify          # every plugin the trust file pins
sinter plugin verify firewalld@0.2.0 --json
```

`list` shows, per plugin, whether this Sinter carries it, whether it is
installed (pinned in the trust file, file present), a status (`available`,
`installed`, `trust-incomplete`, `missing-file`, `digest-mismatch`,
`not-trusted`, `refused`, `unsupported-by-this-sinter`) and how many observe
and mutate operations the trust file enables. `verify` checks the root's
protection, the trust file, each file against its pin, the first-party
registry and the embedded file, and loads the plugin with the loader; it
lists the observe operations the plugin uses that the trust file does not
attest (`required_not_enabled`; while any is listed the loader refuses the
whole plugin) and the mutate operations it uses that the trust file does not
allow (`mutate_not_allowed`; the plugin loads, plan and apply refuse the
resources that could need them). Exit 0 when at least one
plugin was verified and everything passes, otherwise 2: nothing to verify (no
plugin root, an absent root, no `trust.toml`, nothing pinned) is exit 2, with
the reason in `nothing_verified` and on standard error. `list` with nothing
installed is exit 0. With `--json` stdout is one JSON document and messages
go to standard error. Neither command installs or trusts anything.

## Installing and removing

`sinter plugin install` and `sinter plugin remove` are available from Sinter
v1.12.0; Sinter v1.9.0 to v1.11.0 do not have them (DESIGN §38.16).

```text
sinter plugin install firewalld@0.2.0 --dry-run              # show the plan
sinter plugin install firewalld@0.2.0                        # audit only
sinter plugin install firewalld@0.2.0 --allow-mutate-for firewalld.service
sinter plugin remove firewalld@0.2.0
```

install writes this Sinter's embedded files (never another file, never over
an existing one) and appends the trust entries to `trust.toml` (existing lines
are not changed). It shows every observe operation of the catalog and the
residual risk above; confirming (typing `yes`, or `--yes` without a terminal)
attests that they are read-only. `--yes` never allows a mutate operation:
only `--allow-mutate OP` and `--allow-mutate-for TYPE` do, and without them
the plugin is for audit only. remove rewrites `trust.toml` without the
plugin's entries (the previous file is kept as `trust.toml.prev`; comments are
not kept) and removes its files only when they are exactly the first-party
bytes; a catalog another plugin uses is kept. Neither command enables a
plugin: a recipe does. Exit 0 done or nothing to do (or `--dry-run`), 2
refused with nothing changed, 5 a failure after a change began.

Sinter cannot prove that an observe operation is read-only on the host; the
classification above rests on the measurements listed here (DESIGN §38.13).
Catalogs from anyone else are not supported.

## firewalld 0.3.0

Registered for v1.15.0 after the real-host measurement of 2026-11-20 (v1.15.0
P7-R1); the bytes are those of the reviewed candidate (DESIGN §38.4, §44.3).
The catalog's header comment, written before the measurement, still says
that the exit codes are not measured: it is part of the attested bytes and
is not edited; this section records the measurement.
It keeps every operation and type of 0.2.0 and adds `firewalld.interface`
(`zone`, `interface` of kind `ifname`, runtime and permanent), `firewalld.source`
(`zone`, `source` of kind `cidr`, runtime and permanent), `firewalld.zone`
(permanent only; the predefined zones cannot be deleted) and the handler
operation `reload` for a `plugin` handler (never `--complete-reload`). Every
change is judged by the connection-risk control (DESIGN §43, §44.6) before it
runs: interface and source changes and zone deletion need an approval.

### Confirmed on real hosts (2026-11-20)

| OS | firewalld |
|---|---|
| Rocky Linux 9.8 | 1.3.4 |
| Rocky Linux 10.2 | 2.4.3 |
| Ubuntu 24.04 | 2.1.1 |
| Ubuntu 26.04 | 2.3.1 |

On each of them, in disposable zones with a dummy interface and
documentation networks: every exit status the catalog lists (queries 0 yes,
1 no; changes 0; an unknown zone 112; an unknown service 101; not root 253);
`--change-interface` on an unbound and a bound interface; sources at runtime
and permanent; a permanent zone exists at runtime only after a reload, and
deleting it leaves `<zone>.xml.old`; a reload makes the runtime
configuration the permanent one. The exit statuses the catalog does not list
(26 for creating an existing zone, 17 for removing an unbound interface, 30
for removing a missing source) are errors. Through Sinter with these bytes,
the release acceptance checks `fw03-zone`, `fw03-interface`, `fw03-source`,
`risk-approved-apply` and `fw03-no-residue` passed on all four. In the
P7-R3 re-measurement of 2026-11-21 (the same four images and versions), with
the measured-configuration reload rule of DESIGN §44.7 (R-2), `fw03-reload`
passed on all four too, Rocky Linux 10.2 included.

### Not confirmed

- Other OS or firewalld versions; RHEL and AlmaLinux are tested by the release
  acceptance. The connection-risk control judges the zone priority and a
  reload on a declared loopback path only for the four versions above
  (DESIGN §44.7). Further disabled permanent policies are accepted for that
  reload only on firewalld 2.4.3, where they were measured; on any other
  version, or with an enabled policy, the reload is refused as unknown.
- With a management interface that NetworkManager manages (the Rocky Linux
  images), every change with a permanent facet on a real management path is
  refused as unknown: the permanent zone may be held by NetworkManager, which
  Sinter does not read in v1.15.0 (known limit, DESIGN §44.7).
