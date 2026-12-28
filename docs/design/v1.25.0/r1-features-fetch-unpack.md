# Download with a checksum, and unpacking (v1.25.0 R1, track F)

The Owner approved both features (third in `ansible-convert.md` §5). This is the
design; results and open points are in `r1-f.md`.

## 1. Download: an option of `file`

```yaml
- id: exporter-archive
  type: file
  with:
    path: /opt/dist/node_exporter-1.9.1.linux-amd64.tar.gz
    url: https://github.com/prometheus/node_exporter/releases/download/v1.9.1/node_exporter-1.9.1.linux-amd64.tar.gz
    sha256: "…64 hexadecimal digits…"
    max_bytes: 52428800      # optional, default 100 MiB, at most 8 GiB
    timeout_seconds: 300     # optional, default 300, at most 3600
    owner: root
    group: root
    mode: "0644"
```

`url` is a third way to say where the content of a `file` comes from, beside
`content` and `source`. Owner, mode, `validate`, `on_conflict`, `notify`,
declared backups, parent checks, staging and the atomic rename are those of
`file`. A new type would have repeated all of them.

### 1.1 The target downloads

| | Target (chosen) | Controller |
|---|---|---|
| New dependency | none: `curl` of the OS | an HTTPS client in Sinter; `ureq`/`rustls` are approved for the cloud feature only |
| Large files | written once, where they are needed | through the memory of the controller and SSH, once per host |
| Trust in certificates | store of the managed host, kept by the OS | store of the controller |
| Network | the target must reach the server | the controller must |

A target without a way to the server uses `source` with a file that was fetched
and checked on the controller. That form exists and stays.

### 1.2 The transfer

It is one operation, `fetch`, of the fixed staging script (`src/fsstage.sh`,
DESIGN §20 and §23.5), beside `stage`. It makes the same private directory
beside the destination, and writes into it what `curl` sends through a pipe:

- `curl -q` (no `.curlrc`), an empty environment (no proxy variable, no CA
  variable, no key log), `--noproxy '*'`, `--proto =https --proto-redir =https`,
  TLS 1.2 or later, at most 5 redirects, `--fail`, one attempt.
- Certificates are always verified, against the trust store of the managed host.
  There is no option to turn that off. A private CA is installed there
  (`ca_trust` handler).
- As root, `curl` runs under the random uid and gid the script makes for its
  directory, which no other process has, without groups and without a way to
  gain privileges. It holds a pipe and never the file, so nothing but root can
  change the bytes after they were checked.
- Size: `curl --max-filesize` where the server says a size, and always a reader
  that takes `max_bytes` + 1 bytes and no more.
- Time: `--max-time`, and `timeout` around it.
- Then the script compares SHA-256. Only equal content gets owner, mode and
  attributes and is renamed to its place by the unchanged `publish` step.

Any failure removes the private directory, and the present file stays. The
message holds words of Sinter: the kind of failure, the HTTP status, the digest
received. What `curl` or the server wrote is not shown.

### 1.3 Plan, audit, idempotence

Plan, apply and audit compare the SHA-256 of the present file with `sha256`.
Equal: nothing is downloaded and the server is not contacted. Plan never
downloads; it shows URL, digest and limit, and says when `/usr/bin/curl` is not
there. Audit reports `content` drift.

### 1.4 Refused

- A URL that is not `https`, or has a user name or password, a query (`?`) or a
  fragment (`#`). Signed links and tokens are written in the query, and Sinter
  cannot tell one from a harmless parameter. The URL is visible in the process
  list and in outputs. A URL from a sensitive variable is refused for the same
  reason. A token in the path of a URL cannot be recognised: documented.
- `url` without `sha256`, or together with `content` or `source`.
- A path whose content Sinter judges before it writes (package trust: repository
  files, `apt` sources and settings). Plan could not show what the file weakens.
- MCP and the tunnel. A caller could choose which server the host contacts.

### 1.5 Not included

Proxies, authentication, client certificates, mirrors, retries, resuming, a
checksum file of the publisher. Each can be added without changing the form above.


## 2. Unpacking: an option of `directory`

```yaml
- id: app
  type: directory
  with:
    path: /opt/app-1.4
    archive: /opt/dist/app-1.4.tar.gz
    sha256: "…64 hexadecimal digits…"
    strip_top: true          # optional: without the one top directory
    max_bytes: 1073741824    # optional, default 1 GiB, at most 16 GiB
    max_entries: 100000      # optional, default 100000, at most 1000000
    timeout_seconds: 300     # optional, default 300, at most 3600
```

### 2.1 Only a new directory

A directory cannot be replaced by another in one step with the tools of all
supported hosts, so a replacement would have a moment without either, and a
power cut in it would need a repair. Sinter makes the directory once. If
something is at `path` and it is not exactly this tree, the resource fails and
nothing is touched. Another version is another directory and a `link`, which
`link` replaces in one step. "The existing directory survives any failure" is
then true by construction.

### 2.2 The script

`src/fsunpack.sh`, a second fixed script under DESIGN §20, on the target:

1. The parent must be a directory nobody else can rename entries in.
2. In a private directory there: a copy of the archive, and its SHA-256. What is
   checked is what is unpacked.
3. The unpacked stream is counted first, up to `max_bytes`.
4. `tar -t` with escaped names: number, kinds, bits, names, repeated names.
5. `tar -x` as root under a random uid and gid without groups, capabilities or
   new privileges. A fault in `tar` or the decompressor cannot write to a place
   of root.
6. The result is judged again as files, not as a list: kinds, link counts, bits,
   sizes (sparse files), the same names as in the list, and where every
   symbolic link leads, after `strip_top`. A link is refused when its text goes
   above the top as written, or when it leads out. The directory has a random
   name while it is judged, so no link can name it and lead out only after the
   rename.
7. Owner, modes, record, and one rename to `path`.

Any refusal removes the private directory. A kill or a power cut can leave it;
like `.sinter-stage.*` it is never used or removed by a later run.

### 2.3 What a later run knows

The record `.sinter-unpacked` is inside the tree, so it appears and goes with it.
It holds the SHA-256 of the archive, the settings, and a digest over kind, mode,
owner, group, name, link and content of everything. A run computes the digest
again. The record counts only as a file with one name, mode 0444, of the account
Sinter runs as: the owner of the tree cannot write one that hides a change made
to a tree of root's run. Below a directory of another account Sinter unpacks and
compares as that account (DESIGN §23), after a new walk of the parents: there the
record is that account's, and a forgery by it is not detected. In a shared
directory such a tree needs `owner`. Without a valid record, or when a part cannot be read,
Sinter does not say "no change". Not covered: ACLs, extended attributes, SELinux
labels, times.

### 2.4 Decisions

- Formats: tar, plain, gzip, xz. `zip` has no owner-safe tool on a minimal
  system and other rules for names and links. zstd and bzip2 are not on every
  supported minimal system.
- Hard links are refused, also inside. Release archives rarely have them, and
  they share content in a way the comparison would have to describe.
- Names in messages: none. A name from an archive is untrusted text.
- Places of the OS are refused (`/etc`, `/usr` …). Sinter judges changes of
  package trust, sudo, SSH and systemd files by content; here it knows a digest.
- SELinux labels are those a new file gets in that place.
