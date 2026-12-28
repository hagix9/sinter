# R1 track F: download with a checksum, and unpacking

Design: `r1-features-fetch-unpack.md`. Both are on the branch and not released.

## State

| Feature | Form | State |
|---|---|---|
| Download | `file` with `url`, `sha256`, `max_bytes`, `timeout_seconds` | done |
| Unpacking | `directory` with `archive`, `sha256`, `strip_top`, `max_bytes`, `max_entries`, `timeout_seconds` | done |

New code: `src/fetch.rs`, the operation `fetch` in `src/fsstage.sh`,
`src/unpack.rs`, `src/fsunpack.sh`. No new crate and no new resource type.

## Decisions made here

1. The managed host downloads, with its own `curl` and certificate store. The
   reasons are in the design, 1.1.
2. `curl` and `tar` run as root's child under a random uid and gid, without
   groups, capabilities or a way to new privileges. The bytes are checked after
   they left that process.
3. No proxy, no authentication, no query in a URL.
4. An archive makes a new directory only. Nothing is replaced.
5. Hard links in an archive are refused, also harmless ones.
6. Refused over MCP and the tunnel.

## For the Owner

- `src/fsunpack.sh` is one more fixed script under the exception of DESIGN §20,
  and `src/fsstage.sh` has one more operation. Both are pinned by SHA-256 and
  take values only as arguments. The rule itself did not change.
- A host that reaches the Internet only through a proxy cannot use `url`. Proxy
  support would need a decision on where the proxy and its credentials are
  declared.

## Corrections after the review

- **M-1.** Below a directory of another account, the first run unpacked as that
  account and every later run compared as root, so the record never counted. The
  comparison (plan, apply and audit) now walks the parents again and runs as the
  same account, with the same default owner. The rule for the owner of the record
  did not change.
- **Found with it.** In such a directory inside a shared one (`/tmp/box`), a missing
  `owner` was not refused as for other resources (FS-3 C-1): the default owner was
  passed on as if the recipe had named it. It is refused now, also for a directory
  that is already there.
- **L-1.** A link such as `../new/x` passed the check in the private directory and
  led out after the rename. Two measures: a link whose text goes above the top as
  written is refused, and the directory has a random name while it is judged. The
  second one is needed for a link that goes up through another link
  (`a/b/up/../new/x`), which the text alone does not show.

## Results on Linux

Real Linux VMs, the real `curl` and `tar` of each system, and a test HTTPS server
inside the VM (not a server on the Internet). All rows are for the binary of commit
`2fbef21c`. The SSH rows ran from one VM to the other with `--sudo`, in both
directions; the system named is the controlling one. The managed host downloaded and
unpacked. Script tests run once as a user and once as root.

| System | Download | Unpacking | Over SSH | Script tests |
|---|---|---|---|---|
| Rocky Linux 9 | 41 of 41 | 45 of 45 | 12 of 12, to Ubuntu 26.04 | 62 of 62 |
| Rocky Linux 10 | 41 of 41 | 45 of 45 | 12 of 12, to Ubuntu 24.04 | 62 of 62 |
| Ubuntu 24.04 | 40 of 40 | 45 of 45 | 12 of 12, to Rocky 10 | 62 of 62 |
| Ubuntu 26.04 | 40 of 40 | 45 of 45 | 12 of 12, to Rocky 9 | 62 of 62 |

SELinux was enforcing on both Rocky systems; its row runs only there. The rows hold
M-1 and L-1 as real cases, and that the binary before the corrections fails them.

In `f-fix1` the unpacking check stopped after 14 rows on both systems: the test script
had not made the earlier binary executable. `f-fix3` ran the whole check again. The
earlier jobs `f-up1` to `f-up3` tested the state before the corrections. The first of
them failed in 5 rows on Ubuntu 26.04: three because the check made its directory with
mode 0775, one because the test server did not end TLS, and one because the message
for a lost connection was unclear, which the product now names.

## NOT VERIFIED

- The whole test suite was not run by this track.
- A server on the Internet: every download came from a server in the same VM with
  a test CA in the trust store of the system. HTTP/2, IPv6 and slow or lossy
  networks were not tried.
- Red Hat Enterprise Linux, AlmaLinux, EL 8 and aarch64.
- Archives near the limits (8 GiB, 16 GiB, 1000000 entries).
- A power cut during unpacking. A kill of the processes was tried.
- The documentation site was not built.

## Hand-over

- `sinter convert ansible` still reports `get_url` and `unarchive` as "Sinter has
  no resource for this" (`src/convert/ansible.rs`), and `release/ansible-cases.json`
  counts such cases as gaps. `get_url` with `checksum: sha256:…` and an `https` URL
  maps to `file` with `url`. `unarchive` has no checksum and unpacks over an existing
  directory, so it needs a hint and not a conversion. Not changed here: another
  track works on the conversion.
- The acceptance kit has no check for `url` or `archive`. Both are mapped to the
  area `file-safety`.
- Not included: proxies, `zip`, zstd, bzip2, hard links, resuming, retries.
