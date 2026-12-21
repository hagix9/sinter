---
title: Bring an existing server under Sinter
description: Read a running server with sinter discover, check, summarize and render its snapshot offline, review the candidate, then plan, apply and audit. Nothing is applied automatically.
---

This tutorial takes a server that was configured by hand and puts it under
Sinter's management. A more detailed version is available in
[Japanese](/ja/tutorials/migrate-existing-server/).

1. `sinter discover` **reads** the server into a candidate recipe and a snapshot.
2. `sinter snapshot verify|explain|render` checks and summarizes the snapshot
   without contacting any host, and can render the candidate again.
3. **You review** the candidate and keep only what should be managed.
4. `validate` and `plan` show that nothing would change on that server.
5. `apply` starts managing it; `audit` watches for drift afterwards.

:::caution[Nothing is applied automatically]
discover uses a read-only connection and never plans or applies. What it
writes is a **candidate**; no server changes until you run `plan` and
`apply` yourself. The candidate can be wrong: read it before use.
:::

## Scope and limits

- One host per `discover` run.
- Taken in: manually installed packages (Debian and Ubuntu only), enabled
  services and timers, local users and groups, and the files you name with
  `--include-path`.
- **On Rocky Linux, RHEL and AlmaLinux no package list is collected** (the
  user-installed RPM query is not measured yet; the `packages` profile is
  reported unsupported). Write the packages yourself. The package and
  configuration association (`package-config`) is not enabled for RPM either.
- **Secrets are not taken in.** Secret-looking files, private keys,
  `/etc/shadow` and the like are listed by path and reason only.
- Encrypted collection (`discover --secrets encrypt`, MIG-E of v1.18.0) is
  **refused on the linux-x86_64 binary up to v1.19.0 on every supported OS**
  and works from v1.20.0 on the measured ones (Rocky Linux 9 / 10, AlmaLinux 9 / 10 and Ubuntu 24.04 / 26.04; from v1.21.1 also Rocky Linux 8 and AlmaLinux 8 as SSH targets). This tutorial does not
  use it; see [Migration and recovery](/en/guides/migration/).
- `--profile unit-config` / `package-config`, `--inventory-candidate` and
  `sinter snapshot` are new in v1.19.0; the `dpkg-query` and `systemctl show`
  answers they rely on are not yet measured on real hosts.

## Prepare

The controller connects to `legacy01.example.com` (address `192.0.2.10`) as
`ops`, with key authentication, the host key already in
`~/.ssh/known_hosts` (Sinter verifies host keys strictly), and passwordless
`sudo` for `--sudo`.

```sh
mkdir -p ~/sinter-legacy01/recipes
chmod 700 ~/sinter-legacy01
cd ~/sinter-legacy01
```

## 1. Read the server

```sh
sinter discover --host 192.0.2.10 -u ops --sudo \
  --profile packages,units,accounts,files,unit-config \
  --include-path /etc/chrony.conf \
  --include-path /etc/logrotate.conf \
  --output legacy01-candidate.yaml \
  --snapshot legacy01.snapshot.json \
  --inventory-candidate legacy01.inventory.yaml
```

`unit-config` adds the unit files and administrator drop-ins (below
`/etc/systemd/system/`) of the services taken in; on Debian and Ubuntu,
`package-config` adds only conffiles changed from their package. Every output
is a new file with mode 0600; an existing file stops the run (exit 2) and is
never overwritten. What was not taken in is printed on stderr as
`sinter: discover: unsupported <kind> <key>: <reason>`, never with content.

## 2. Check and summarize the snapshot offline

```sh
sinter snapshot verify legacy01.snapshot.json
sinter snapshot explain legacy01.snapshot.json
sinter snapshot render legacy01.snapshot.json --output recipes/legacy01-base.yaml
```

`verify` re-checks the file (owner, mode, schema, every resource) and exits 2
with what to fix. `explain` lists packages, units, accounts, files (mode,
owner and size, never content), what was not taken in and why, and warnings.
`render` writes the same candidate as `discover --output`, headed with the
snapshot's SHA-256, as a new file. A snapshot is not signed: keep its SHA-256
elsewhere if you need to detect substitution.

## 3. Review

Delete what should not be managed, check uids, gids and home directories,
add a handler yourself if a changed unit file should restart its service, and
on the Red Hat family add the `package` resources. Then review the inventory
candidate (the host name and only the address and user you gave) and use it:

```sh
cat legacy01.inventory.yaml
cp legacy01.inventory.yaml hosts.yaml
chmod 600 hosts.yaml
```

## 4. Confirm that nothing changes

```sh
sinter validate recipes/legacy01-base.yaml legacy01
sinter plan recipes/legacy01-base.yaml legacy01 --sudo
```

On the server it was read from, an unedited candidate is expected to plan
**no change**.
If plan shows changes, find out why before you apply.

## 5. Apply and audit

```sh
sinter apply recipes/legacy01-base.yaml legacy01 --sudo
sinter audit recipes/legacy01-base.yaml legacy01 --sudo
```

From now on, change the recipe and run `plan` and `apply` instead of editing
the server. Run `audit` regularly to see drift.

## 6. Optional: fewer options

```text
# sinter.yaml
version: 1
inventory: ./hosts.yaml
recipe_paths:
  - ./recipes
defaults:
  user: ops
```

```sh
chmod 600 sinter.yaml
sinter plan legacy01-base.yaml legacy01 --sudo
```

`defaults` takes only `user`, `port`, `no_ssh_config`, `format`, `verbose`
and `strict_vars`; `--sudo` is never a default. An inventory host's own
`user` wins over `defaults`. With more hosts, `@all` selects every inventory
host (leaving the selector out never does). `discover` does not read the
project file.

## See also

- [CLI reference: discover](/en/reference/cli/#discover-since-v1150),
  [snapshot](/en/reference/cli/#snapshot-since-v1190),
  [Project file](/en/reference/cli/#project-file)
- [Migration and recovery](/en/guides/migration/)
- [First recipe](/en/getting-started/first-recipe/)
