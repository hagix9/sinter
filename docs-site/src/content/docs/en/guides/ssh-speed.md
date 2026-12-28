---
title: Faster SSH runs (optional)
description: On RHEL-family targets the start files of the login shell can take most of the time of each command. How an administrator can skip them for commands, what it changes, and how to undo it.
---

This setting is **optional**. Sinter works without it, and **Sinter never makes
it for you**: it changes no account and no start file to become faster. Decide
it yourself, per account.

## Why it helps

Sinter has no agent. It runs many short commands on the target, each in its own
session on one SSH connection. The SSH server starts every one of them through the login
shell of the account, and no SSH client can switch that off.

When that shell is bash, it reads `~/.bashrc` for each of these commands. On
Rocky Linux that file leads to `/etc/bashrc` and to the files in
`/etc/profile.d/`, which start further processes every time (about 25 on
Rocky Linux 9). The
`~/.bashrc` that Ubuntu gives a new account stops at its top when the shell is not
interactive, so Ubuntu does not have this cost.

Measured on one virtual machine for each version, with development builds of
v1.25.0, without and with the line that this page describes. The two were
measured at different times, with other machines on the same host, so compare the columns, not the versions:

| | Rocky Linux 9: as delivered | with the line | Rocky Linux 10: as delivered | with the line |
|---|---|---|---|---|
| One SSH session, `sudo -n true` (median of 60) | 50.3 ms | 15.1 ms | 25.4 ms | 12.8 ms |
| First `apply`, 20 new files and one handler (median of 3) | 45.6 s | 11.6 s | 22.5 s | 10.0 s |
| Second `apply`, nothing to change (median of 3) | 2.8 s | 0.8 s | 1.4 s | 0.7 s |

On Ubuntu 24.04 one such session took about 11 ms with its `~/.bashrc` and also
without it, so there is nothing to gain. RHEL and AlmaLinux were not
measured. Times on your hosts differ, and steps that take long by themselves,
such as package installation, do not get faster: measure before and after, as
shown below.

## Before you start

- Prefer an account that only Sinter uses. The setting applies to **every**
  command that comes over SSH for that account, also to `scp`, `rsync`, `git`
  and scripts of other tools.
- What `/etc/bashrc`, `/etc/profile.d/` and the rest of `~/.bashrc` set is then
  missing for such commands: variables, a longer `PATH`, proxy settings, the
  `umask`. Interactive logins do not change.
- Sinter calls programs by absolute path and gives them their own environment,
  so its commands do not need those variables.
- The `umask` can differ. It stayed `0022` in the measurement above, but your
  start files may set another one. A new file for which the recipe declares no `mode`
  can then get other permissions in a run without `--sudo`. Declare `mode`.
- If a security rule of your organization requires something from
  `/etc/profile.d/` for every session, do not use this setting.
- It has no effect when the login shell is not bash.

## Set it up

Do this on the target, logged in as the account that Sinter connects with. Keep
that session open until the check below has passed.

1. Look at the present value, for the comparison later:

   ```bash
   umask
   ```

2. Keep a copy of the file:

   ```bash
   cp -p ~/.bashrc ~/.bashrc.before-sinter
   ```

3. Open `~/.bashrc` in an editor and make this the **first** line:

   ```bash
   case $- in *i*) ;; *) return ;; esac
   ```

   The rest of the file stays as it is. An interactive shell reads all of it as
   before; a command over SSH stops here.

## Check it

From the controller, with your own account and host name:

```bash
ssh deploy@web01.example.com 'umask; echo ok'
```

It must print a umask and `ok`, and nothing else. Then compare the time before
and after:

```bash
time ssh deploy@web01.example.com true
```

This includes the time to connect, which does not change. For a fair
comparison run it several times, or compare `sinter plan` of the same recipe.
At last, log in once in a new window and check that your interactive shell is as
before.

## Undo it

Remove the line again. If nothing else in the file has changed since, you can
put the copy back instead:

```bash
cp -p ~/.bashrc.before-sinter ~/.bashrc
```

It counts from the next SSH command on. Nothing has to be restarted.

## Related

- [Rocky Linux](/en/guides/rocky-linux/), [RHEL](/en/guides/rhel/), [AlmaLinux](/en/guides/almalinux/)
- [CLI reference](/en/reference/cli/)
