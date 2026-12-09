# Guest commands of the MIG and LOW-3 real-host steps (Owner #66 MEDIUM-02)

Inventory of the external commands the step scripts run in the guest
(`mig/vm/*.sh`, `checks/low3/guest/*`), from a scan of the scripts at the
commit that adds this file. `vm-setup.sh` checks the **required** set
(`SNMIGE_REQ_CMDS`, `mig/vm/lib.sh`) before it creates anything: a missing
command stops it with `ENV-MISSING ...`, exit 4, no `SETUP_DONE`; the driver
records ENVIRONMENT_FAILURE and runs no later step. Step-specific commands are
checked by the step that needs them. Display-only helpers stop nothing.

| Class | Command | Used by | Rocky/Alma/RHEL package | Ubuntu package |
|---|---|---|---|---|
| required | setfacl, getfacl | setup ACL fixture, 09-apply ACL check | acl (not in the Rocky 10 GenericCloud image) | acl |
| required | setfattr, getfattr | setup xattr fixture, 04/09, hostkey before; LOW-3 tunnel | attr | attr |
| required | script | col/collection under a pty (lib.sh, r1, sigkill, a11-a, 02, hk-run) | util-linux | bsdutils |
| required | findmnt, mount, umount | machine-id bind mounts (r1, 03b, cleanup), a0, a7 | util-linux | mount / util-linux |
| required | timeout | bounded runs (a01, a1, a4, a7, sudors, a11 lib) | coreutils | coreutils |
| required | getent, useradd, usermod, userdel, groupdel, chage, chpasswd | synthetic accounts | shadow-utils | passwd |
| required | openssl | synthetic passwords and canaries (setup) | openssl | openssl |
| required | ssh, ssh-keygen | loopback controller key, host key records | openssh-clients | openssh-client |
| required | visudo, sudo | sudo drop-ins, recording steps | sudo | sudo (sudo-rs on 26.04) |
| required | sha256sum, stat, find, awk, sed, install, readlink | records and fixtures | coreutils, findutils, gawk, sed | coreutils, findutils, mawk/gawk, sed |
| required | journalctl | residue, hostkey and a11 records | systemd | systemd |
| required (EL) | restorecon, chcon, getenforce, rpm | SELinux contexts and records, package digest | policycoreutils, coreutils, libselinux-utils, rpm | — (N/A lines) |
| required (Ubuntu) | dpkg-query | package digest, sudors | — | dpkg |
| step-specific | mountpoint, df, dd, od | a7 (checked by vm-a7-diskfull.sh, exit 3) | util-linux, coreutils | util-linux, coreutils |
| step-specific | tar | a11 stage transfer | tar | tar |
| step-specific | systemctl, sshd | a11 host-key restart and checks | systemd, openssh-server | systemd, openssh-server |
| step-specific | python3 | LOW-3 tunnel step and helpers (g-setup.sh checks its prerequisites) | python3 | python3 |
| display only | tree, file | not run by any step (the word only appears in messages) | — | — |
| not a command | expect | a shell function in the step scripts that prints EXPECT lines | — | — |

The fixtures that `vm-setup.sh` builds are verified by state, not by exit
codes (`== fixture checks`): accounts (u2 locked, u1 max age 180), u1 `.ssh`
modes and owner, the synthetic tree (types, sizes, mode, canary), symlink
targets, the hardlink (same inode, nlink 2), the ACL entry `user:snmigeu1:r--`,
the xattr value, the SELinux type `httpd_sys_content_t` (EL), the refusal
fixtures (link and hardlink to `/etc/shadow`), loopback ssh for root and the
invoker, the two age identities and the allow-list (mode 0644 root, both
recipients). A failed check prints `FIXTURE-FAILED: <name>`, no `SETUP_DONE`,
exit 1.
