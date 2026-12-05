Synthetic answers of the F1 fact queries (v1.18.0, design
vars-facts-when-register-template.md §8) for Rocky Linux 9 and 10, AlmaLinux 9
and Ubuntu 24.04: `/etc/os-release`, `/proc/sys/kernel/{osrelease,version}`,
`/proc/meminfo`, `/proc/uptime`, `/proc/sys/kernel/random/boot_id`,
`nproc --all`, `systemd-detect-virt --vm` / `--container` (`none` is exit 1)
and the firmware (`stat -c ... -- /sys/firmware/efi`, an lstat: `uefi` = a
directory, `bios` = a clean "No such file or directory" with exit 1; a
symbolic link is unavailable).
The layout follows each platform's real format; the values (boot ids, sizes,
kernel build strings) are made up and identify no host. Used by
tests/facts_f1f4.rs.
