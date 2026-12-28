# Recipes for playbooks that are not converted

`sinter convert ansible` leaves out a task when no resource does exactly the
same. Often the purpose of the playbook can still be reached, in another way.
These recipes show how. The comment at the start of each file says for which
tasks it is meant and what is different.

| File | Purpose | Systems |
|------|---------|---------|
| `tomcat.yaml` | A program from a tar archive as a service, with an account, settings and data of its own | Red Hat family 9 / 10, Ubuntu 24.04 / 26.04 |
| `rpm-vendor-repo.yaml` | A vendor's RPM repository with its key | Red Hat family 9 / 10 |
| `apt-vendor-repo.yaml` | A vendor's APT repository with its key | Ubuntu 24.04 / 26.04 |
| `account-rules.yaml` | An account that ends on a day, and the age of its password | both |
| `web-directory-selinux.yaml` | A web directory and port of your own with SELinux enforcing | Red Hat family 9 / 10 |
| `one-setting.yaml` | One setting in a file that others write too | both |
| `load-balancer.yaml` | haproxy for a list of web servers | both |
| `data-disk.yaml` | A file system mounted at every boot | both |

All were applied with a development build of v1.25.0 on Rocky Linux 9 or Ubuntu 24.04, or
both: a second apply changed nothing, `audit` found a damage, and the next apply
repaired it. The other systems were not tested.

Lines marked `REPLACE` need your own address, digest or name. Look at
`sinter plan` before the first `apply`.
