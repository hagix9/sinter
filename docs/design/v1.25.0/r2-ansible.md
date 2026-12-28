# v1.25.0 development R2, track D: Ansible cases after the new features

- State: all six steps done; the comparison on Linux is in section 5.
- Builds on: [ansible-convert.md](ansible-convert.md) (figures, comparison of R1),
  [r1-features-fetch-unpack.md](r1-features-fetch-unpack.md),
  [r1-features-accounts-selinux.md](r1-features-accounts-selinux.md)
- Ledger: `release/ansible-cases.json`, still 174 cases

## 1. Why three new features gave one more case

Account expiry, SELinux rules, and download with unpacking closed gaps that 15 cases name.
"Goal reached by the converted recipe alone" went from 37 to 38. The features are
not weak; three things keep the number low.

1. **The converted recipe is measured with the examples as they are written.** The official
   examples use `http`, give no digest, unpack a zip file or a date in 2015. Sinter refuses
   each of these on purpose. A real playbook with `https` and a digest is converted; the
   example is not.
2. **A big case needs all of its parts.** WordPress names eight gaps. Two of them went away,
   and six are left. A case counts only when the last one is gone.
3. **For some goals the way is different, not missing.** Ansible unpacks into a directory that
   exists. Sinter makes a new directory per version and changes a link. A converter may
   not make that choice, a person can.

### 1.1 Per feature

"Gone" counts the cases in which the gap named by the feature no longer exists in the
engine. "Another gap" are those where the engine still lacks something else.

| Feature | Cases, gone | Still another gap in Sinter | Solved by a recipe by hand | Solved by the converted recipe |
|---|---|---|---|---|
| Expiry of an account | 1 | 0 | 1 | 0 (the date has passed) |
| Age of a password (in Sinter since v1.22.0, in the converter since now) | 1 | 0 | 1 | 1 |
| SELinux contexts and ports | 3 | 1 | 2 | 1 (`sel-port`) |
| Download | 11 | 6 | 5 | 0 |
| Unpacking | 5 | 3 | 2 | 0 |

Three cases (`web-tomcat`, `web-jboss`, `web-wp7-app`) and `deploy-unpack-url` stand in more
than one row.

### 1.2 Per case

| Case | Gone | Still missing | Where | By hand |
|---|---|---|---|---|
| `user-expiry` | expiry | the date is in the past | refused on purpose | yes, `account-rules.yaml` |
| `user-password-age` | age | nothing | converter, done now | yes, `account-rules.yaml` |
| `sel-fcontext` | rule | the rule alone labels nothing, with both tools | the example itself | yes, `web-directory-selinux.yaml` |
| `sel-port` | port | nothing | – | yes |
| `sel-enforcing` | – | the SELinux mode | engine | for the next boot only |
| `deploy-download` | download | `http` | refused on purpose | yes, with `https` |
| `deploy-unpack` | unpacking | merges into an existing directory, no digest | on purpose | yes, new directory |
| `deploy-unpack-url` | both | zip | engine | for a tar archive only |
| `pkg-rpm-url`, `pkg-deb-url` | download | installing a package from a file | engine | no |
| `repo-rpm-key` | download | `http`, no digest; the key ring of rpm | on purpose; another way | yes, `rpm-vendor-repo.yaml` |
| `repo-deb822-key` | download | no digest; module | converter | yes, `apt-vendor-repo.yaml` |
| `repo-apt-key-file` | download | an address with a query; module | on purpose; converter | yes, the key from the controller or another address |
| `web-tomcat` | download, unpacking | `http`, no digest, recursive owner, templates with facts, init script, `wait_for` | on purpose and converter; the engine needs none of it | yes, `tomcat.yaml` |
| `web-jboss` | download, unpacking | zip, and as Tomcat | engine (zip) | with a tar archive only |
| `web-wp7-app` | download, unpacking, SELinux rules | database and its account, secrets made on the controller, recursive owner | engine (MySQL) | the files yes, the database no |
| `db-rabbitmq` | download | accounts and rights of RabbitMQ | engine | the package yes, the accounts no |

### 1.3 Four rates, kept apart

| 174 cases | Before the features | After R1 | Now |
|---|---|---|---|
| Syntax: every task gave output | 48 | 50 | 51 |
| Meaning: every task means the same | 20 | 20 | 20 |
| Purpose: the converted recipe alone reaches the goal | 37 | 38 | 39 |
| Seen on Linux: the converted recipe | 36 | 37 | 38 |
| By hand: the goal can be reached (judged) | 102 | 108 | 112 |
| By hand, seen on Linux | 17 | 17 | 29 |

The converter's gain in this step is one case (`user-password-age`). The four new "by hand"
are `repo-rpm-key`, `repo-deb822-key`, `repo-apt-key-file` and `web-tomcat`. In 65 cases the goal
was seen on Linux in one way or the other.

**After tracks B to E were merged** (0ab5ed9f) all 174 cases were converted again: no figure of the table
changed. The reason `selinux_type_not_set` is gone, but only one official case named it
(`db-mongod`), and that case has eight tasks that are not converted for other reasons. What did change: three tasks
of our own playbooks 11, 13 and 19 are "converted" again instead of partial. That comes from the
engine, which now gives a new file the type of the policy ([r2-files.md](r2-files.md)), not from a better
converter.

"By hand" is a judgement per goal; "by hand, seen" is what a host showed. A recipe by
hand never raises the four levels of the converter.

## 2. Recipes by hand

`examples/from-ansible/` has eight recipes. They were chosen because each teaches another way of
thinking, not to cover every case. The guide "Convert an Ansible playbook" names them by what
stands in the playbook.

What they have in common, and what differs from Ansible:

- **An unpacked tree is never written into.** Sinter compares it with a digest of the whole tree.
  A setting, a log or an upload inside it would stop the next run. So `tomcat.yaml` keeps
  settings and data outside (`CATALINA_BASE`). A program that can only write into its own directory
  does not fit; see 4.2.
- **No recursive owner.** The program belongs to root and the service can only read it.
- **Order instead of repair.** With SELinux the rule for the directory comes first; Sinter then gives
  new files the type that the policy with this rule names. `restorecon` after each change is not needed.
- **`apt-get update`** has no resource. A `command` with `creates` on the list file of the
  repository runs it once.

### 2.1 Seen on Linux

Job `d-one`, one guest with Rocky Linux 9 (SELinux enforcing) and one with Ubuntu 24.04, a
development build of commit `9dd3ce4c`. For each recipe: `plan`, `apply`, a second `apply` that
must change nothing, a probe of the effect, `audit`, a damage that `audit` must see, a repairing
`apply`, the probe again.

| Recipe | Rocky Linux 9 | Ubuntu 24.04 | Probe |
|---|---|---|---|
| `tomcat.yaml` | passed | passed | a page that Tomcat computes; the process runs as `tomcat` and cannot write into the program |
| `rpm-vendor-repo.yaml` | passed | – | a package signed with a test key is installed, the key is known to rpm |
| `apt-vendor-repo.yaml` | – | passed | a package from a signed test repository |
| `account-rules.yaml` | passed | passed | the fields of the shadow record |
| `web-directory-selinux.yaml` | passed | – | 200; 403 after the type of the page was changed by hand |
| `one-setting.yaml` | passed | passed | names resolve; `sudo -l` shows the rule |
| `load-balancer.yaml` | passed | passed | four requests, two for each back end |
| `data-disk.yaml` | passed | passed | mounted with `noatime`, also after a restart of the guest (a disk image, not a disk) |

The Tomcat archive came from its maker; its SHA-512 was compared with the published one. The
other downloads came from a test server in the guest with its own CA.

What the runs taught, and what changed because of it:

- `plan` on a new host failed for three recipes at first. A service needs a direct `depends_on` on
  its package, and a group that only `useradd` makes must be declared. Both are in the recipes now.
- haproxy can refuse a configuration after systemd was told that the reload worked. `apply` then
  says that all went well. The recipe has a check for the port, so `audit` says it.
- A new file system has no SELinux labels. `data-disk.yaml` says what to do.
- The other failures of the first run came from the test: a second line for `127.0.0.1` in
  `/etc/hosts`, and back ends on a port that haproxy wanted. In the first case Sinter refused to guess.

## 3. Changes in the converter

- `password_expire_min`, `_max`, `_warn` and `_account_disable` of `user` become `password_aging`
  (section 5.26 of the converter design). Same numbers, same fields of the shadow record.
- `root` with an age or an end is reported. Before, `expires` for `root` gave a recipe
  that the engine always refuses.

Looked at and left out: `//` in a path (`db-mongod`), a home that ends with `/` (`web-wp7-app`), and
reading `command: semanage fcontext …`. The first two would change one task in a case that stays
unsolved, and the third would guess from a command line. `unarchive` stays unconverted: the
playbook does not say that a new directory is acceptable.

## 4. Candidates

Study only, no code. "Cases" counts ledger cases in which the thing is missing.

### 4.1 ZIP archives

- **Purpose:** unpack software that its maker ships only as zip. **Cases:** 2
  (`deploy-unpack-url`, `web-jboss`). In both, a tar archive of a present version may exist.
- **Safety:** more ways to deceive than tar: names stand twice (central directory and local
  header) and can differ; links are only an attribute; there is no owner; sizes in the header can
  lie. `unzip` is not on a minimal system, and the packages differ in patches.
- **Sketch:** the same steps as for tar (private directory, random uid, limits, a second look at
  the result, one rename), with `bsdtar` or `unzip` as a program that must be installed. The
  kind of the archive is named by the recipe, never guessed.
- **Recommendation:** not now. Two cases, a new parser on the host, and a new dependency. Again when a
  user has a program without a tar archive or package.

### 4.2 Update an existing directory from an archive

- **Purpose:** what `unarchive` does: new files over old ones, everything else stays.
  **Cases:** 2 (`deploy-unpack`, `web-wp7-app`); frequent in real playbooks for PHP
  applications.
- **Safety:** low as Ansible does it. The directory is half old and half new while it runs, a
  failure leaves the mixture, a file that the new version no longer has stays, and nobody knows
  which files are whose.
- **Sketch:** not a merge. Keep "one version, one new directory, one link", and add a list of
  names at the top of the tree that belong to somebody else: `leave_out: [conf, logs, webapps]`.
  They are made as links to places outside, once, and are not part of the digest. A run compares the
  rest as today. Nothing is overwritten, and the way back stays.
- **Recommendation:** worth a design. It is the one limit that made a recipe by hand harder than
  the playbook. Open question: what the archive itself has at such a name (refuse, or leave
  out and say so). It changes what the digest of a tree means, so it needs the Owner's decision.

### 4.3 Reuse: roles and imports

- **Purpose:** convert a playbook that is made of roles. **Cases:** 3 in the ledger, because the
  ledger takes single tasks; nearly every real project uses roles. This is the largest distance
  between the ledger and real use.
- **Safety:** nothing on the host. The converter would read more files of the controller:
  limits, no way out of the directory, no links, no `include` with a computed name.
- **Sketch:** only static `roles:` and `import_tasks` below the playbook; the variables of
  `defaults` and `vars` with Ansible's precedence, or none when a name appears twice; one recipe per
  play. The output names the file and line of each task as today. Sinter already has `include`
  and bundles, so a role may become an included file instead of one long recipe; that is
  the better goal for people who go on with the recipe by hand.
- **Recommendation:** first of all candidates for the converter. A design first (as in
  ansible-convert.md, section 6, decision 2).

### 4.4 Other common purposes that are missing

| Purpose | Cases | Safety | Sketch | Recommendation |
|---|---|---|---|---|
| Newest version of packages | 6 | medium: changes more than it names | an explicit update step that shows the whole transaction and is approved with it | yes, a design; the most frequent gap that no recipe by hand fills |
| Databases and their accounts (MySQL, MariaDB, PostgreSQL, RabbitMQ) | 6 | medium: passwords | `postgresql_database` after `postgresql_role`, then MySQL | yes, PostgreSQL first |
| A package from a file with a digest | 2 | medium: scripts run as root | `package` with `file` and `sha256`; for RPM the signature too; dependencies only from known repositories | later: the vendor's repository is the better way where it exists |
| Owner of a tree that Sinter did not make | 6 | low | bounded, with preview | no: `owner` of the archive and a program that belongs to root cover the common case |
| Rich rules, masquerade, forwarding | 6 | medium | types of the plugin | as decided in FR-022 |
| The SELinux mode | 1 | medium | `enforcing` or `permissive`, never `disabled` | small and useful; with the next SELinux work |
| Mounts as a resource | 1 of 4 | medium | – | no hurry: a mount unit works, also after a restart of the host (section 2) |

### 4.5 Order

1. Roles and imports in the converter. 2. Package updates. 3. `leave_out` for unpacked trees.
4. `postgresql_database`. ZIP and packages from a file wait for a user who needs them.

## 5. Comparison on real Linux

Job `d-pairs`, 2026-12-27: one guest with Rocky Linux 9 (SELinux enforcing) and one with Ubuntu 24.04. The
engine was built in the Rocky Linux guest from 9162c1e3 (tracks B to E merged), Ansible is
ansible-core 2.21.7 (package 14.7.0). Both tools ran in the same guest, one after the other; the order
changes from case to case. Between two runs packages, files (owner, mode, ACL, label), accounts,
services and kernel settings were put back, and the state was read again. Not put back: `/var` except
`/var/www`, logs and caches.

15 pairs were planned (the 13 of R1 and fixture 20 on both systems), 15 have a result from both
tools; none is missing, empty or double. All 30 resets gave the first state again.

### 5.1 Result

| Playbook | Rocky Linux 9 | Ubuntu 24.04 | Second run without a change |
|---|---|---|---|
| 13 web | **200 with both tools** (403 with Sinter in R1); labels differ, see 5.2 | 200 with both; equal, 45 of 45 | both |
| 14 chrony | equal, 3 of 3, in the repeated run (5.3) | named difference, in the repeated run (5.3) | both |
| 15 users | SELinux user only | equal, 20 of 20 | both |
| 16 kernel settings | same values, other file | same values, other file | both |
| 01 base server | named differences | named differences | both |
| 12 templates, keys (9 of 20 tasks) | named differences | named differences | both |
| 17 task forms | SELinux user, and the certificate below | not run, written for the RHEL family | both |
| 20 password age | equal, 9 of 9 | equal, 9 of 9 | Sinter; Ansible reports one task as changed at every run, the state stays |

"3 of 3" counts the items that a tool changed. Five of the fifteen pairs are equal in every
item; the other ten have only the differences of 5.2. Damage was made in 12 pairs (not in 12 and 17);
`audit` found it and `apply` repaired it in each, for 14 in the repeated run.

### 5.2 Differences that are left

| Difference | Playbooks | Reason |
|---|---|---|
| SELinux user `unconfined_u`, Ansible `system_u` | 01, 12, 13, 15, 17 on Rocky Linux | Sinter sets the type only; [r2-files.md](r2-files.md), section 3 |
| New directories below `/srv/www`: `httpd_sys_content_t`, with Ansible `var_t` | 13 on Rocky Linux | New since R2: Sinter gives a new directory the type of the policy, Ansible's `file` leaves that of the parent |
| Kernel settings in `/etc/sysctl.d/90-sinter-*.conf` | 16 | Named in the report (partial) |
| Spaces in an INI file | 01, 16 | Same settings |
| Owner of a link in a directory of another account | 01 | Sinter works there as that account |
| A space after a public key without a comment; group of an existing `.ssh` (0700) | 12 | Same key, no effect |
| `/etc/timezone` | 14 on Ubuntu | Ansible writes it, `/etc/localtime` is the same |
| `localhost.crt` and its key | 17 | Made at random when the package `mod_ssl` is set up |

Conditions that must be kept in mind: none of these playbooks asks for a backup, and no recipe had
`backup.paths`. A check before the file is written is in 12 (`webapp-check`) and 15 (`visudo`), with both tools.
The firewall task of 13 was left out for both, so the page was asked for on the guest itself.

### 5.3 The pair that failed first

`own-14-chrony` failed in the first run on both systems, with Sinter only (exit 5): "timedatectl
reported success but /etc/localtime names UTC". It was a fault of the test, not of a tool:

- `systemd-timedated` keeps the zone in memory. Ansible ran first and set Asia/Tokyo; the reset
  put `/etc/localtime` back behind the service. To the next request it then answered "done" without a change.
- Shown without either tool on both systems: set, put the file back, set again: exit 0 and still UTC; after a
  stop of the service the same command works.
- The reset now stops that service, and the hostname and locale services. Only this pair ran again, in the same order
  (Ansible first): equal on Rocky Linux; on Ubuntu only `/etc/timezone` differs.
- On Rocky Linux it needed one more run: the script that showed the cause had taken the label from
  `/etc/localtime`, and both tools were refused. The label of the first state was put back.

The results of the failed runs are kept. Sinter was right to report it: it compares the file after the
command. The same can happen to a user who changes `/etc/localtime` by hand while the service still runs;
`apply` then fails, and a later one works.

A second effect: `audit` ended with 8 for the pairs after that one, although each resource was compliant. The
failed run had left two owed handlers on record in `/var`, which the reset does not put back. In 13 (before
it) and in the repeated 14 `audit` ended with 0.

### 5.4 What it means for the ledger

No figure of 1.3 changes: the playbooks are our own and not cases of the ledger. `sel-fcontext` stays "failed",
because its goal is a file that exists.

## 6. New competitor studies

The registers and studies kept outside this repository have nothing newer than the ledger (last
change 2026-12-22; the ledger was made on 2026-12-26). Their last entries
(SELinux, firewalls, addresses, secret settings, mappings of other tools) are covered by existing
cases or are not Ansible tasks. No case was added.

## 7. Not verified

- The comparison ran with 9162c1e3. What was merged after it (tracks A and E: owed handlers, last administrator)
  was not compared again.
- 13 with its firewall rule: only in R1, not with the new engine.
- The recipes on other systems than Rocky Linux 9 and Ubuntu 24.04, and with a real disk.
- `tomcat.yaml` with a firewall; the change to a second version.
- The judgement "by hand" of the cases without a run is one reader's.
- `--check` mode of Ansible for fixture 20 was not looked at in detail.
- The documentation site was not built in this worktree.

## 8. For the next step

- Owner decisions: `leave_out` (4.2), and the order in 4.5. Those of ansible-convert.md,
  section 6, are unchanged.
