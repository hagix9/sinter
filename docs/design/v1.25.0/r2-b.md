# v1.25.0 R2, track B: labels of new files, files after a power cut

Rule and reasons: `r2-files.md`. This page has the state, what was tested where, and what is open.

## 1. State

- **B-1 done.** Every new file, directory and link gets the SELinux type of the policy before it is at its place; existing objects keep their label.
  Code: `src/fslabel.sh` (in front of `fsstage.sh` and `fsunpack.sh`), `src/fslabel.rs`, `src/targetfs.rs`. No recipe key is new.
- **Audit done:** finding `selinux_type` in the text, in the JSON `checks` and in JUnit.
- **B-4 done:** the data of a staged file is on the disk before the rename.
- Documentation in English and Japanese, DESIGN §23.6, §24.5 and §72.4a, CHANGELOG, recipe data, audit skill, acceptance impact list.

## 2. Decisions taken inside the brief

- **Audit finding, not drift and not a note** (`selinux_type`, exit 0, strict 8): `r2-files.md` section 2.
- **Type only.** The SELinux user stays that of the process: section 3 there.
- **Restore** no longer uses the label of the copy: what is there keeps its label, what is missing gets the policy's type. The preview says it.
- **`sync -d` of each staged file**, no batching and no sync of the directory: section 4 there.
- **Converter:** the reason `selinux_type_not_set` is gone, because the difference to Ansible is gone. Three tasks of the corpus are
  "converted" again (11, 13, 19); their golden files were made anew and only these lines changed.
- **A new link on a host with labels is staged** (one more command); other hosts see the commands they saw before.

## 3. Tests

Real targets are disposable virtual machines; the scripted target (`fakesys`) and the stand-ins for `matchpathcon`, `chcon` and `findmnt` in
`tests/label_script_real.rs` are named as such.

| What | Where | Result |
|---|---|---|
| label of every writer, restore, audit (`labels.py`) | Rocky Linux 9 and 10, enforcing | 20 wrong before; 0 after |
| nginx 403 and 200, audit with its http check, a type set on purpose (`web.py`) | Rocky Linux 9 and 10 | all rows as wanted |
| rule before the directory; restore of a missing file with another label (`rule.sh`) | Rocky Linux 10 | as wanted, before and after |
| power cuts on image copies, xfs and ext4 (`cut.py`) | Rocky Linux 9 and 10 | empty files before; none after |
| the machine switched off, xfs, 6 times each (`real.py`) | Rocky Linux 9 | 190 of 240 files empty before; none after |
| the fixed scripts for real, restore, archives: 10 test files, as a user and as root | Rocky Linux 9 and 10 | 159 tests each, all passed |
| the fixed scripts under `dash`, the same 10 files, as a user and as root | Ubuntu 24.04 and 26.04 | passed (one rerun, see below) |
| the last commit: 10 test files as a user with umask 0002 and 0022 | Ubuntu 26.04 | 160 tests each, all passed |
| the machine switched off, ext4, 6 times each | Ubuntu 24.04 | 82 of 120 new files empty before; none after |
| power cuts on image copies, xfs and ext4 | Ubuntu 24.04 | 172 of 480 file states empty before; none after |
| every writer, restore, audit: nothing changes | Ubuntu 24.04 and 26.04 | the same before and after |
| related tests with the scripted target, unit tests | Mac | passed; the whole suite was not run |

The runs on virtual machines used commit 88888f39, except the row "the last commit" (3cfe1a7e). Between them this track changed only the note for `mkdir -Z` and
the test fixture; the integration branch was merged in too.

Failed on the way:

| Step | Cause |
|---|---|
| `web` on Rocky 9 and 10 | error of the test script: the package had no `state` |
| `tests` on Rocky 9: `fs2_script_real` | the test did not know the new fifth field of the answer |
| `tests` on Rocky 9: `fs2_stage_cleanup_script` | the script entered the directory twice; the script was changed, not the test |
| `tests2` on Rocky 10: `backup_restore` | setup: the program was not at its build path; passed with it (`tests3`) |
| `tests-dash` on Ubuntu 24.04 and 26.04: `backup_restore` as a user | the test, umask 0002: it made 0775 directories, which the product refuses. The test now sets 0755 |
| `cost` on Rocky 9 | time limit: far too many files for the time, an error of the measuring script; the repetition `cost2` was stopped for the time measurement of track A. Not counted as a result |

## 4. Not verified

- SELinux with an MLS or a strict policy, permissive mode, and a target account with a confined SELinux user.
- A `mkdir -Z` that fails to set the type on a real host. That it warns and ends with 0 is read from the source of coreutils 8.30, 8.32 and 9.5; the note is tested with the scripted target.
- The changed test file of `backup_restore` on Ubuntu 24.04 (the version before passed there with umask 022).
- Rocky and AlmaLinux 8 (older `matchpathcon` and coreutils), NFS with labels.
- A disk that reports a write before it is done; real hardware. The virtual machines were switched off by the hypervisor.
- File systems other than xfs and ext4; ext4 with `noauto_da_alloc`.
- The added time of a whole apply with more than 20 files (20 files: measured by track A, `r2-files.md` section 5, cost).
- The whole test suite and the site build.

## 5. Open Owner decisions

1. **Directories with a type for containers** (`container_file_t` and other customizable types). A new file in such a directory gets the type of the
   policy, as ruled. Who puts files with Sinter into a volume directory labelled by hand gets files that the container may not read;
   audit shows nothing then, because the type is the policy's. Recommendation: keep the rule; the documentation says to declare the type
   with `selinux_fcontext`.
2. **Sync of the directory after the rename**, so that the newest change also survives. Recommendation: no.

## 6. Hand-over

- Audit of an unpacked archive compares the type of its top directory only; a wrong type inside is not seen.
- A relabel declared for a whole tree stays the task of `selinux_fcontext` with `relabel`.
- A new remote command is needed only for a new link (host with labels) and for `backup restore`; track A's numbers for files do not change by it.
- The release acceptance needs a case for a page below `/srv/www`. `r2/b/scripts/web.py` in the evidence has all steps.
