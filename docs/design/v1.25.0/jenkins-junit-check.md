# v1.25.0 track D: check of `sinter audit --format junit` in a real Jenkins

Status: **run on 2026-12-26, with freestyle jobs and with both documented pipelines** (§ "Results", § "The documented pipelines"). The background is
`../v1.24.0/quality-items.md` §5. The expected numbers below were written before the run, from the mapping table in the user
documentation ("Audit results in CI"); they are unchanged.

## Results

A real Jenkins in disposable Rocky Linux 9.9 x86_64 VMs (Hyper-V), development build of the product code of this branch (SHA-256 `98ae0b8e…`,
commit 719d00b3; `src` is the same as at the base of R1), synthetic data, listening on loopback only.

| Item | Version, origin |
|---|---|
| Jenkins LTS | 2.580.3, RPM from `pkg.jenkins.io/rpm-stable`, SHA-256 `7ea506e5…bc85`, signature good (key fingerprint `5E38 6EAD B55F 0150 4CAE 8BCF 7198 F4B7 14AB FC68`); the war equals the SHA-256 of the update centre |
| Java | OpenJDK 21.0.13.1 of the distribution |
| Plugin `junit` | 1458.1460.vd53b_087eeb_2c from the update centre, signature check on; 24 more plugins came as its required dependencies |
| Pipeline | not installed for the runs of this section; see the next section |

At first no plugin beyond JUnit was allowed, and without the Pipeline plugins a `Jenkinsfile` cannot run. Each run here was a freestyle job: the documented `sinter audit … --format junit >
audit-results.xml` as the shell step, and "Publish JUnit test result report" after the build, which is the same plugin and parser as the
`junit` step. Run 4 took the exit code in the shell as the second documented form does in Groovy.

| Run | Jenkins | As expected |
|---|---|---|
| 1 | SUCCESS, 1 passed | yes |
| 2 | FAILURE, 1 passed, 2 failed, 3 skipped | yes |
| 3 | FAILURE, 1 passed, 4 failed, 1 skipped | yes |
| 4 | UNSTABLE, 1 passed, 2 failed, 3 skipped | yes |
| 5 | FAILURE, 1 failed (`connection timed out`), exit 3 | yes. There is no option for a short timeout; the built-in limit ended it |
| 6 | FAILURE, exit 2, and **1 failed case** `[empty]` | the build fails as intended, but not with "no cases": the plugin turns an empty file into one failed test ("Test report file … was length 0") |
| 7 | FAILURE, then SUCCESS; **no history** of `ok` | the counts, yes; the history, no. The expectation was wrong: runs 1 and 2 are different recipes, so the class name differs (`localhost.clean`, `localhost.mixed`) |
| 7b, added | `mixed.yaml` three times in one job, the drift repaired before the third | every case has its history over the three builds; `drift` goes from failed to passed |

In every run with results the class and case names were those of the XML, and in runs 1 to 4 and 7 (second build) also those of `--format json`,
with `<`, `&`, `"` and `é` unchanged. The content of the two test files appeared nowhere. Jenkins logged no parser warning.

**Judgement.** The format is read correctly by a real Jenkins, for the runs above. By the PASS rule below, runs 6 and 7 are deviations with a known
cause in the plugin and in the table, not in Sinter. NOT VERIFIED: other Jenkins and plugin versions, GitLab.

Evidence: `audit-artifacts/v1.25.0/r1/vm/ajenkins2`, `ajenkins3`, `ajenkins4` and `r1/a/jenkins`. The first job, `ajenkins`, ran no row: the script could not use
the Jenkins command line before a Jenkins URL was set.

## The documented pipelines

VM job `ajenkins4`, 2026-12-26: same Jenkins, Java and Sinter as above; `workflow-aggregator` 608.v67378e9d3db_1 and what it requires were added
from the update centre with the signature check on (62 plugins in all; `workflow-cps` 4410.vb_cd9345ec5d5, `workflow-job` 1624.ve973eb_34e031,
`pipeline-model-definition` 2.2296.vdf475b_647b_d8, `workflow-durable-task-step` 1479.v56e587f413a_7).

Both texts were taken by a script from the user documentation (EN and JA are identical) and run without a change, in the Groovy sandbox. The first
is a whole pipeline. The second is a fragment and was put into the `steps` of the first. `site.yaml` and `hosts.yaml` lay in the work directory, as
after a checkout; `site.yaml` is `clean.yaml` or `mixed.yaml` with `targets`. The audited hosts were the VM itself over SSH, with a synthetic
key and an account without sudo. The expectations were written before the run (`expected.txt` of the job).

| Case | First text (strict) | Second text |
|---|---|---|
| clean | SUCCESS, 1 passed, exit 0 | SUCCESS, 1 passed, exit 0 |
| mixed | FAILURE, 1 passed, 4 failed, 1 skipped, exit 7 | UNSTABLE, 1 passed, 2 failed, 3 skipped, exit 7 |
| only a `command` | FAILURE, 1 failed, exit 8 | SUCCESS, 1 skipped, exit 0 |
| host that does not answer | FAILURE, 1 failed, exit 3 | FAILURE, 1 failed, exit 3 |
| wrong recipe | FAILURE, 1 failed, exit 2 | FAILURE, 1 failed, exit 2 |
| wrong option (added to the text) | FAILURE, 1 failed `[empty]`, exit 2 | FAILURE, 1 failed `[empty]`, exit 2 |
| mixed, two hosts | FAILURE, 2 passed, 8 failed, 2 skipped, exit 7 | UNSTABLE, 2 passed, 4 failed, 6 skipped, exit 7 |
| one good host, one that does not answer | not run | FAILURE, 1 passed, 1 failed, exit 3 |

All as expected. One row needed a second try in the same VM: with two inventory names for one address Sinter refused the inventory (exit 2, as designed), a mistake in
the test data; the row above used two loopback addresses. The names were those of the XML in every case with results, and those of
`--format json` except for a host that could not be audited, which has the one case `audit`. No file content in the results, no parser warning. The second text also ran in
a scripted pipeline (`node { … }`).

**Judgement: both examples are right as printed.** The documentation did not say where the fragment goes and that `site.yaml` needs `targets`; it does now.

## Before it can start

- Approval to download Jenkins LTS and plugins from the Jenkins site, and a disposable VM or container for them. No account, licence or
  payment is needed. Nothing but synthetic data goes into it; it needs no credentials and no other host.
- The release binary of Sinter for Linux x86_64 with its SHA-256.

## Versions to record

OS and version of the machine, `java -version`, Jenkins LTS version and the SHA-256 of its package, the plugins `junit`, `workflow-aggregator`
(Pipeline), `workflow-job`, `workflow-cps` and `workflow-durable-task-step` with their versions, `sinter --version` and the SHA-256 of the binary.

## The recipe

As the Jenkins account, without `--sudo`, in the job's work directory. First `mkdir -p /tmp/sinter-ci` and
`printf 'right\n' > /tmp/sinter-ci/ok; printf 'wrong\n' > /tmp/sinter-ci/drift; chmod 0644 /tmp/sinter-ci/*`.

```yaml
# mixed.yaml
version: 1
resources:
  - { id: ok, type: file, with: { path: /tmp/sinter-ci/ok, content: "right\n", mode: "0644" } }
  - { id: "drift<&\"é", type: file, with: { path: /tmp/sinter-ci/drift, content: "right\n", mode: "0644" } }
  - { id: run, type: command, with: { program: /usr/bin/true } }
  - { id: off, type: file, when: "false", with: { path: /tmp/sinter-ci/off, content: "x\n" } }
checks:
  nobody_listens: { type: port, port: 1 }
  needs_root:     { type: process, program: /usr/sbin/nologin }
```

`sinter validate` accepts it (run with this branch on the development Mac). `clean.yaml` holds the resource `ok` only.

## Runs and expected results

Every run uses the documented pipeline without changes, except for the recipe name and options. Take the numbers from Jenkins' own API
(`<job>/<build>/testReport/api/json`: `passCount`, `failCount`, `skipCount`, and each case's `className`, `name` and `status`), not from a picture.

| Run | Exit of Sinter | Cases | Passed | Failed | Skipped | Build |
|---|---|---|---|---|---|---|
| 1 `clean.yaml` | 0 | 1 | 1 | 0 | 0 | SUCCESS |
| 2 `mixed.yaml` | 7 | 6 | 1 | 2 (`drift`, `nobody_listens`) | 3 (`run`, `off`, `needs_root`) | FAILURE, results collected |
| 3 `mixed.yaml --audit-policy strict` | 7 | 6 | 1 | 4 (also `run`, `needs_root`) | 1 (`off`) | FAILURE, results collected |
| 4 the second documented form (`returnStatus`) with run 2 | 7 | 6 | 1 | 2 | 3 | UNSTABLE |
| 5 `clean.yaml` with `--host 192.0.2.1` and a short timeout | 3 | at least 1 | 0 | at least 1 (`error`) | 0 | FAILURE, results collected |
| 6 `clean.yaml --no-such-option` | 2 | none | – | – | – | FAILURE, the `junit` step reports an empty file |
| 7 run 2, then run 1 in the same job | 0 | 1 | 1 | 0 | 0 | SUCCESS; the case `ok` has a history over both builds |

For runs 1 to 4 also run the same audit with `--format json` right after and compare the counts and each name.

## PASS

All rows as expected, every case name equal to the one in the JSON output (the characters `<`, `&`, `"` and `é` unchanged), no value of a file in the results,
and no parser warning in the Jenkins log. Anything else is recorded as it is; the expected numbers are not adjusted to the result without finding the
cause. Then delete the machine.
