# v1.22.0 Phase 2-B: final scope, P1-b decisions and updated acceptance plan

- Status: **r1 (Phase 2-B, 2026-12-22). Implemented and integrated on `work/v1.22.0`; local tests only.
  Needs independent audit.** Replaces §1 and §3 of `phase2a-implementation-and-acceptance-plan.md`
  (that file stays as the Phase 2-A record).
- Owner decisions applied (Phase 2-B instruction §10): OD-P2A-1 (P0 and P1-a adopted, P1-b decided
  before V0), OD-W1 (APT `install_recommends`), OD-W2 (audit/validate refuse `--install-weak-deps`),
  OD-W3 (no project default), OD-W4 (`--install-weak-deps=<true|false>`), OD-S1..S4 (rules by
  operation and content, common limited allowance, whole-file writes by re-evaluation, non-DNF
  included), OD-P2A-2 (no inherited formal-CT exception).
- Safety design: `safe-system-config-edit.md` r2 and DESIGN.md §1.5/§1.6. Weak deps:
  `package-install-weak-deps.md` §13. Converter: `ansible-convert.md` §5.11-5.19.

## 1. Final scope of v1.22.0 (fixed before V0, P2A-F04)

| Priority | Item | Result |
|---|---|---|
| P0 | M-1: merge published v1.21.1 `main` (`cb1a1ee5`) | done, merge commit `cdbeac1d` |
| P0 | Safety-rule re-evaluation (56 rules, GS-01..GS-56) | done, `safe-system-config-edit.md` §2 |
| P0 | Common limited allowance `accept_risk` / `--accept-risk` | done (Track G2) |
| P0 | DNF/RPM/APT over-refusal fix: content rule `package-trust` replaces the path refusals, for every writer | done (Track G2) |
| P0 | Whole-file vs partial writes: one rule for `file`, `template`, `file_merge`, `ini_file`, `dnf_repository` | done (Track G2) |
| P0 | P2A-01 `install_weak_deps` + `--install-weak-deps` (audit/validate refused) | done (Track P) |
| P0 | Phase 1 must items: basic-toml removal (done in Phase 1); PEM/DER classification (done in v1.21.1, merged) | done |
| P1-a | P2A-05 `service.masked` | done (Track R) |
| P1-a | P2A-04 `user.comment`; lock/aging without `password_hash` | done (Track R) |
| P1-a | P2A-07 APT `install_recommends` | done (Track P) |
| P1-a | Converter P2A-30..33 and mappings of the new features | done (Tracks F2, F3) |
| P1-a | Docs and examples for the safety changes (en/ja, CHANGELOG, migration) | done (Track G2); OpenStack tutorial: updated to the allowance (OD-P2B-1 decided) |
| P1-b adopted | P2A-14a `selinux_boolean` (core type) | done (Track R2) |
| P1-b adopted | P2A-16 `nm_connection` `mtu` / `zone` | done (Track R2) |
| P1-b adopted | NetworkManager global config (`/etc/NetworkManager`, `/usr/lib/NetworkManager`) over-refusal | done: ordinary (class A), tunnel keeps them high |
| P1-b adopted | APT configuration safety rules | done: same `package-trust` content rule (sources, deb822, apt.conf) |
| P1-b deferred (P2) | P2A-08 APT package-list refresh without `command` | reason below |
| P1-b deferred (P2) | P2A-14b `selinux_port` | reason below |

### 1.1 Reasons for the deferred P1-b items

- **P2A-08 APT list refresh.** DESIGN §27 makes `plan` deterministic by never refreshing package
  metadata; a refresh resource would make `plan` either change the host (refresh during plan) or report a
  result it cannot know (what the refresh brings). Needs its own design of when the refresh runs (apply
  only, before the package step, with audit always "unknown"). Until then the documented pattern stays:
  a `command` resource with `creates`/`changed_when` before the `package` resources.
- **P2A-14b `selinux_port`.** `semanage port` rebuilds the policy store (tens of seconds to minutes) and
  its observation needs `semanage port -l -C` parsing on every OS version; the port/protocol/type ranges
  overlap with the policy's own definitions. Needs its own real-host measurement first. Until then a
  `command` resource with an exact `changed_when`.

## 2. Items on hold for an Owner decision

| Id | Item | Why it is not decided by the implementer | Options |
|---|---|---|---|
| OD-P2B-1 | OpenStack tutorial pin (`b058d66`) vs migrated `examples/openstack` (three repository files declare `accept_risk: [package-trust]` because they write `gpgcheck=0`). `tutorial:check` fails: the pinned commit must have the same `examples/openstack` as HEAD. | The tutorial states a real-host acceptance of `b058d66`; re-pinning claims a source that was not accepted, and the new pin must be in published history (after push). Relaxing the check would weaken a gate. | (a) Recommended: at the RC docs commit, re-pin to the published commit, add `--accept-risk package-trust` to the tutorial's plan/apply commands (en/ja), and state that the recipe change is limited to the allowance declaration (product of the accepted run unchanged); the old installer path keeps the old pin. (b) Re-run the OpenStack acceptance (GCE, cost) on v1.22.0. (c) Keep `examples/openstack` without the allowance (then it fails on v1.22.0). **Decided 2026-12-22 (Owner instruction):** update the tutorial (en/ja) to the new specification so that it matches the recipes, moving the pin where the old commit no longer needs to be referenced. Done: pin `e31be93c` (the last commit that changed `examples/openstack`: `80dfe34c` migrated the three repository files, `e31be93c` names the flag for `compute.yaml` in its header and the README), `--accept-risk package-trust` on every plan/apply of `all-in-one.yaml`, the earlier acceptance kept as history, and the tutorial stated as not re-run on a real host with v1.22.0. The pin is valid for readers only once `work/v1.22.0` is published with its history kept (no squash or rebase); otherwise it must be moved again. |
| OD-P2B-2 | Acceptance harness sections that encode the old rules (`v116-writable`, `v116-dnf-repository-gpgcheck`, crypto_policy; `release/tests/test_acceptance_v1160.py` fake contract). | The kit is pinned by `SHA256SUMS`; changing check ids and expectations is an acceptance-stage decision. | Recommended: update them in the V1 kit revision together with the new checks of §3.2 (one kit change, one audit). **Approved (Owner, Phase 2-B-R1):** the old-rule sections are moved to the new specification now (§4); the new V1 check group follows in V1, where the kit is frozen. |
| OD-P2B-3 | blockinfile with Ansible's default marker converts as `partial` (Sinter adds its own block; the Ansible block stays). | Converter policy choice. | Keep partial (recommended) or make it unconverted. **Decided 2026-12-22 (Owner):** keep `partial`; the reason detail states that Sinter adds its own marked block and that the block Ansible wrote is left in the file, neither managed nor removed by Sinter, for the administrator to remove or migrate (`ansible-convert.md` §5.12). |
| OD-P2B-4 | Converter: Ansible `dnf` passes `install_weak_deps=True` when omitted; Sinter follows the host's `dnf.conf` when the field is absent (differs only on hosts with `install_weak_deps=False`). | Emitting `install_weak_deps: true` for every dnf task changes every golden and is refused on APT targets. | Keep as a documented difference (recommended) or emit the field. **Decided 2026-12-22 (Owner):** do not emit the field (Sinter keeps the host default); the conversion result states the difference with the per-task note `package_weak_deps_host_default` on `dnf`/`yum` installs without `install_weak_deps` (`ansible-convert.md` §5.18). |
| OD-P2B-5 | Converter: `yum_repository` `gpgcheck: false` keeps reason `gpgcheck_disabled` instead of the new `package_trust_allowance_required`. | Reason-code naming only. | Align the code (recommended, small) or keep. **Decided 2026-12-22 (Owner):** aligned to `package_trust_allowance_required` (detail: key, what it does, the allowance needed). `gpgcheck_disabled` was never in a released version (introduced after v1.21.1, no tag contains it). |

## 3. Updated grouped real-host plan

Principle unchanged: one Linux x86_64 dev build of the integrated HEAD, reused by every VM (provenance
and SHA-256 after transfer); one VM boot per OS; all checks for that OS in the same session; destructive
checks last; the local KVM or Hyper-V host chosen by availability under the shared rules; no Incus; no
cloud; cost 0. EL8 is an SSH target. No DNF 5 claim without a real DNF 5 host.

### 3.1 Stage V0 (development pre-check, after the independent audit of Phase 2-B)

| VM | Checks (same session, this order) |
|---|---|
| V0-EL10 | W: `--setopt=install_weak_deps` in dry run, download and install; weak deps absent with `false`, present with `true`; CLI over recipe; approval mismatch with another flag; second apply no-op; installed weak deps not removed. T: `ini_file` `install_weak_deps=False` in `dnf.conf`, `automatic.conf`, a plugin conf, `NetworkManager.conf` (SELinux labels kept; plan/apply/audit); `package-trust` refusal of `gpgcheck=0` without the allowance (nothing written), acceptance with both halves, dnf really skips the signature check; `dnf_repository` `gpgcheck:false` with the allowance; RPM macro `%_pkgverify_level`. A: account names with `.` (`useradd`/`groupadd` decide; OS refusal reported). S: sysctl name with `/` (VLAN) applied; `@` file name read by `systemd-sysctl`. M: `service.masked` mask/unmask, reload, `masked-runtime` refusal, vendor mask refusal, real file at the link path refused, alias/template units. U: `user.comment`, lock/aging without hash (`!!`, `!`, `*`, empty, hash), partial `chage`. B: `selinux_boolean` enforcing and permissive, `booleans.local`, non-root refusal, `-P` time under 300 s, value equal to policy default. N: `nm_connection` `mtu`/`zone` on a management profile with checkpoint rollback; auto MTU display; zone empty display. C: `crypto-policy-weaker` DEFAULT:NO-SHA1 → DEFAULT with the allowance. L: dnf lock wait (P2A-36). |
| V0-EL9 | W, T, A, S, M, U, B, N, C (DNF 4.14 output differences; EL9 crypto policy) |
| V0-EL8 | W and T on DNF 4.7 (SSH target only), M, U |
| V0-UB24 | W refusal on APT; `install_recommends` true/false (`-o APT::Install-Recommends`); `package-trust` for `[trusted=yes]`, deb822 `Trusted:`, apt.conf `AllowInsecureRepositories`; B: `selinux_boolean` "no SELinux" error; M (incl. `ssh.socket` refusal); U; A; L (apt removal case) |
| V0-UB26 | same as V0-UB24 (only if the dev pre-check host has a 26.04 base available; otherwise in V1 only) |

Output: a dev record, not formal acceptance. A design failure returns to Phase 2-B design.

### 3.2 Stage V1 (formal acceptance of the RC, 8-target kit)

- The V0 checks become one new check group of the existing kit, together with the OD-P2B-2 update of
  the old-rule sections; one VM per target (Rocky 9/10, Alma 9/10, RHEL 9/10, Ubuntu 24.04/26.04).
- EL8 stays an SSH-target check outside the matrix, recorded as such.
- MCP formal CT: OD-P2A-2, the existing OWNER-ACTIONS (no inherited exception).
- DNF 5: NOT-RUN with reason unless a DNF 5 target is in the matrix.

### 3.3 macOS-only (done in Phase 2-B)

Load/schema refusals, argv, digests and approval binding, allowance binding, MCP/tunnel refusals,
converter, docs data and en/ja consistency, fake-target plan/apply/audit and idempotence.

## 4. Acceptance kit revision (OD-P2B-2)

- Status: **r1 (Phase 2-B-R1, 2026-12-22). Revision content and local (stand-in) tests only; not run on a
  real host; not frozen.** The kit (`release/acceptance-harness/`, `SHA256SUMS` updated so the kit stays
  self-consistent) is frozen and bound to a formal candidate in stage V1 (§3.2), together with the new
  check group of §4.4; until then this revision is development material, not an accepted kit.
- Scope: the sections of `acceptance-target.sh` (`v1160-checks`) that encoded the v1.16-v1.21 switches,
  their stand-in contract (`release/tests/test_acceptance_v1160.py`), `expected-check-ids.txt`,
  `compat-profiles.json` (version 3), `release/acceptance-impact.toml` and the harness README.
  `applicability.json` is unchanged: none of these checks has a NOT_APPLICABLE entry.
- Rule kept: every safety assertion of the old checks is kept (refusals, nothing written, planted file
  not shown or widened, staging cleanup, policy unchanged on refusal); expectations are not relaxed and no
  check is dropped. A check whose meaning changed gets a new `v122-*` id; a check whose property is the same
  keeps its id and only runs with both halves of the allowance.

### 4.1 Old → new check mapping

| Old id | New id | Change | What the new check proves |
|---|---|---|---|
| `v116-writable-publish` | `v122-writable-publish` | meaning changed: the exception now needs `accept_risk: [writable-parent]` and `--accept-risk writable-parent` | validate warns about the declaration; plan with both halves reports the change and the allowance and writes nothing; apply publishes a new file and replaces it (root, 0644, one link), notes "allowed by accept_risk writable-parent" and lists the allowance (`allowances` in JSON); audit compliant |
| — (new) | `v122-writable-half-refused` | new | declaration without the flag, flag without the declaration and neither are refused in plan (4) and apply (5); each refusal names the missing half; the run notes "declared but not enabled" / "enabled but no resource declares it" (judged in the refused apply: a refusal that ends a plan prints no run report, Phase 2-D, V0 H-3); no allowance is listed; nothing written |
| — (new) | `v122-writable-old-form-refused` | new | the top-level `allow_writable_parents` is a load error (exit 2) at validate, plan and apply (also with the flag), naming the listed directory and the new form; nothing written |
| `v116-writable-refusals` | `v116-writable-refusals` (kept) | same property; recipes declare the allowance and runs pass the flag | a mode-only change and a directory stay refused there (plan 4, apply 5) with the allowance in effect; nothing changed |
| `v116-writable-planted` | `v116-writable-planted` (kept) | same, with both halves | the planted 0600 root file: plan shows a summary only (text and JSON), `file_merge` with 0644 refused in plan and apply, the file unchanged, no canary in any output |
| `v116-writable-staging-cleanup` | `v116-writable-staging-cleanup` (kept) | same, with both halves | no `.sinter-stage.*` left after the publications |
| `v116-dnf-repository-gpgcheck-refused` | `v122-dnf-repository-package-trust-refused` | meaning changed: a refusal is no longer expected in every case | `gpgcheck: false` without the declaration is a load error (exit 2, rule package-trust) at validate and plan, also with the flag; declared without the flag: refused at plan (4) and apply (5) with "this run does not enable it" and the run note in the apply (Phase 2-D, V0 H-3) (on a host that is not DNF 4: the type's refusal); no allowance listed; nothing written. Runs on every label (the old check was in a block not run on Alma/RHEL) |
| — (new) | `v122-dnf-repository-package-trust-allowed` | new (replaces the old "never gpgcheck=0" expectation) | with both halves on DNF 4: plan reports the change and the allowance and writes nothing; apply writes the section with `gpgcheck=0` (no `gpgcheck=1`), root 0644, dnf reads it, the allowance is listed; re-apply unchanged; audit compliant; `state: absent` removes it; restored. Off DNF 4: refused, nothing written |
| `v116-crypto-policy` | `v122-crypto-policy` | meaning changed: the way back needs both halves | EL 9: `DEFAULT:NO-SHA1` set; re-apply unchanged; audit compliant; `DEFAULT` without the allowance refused ("removing it weakens the policy"); the flag alone refused ("does not declare it") in plan and apply, with the run note in the apply (Phase 2-D, V0 H-3); the declaration alone refused in plan and apply ("does not enable it"), the policy still `DEFAULT:NO-SHA1`; both halves: back to `DEFAULT` and the allowance listed. EL 10 and no-tool hosts: unchanged expectations (a policy that needs the allowance at the host's current policy is run with both halves) |
| — (new) | `v122-crypto-policy-old-form-refused` | new | `with.allow_weaker` is a load error (exit 2) at validate, plan and apply (also with the flag) with the migration sentence of safe-system-config-edit §5; the recipe declares the host's current policy, so even a product that accepted it would change nothing; policy unchanged. Every label |

Counts: 112 → 116 expected ids (3 retired, 7 added); the `v1160-checks` section 29 → 33; `compat-alma`
run checks 49 → 52 and `compat-rhel` 52 → 55 (the two dnf and two crypto `v122-*` checks run there, the
writable block stays not run there). The block `v116-dnf-repository-gpgcheck` is removed from
`compat-profiles.json`; `v116-writable` keeps its name. `acceptance-impact.toml`: the groups `file`,
`dnf-repo` and `crypto` name the new ids, and `src/allowance.rs` also selects `pkg-dnf` and
`system-config` (its checks are now in those groups).

### 4.2 Stand-in contract and DEFECT cases

The fake `sinter` of `test_acceptance_v1160.py` models: `--accept-risk` (plan/apply only; usage error
elsewhere), the resource key `accept_risk` (closed rule list), the effect only with both halves, the
refusal hints naming the missing half, `allowance_notes`, `allowances` in plan/apply JSON, the validate
warning of a `writable-parent` declaration, audit observing a writable parent without the flag, and the
three migration/load errors. Every new or changed check has a DEFECT that makes it fail
(`EachDefectFailsItsCheck`, which also requires every section check to be covered):

| DEFECT | Misbehaviour | Checks that must fail |
|---|---|---|
| `allow-declared-only` | the allowance takes effect with the declaration alone | `v122-writable-half-refused`, `v122-crypto-policy`, `v122-dnf-repository-package-trust-refused` |
| `allow-flag-only` | the allowance takes effect with the flag alone (also at load for gpgcheck) | `v122-writable-half-refused`, `v122-crypto-policy`, `v122-dnf-repository-package-trust-refused` |
| `gpgcheck-false-ok` (redefined) | `gpgcheck=0` written without any allowance | `v122-dnf-repository-package-trust-refused` |
| `package-trust-ignored` | both halves present, gpgcheck: false still refused (the v1.16-v1.21 behaviour) | `v122-dnf-repository-package-trust-allowed` |
| `writable-old-form-ok` | top-level `allow_writable_parents` silently accepted and used | `v122-writable-old-form-refused` |
| `allow-weaker-ok` (rocky9 and ubuntu2404) | `allow_weaker` silently accepted and used | `v122-crypto-policy-old-form-refused` |
| `allowance-unrecorded` | an allowance is used but not listed in the run report | `v122-writable-publish`, `v122-crypto-policy`, `v122-dnf-repository-package-trust-allowed` |
| `writable-refuse` (kept) | refused with both halves | `v122-writable-publish`, `v116-writable-staging-cleanup` |
| `crypto-weaken` (kept) | weakening accepted without the allowance | `v122-crypto-policy` |
| `refusal-other-text` (extended) | another refusal sentence off DNF 4 / without the tool | `v116-dnf-repository`, `v116-dnf-module`, `v122-crypto-policy`, `v122-dnf-repository-package-trust-allowed` |

`writable-meta`, `planted-leak` and `stage-left` keep failing their kept checks. The real-binary test
(`RealBinaryLoadsEveryRecipe`, `SINTER_ACCEPTANCE_REAL_BIN`) validates every recipe the section writes with
a built `sinter`; the load errors on purpose are `t.yaml`, `dr0.yaml`, `wo.yaml` and `cpo.yaml`.

Not verified here: the exact product sentences and exit codes on a real host (the expectations follow the
source of `work/v1.22.0`: `src/allowance.rs`, `src/targetfs.rs`, `src/dnf_repository*.rs`,
`src/cryptopol*.rs`, `src/document.rs`, and its tests); they are proven only by the V0/V1 runs.

### 4.3 What stays for V1

- Freeze the revised kit (`SHA256SUMS`, kit version) and bind it to the formal candidate (§3.2).
- Add the new check group from the V0 plan (§3.1), one VM per target, same session:
  - W: `--install-weak-deps` / `install_weak_deps` (DNF `--setopt`, true/false, CLI over recipe, approval
    mismatch, second apply no-op, nothing removed); APT `install_recommends`; refusal on audit/validate.
  - T: content rule `package-trust` for `ini_file` (`dnf.conf`, `automatic.conf`, a plugin conf) and
    `file`/`template`/`file_merge` (refused without the allowance, nothing written; accepted with both
    halves; dnf really skips the signature check); RPM macro `%_pkgverify_level`; APT `[trusted=yes]`,
    deb822 `Trusted:`, `apt.conf` `AllowInsecureRepositories`; `NetworkManager.conf` as ordinary
    configuration (SELinux labels kept).
  - A: account names with `.`; S: sysctl names with `/` and `@` file names; M: `service.masked`;
    U: `user.comment`, lock/aging without `password_hash`; B: `selinux_boolean`; N: `nm_connection`
    `mtu`/`zone` with checkpoint rollback; L: dnf lock wait.
  - C on EL 10: a weakening change that exists there (EL 10 has no `NO-SHA1` module, so
    `v122-crypto-policy` keeps the missing-module expectation on EL 10).
- EL8 stays an SSH-target record outside the matrix; DNF 5 NOT-RUN with reason.
