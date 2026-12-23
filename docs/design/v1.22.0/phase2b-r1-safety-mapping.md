# v1.22.0 Phase 2-B-R1: safety mapping for P2B-F01 (package-trust) and P2B-F02 (allowance)

- Status: **self-review (not an independent audit)**, Phase 2-B-R1 limited remediation after the independent
  audit verdict PARTIAL. Branch `work/v1.22.0-r1-safety`, base `346ddfd0` (`src/` and `tests/` identical to
  `4a4a1e66`).
- "Saved result" `INT` = the integrated run at `4a4a1e66`,
  `audit-artifacts/v1.22.0-phase2b/logs/int/cargo-test-final.log` (SHA-256
  `4bb61fc1b1620204a7f6661ccb038f5b0257d7b38662a0fb8375ec834d447b4c`, all passed). `R1` = the R1 run of the
  affected binaries on this branch (logs listed at the end). A test marked **(R1 new)** was added here for a
  GAP; it has no `INT` result.
- Design: `safe-system-config-edit.md` r2 §3 (package-trust), §4 (accept_risk), §5 (migration); DESIGN.md
  §1.5/§1.6.

## 1. P2B-F01 package-trust

Formats: DNF/YUM INI, RPM macros, APT one-line, APT deb822, apt.conf (flat and nested). Writers: `file`,
`template`, `file_merge` (`line`, `block`, `key_value`, each `present`/`absent`), `ini_file`,
`dnf_repository`. All writers reach one check: `file`/`template` call `Engine::file_present`, the partial
writers call `Engine::partial_publish` → `file_present`; `file_present` calls
`src/resources.rs:Engine::package_trust_check` when the content changes, in plan and in apply. The decision
is `src/pkgtrust.rs:new_findings` (format chosen by `format_of`, path as declared).

| Item | Implementing code | Tests that prove it | Result |
|---|---|---|---|
| 1. ordinary changes not over-refused | `pkgtrust::new_findings` (only findings the before-content lacks; true values and non-trust keys are no finding); `format_of` (only the §3.1 paths) | `tests/package_trust.rs::ordinary_edits_need_no_allowance` (dnf.conf, automatic.conf, plugins, NetworkManager.conf, `.repo`, apt.conf.d, strengthening); `pkgtrust::tests::dnf_only_new_findings_count`; `pkgtrust::tests::paths_select_the_format_with_one_component_wildcards`; **(R1 new)** `tests/package_trust.rs::ordinary_edits_of_the_other_formats_need_no_allowance` (RPM macros, one-line list, deb822 whole file keeping an existing weak stanza, template dnf.conf, nested apt.conf with true values) | INT pass; R1 pass. GAP (RPM/APT one-line/deb822/template ordinary edits) closed |
| 2. weakening handled consistently in the defined scope | `pkgtrust::dnf_findings`, `rpm_findings`, `apt_one_line_findings`, `deb822_findings`, `apt_conf_findings`; refusal/allowance in `Engine::package_trust_check`; `dnf_repository` load-time `dnf_repository::check_trust_declaration` and run-time `dnf_repository_engine::run_dnf_repository` (enable-unchecked rule) | `tests/package_trust.rs::dnf_ini_with_every_writer` (file, template, ini_file, file_merge line/block), `::rpm_and_apt_formats` (file_merge key_value, RPM, one-line, deb822, apt.conf nested), `::a_repo_file_and_dnf_repository`, `::dnf_repository_generated_content`, `::dnf_repository_literal_false_is_decided_at_load`, `::dnf_repository_enabling_an_unchecked_repository_needs_the_allowance`, `::unparsable_apt_configuration_naming_a_trust_key_needs_the_allowance`; unit `pkgtrust::tests::{dnf_false_values_are_findings_and_true_ones_are_not, dnf_unreadable_parts_naming_a_trust_key_are_findings, rpm_levels, apt_one_line_options, apt_deb822_fields, apt_conf_flat_nested_and_unparsable}`; `tests/dnf_repository.rs::{invalid_declarations_are_rejected_when_the_recipe_is_loaded, enabling_an_unchecked_repository_is_refused_in_plan_and_apply}` | INT pass; R1 pass |
| 3. whole-file vs partial edit, same decision | one check for every writer (`file_present` → `package_trust_check`); identical location text per finding | adding a weak key: `dnf_ini_with_every_writer` (same `[main] <key>` location for file/template/ini_file/file_merge); removing a true key: **(R1 new)** `tests/package_trust.rs::removing_a_true_key_is_decided_alike_by_every_writer` (file, template, ini_file `state: absent`, file_merge line `state: absent`, and the whole `[main]` removed) | INT pass (adding); R1 pass. GAP (removal had a unit test only) closed; **defect D-1 found and fixed** (§3) |
| 4. before-content unavailable | `Engine::package_trust_check`: absent → `None`; partial edits use the bytes they read; size > `PARTIAL_EDIT_MAX_BYTES` (256 KiB) or `content_withheld` → `None`; read error → `None`; `ErrorKind::Indeterminate` → the error; `new_findings` with `None` treats every after-finding as new and skips the removed-key check | absent: `weakening` cases with `before = None` (`a_repo_file_and_dnf_repository`, RPM, deb822, broken apt.conf); **(R1 new)** `tests/package_trust.rs::a_content_before_that_cannot_be_read_counts_as_empty` (control readable → ordinary; > 256 KiB → refused in plan and apply; `cat` failing → refused at apply; indeterminate read → error naming the lost read, not a package-trust refusal, nothing written) | INT pass (absent); R1 pass. GAP (too large/unreadable/indeterminate) closed. **withheld** (directory others can write to, with writable-parent) : **GAP remains** (same code branch as "too large"; not separately tested); removal undetectable when unavailable = documented limit L-8 |
| 5a. deletion of a key / section / file | key: `dnf_removed_true_keys`; section: repository sections are not a finding, `[main]` is (R1 fix D-1); file: `file_absent` has no trust check | key: `pkgtrust::tests::dnf_only_new_findings_count`, **(R1 new)** `removing_a_true_key_is_decided_alike_by_every_writer`; section: `dnf_only_new_findings_count` (repo section removed → none; **R1 new** cases `[main]` removed / emptied file → finding); file deletion: none | Key/section: R1 pass. **File deletion: not a finding (limit L-7, Owner item OD-R1-1); no test pins it** |
| 5b. unparsable content | `unparsable()` findings in each parser ("cannot tell" is a finding when a trust word is named) | `pkgtrust::tests::{dnf_unreadable_parts_naming_a_trust_key_are_findings, rpm_levels (%define), apt_one_line_options (unbalanced), apt_deb822_fields (broken stanza), apt_conf_flat_nested_and_unparsable (#include, unterminated)}`; `tests/package_trust.rs::unparsable_apt_configuration_naming_a_trust_key_needs_the_allowance` | INT pass |
| 5c. path normalisation | `paths::validate_path` at load for every writer (`model.rs` `file`/`template`/`file_merge`/`ini_file` path, `dnf_repository::check_identifier` for `file`); `format_of` compares the literal path, `*` is one component, suffix and case as the package manager reads them | `paths::tests::rejects_bad_paths`; `pkgtrust::tests::paths_select_the_format_with_one_component_wildcards` (+ **R1** case and suffix cases: `A.REPO`, `/etc/DNF/…`, `.LIST`, `.Sources`, subdirectories, `.repo` under libdnf5.conf.d); **(R1 new)** `tests/package_trust.rs::trust_paths_that_are_not_normalised_are_refused_at_load` (`//`, `/./`, `/../`, trailing `/` for 4 writers; `dnf_repository` `file` with `//` or a subdirectory) | INT pass; R1 pass. GAP closed |
| 5d. symlinked path | `file_present` refuses a symlink at the path; the parent walk (`targetfs`) refuses a symlinked parent | `tests/dnf_repository.rs::a_symlink_at_the_repository_file_is_refused_and_not_followed`; **(R1 new)** `tests/package_trust.rs::a_symlinked_trust_directory_is_not_followed` (refused, nothing written at the link target; the link target path itself is ordinary = limit L-3) | INT pass; R1 pass |
| 5e. consistency with existing settings | finding ids per section/key, source entry (type+URI+suite), deb822 entry (types/uris/suites), apt.conf key path: an existing weak setting kept is not new | `pkgtrust::tests::{dnf_only_new_findings_count, rpm_levels (unchanged weak), apt_one_line_options (moved entry)}`; `ordinary_edits_need_no_allowance` (`pt-ok-repo`, `pt-ok-apt`); **(R1 new)** `ordinary_edits_of_the_other_formats_need_no_allowance` | INT pass; R1 pass |
| 6. plan and apply consistent | the same `package_trust_check` in both modes; apply computes the content it publishes from its own read (partial edits re-verify the digest before publishing: `file_present`, "changed since it was read") | `weakening` (plan refused with plan wording, apply refused, file unchanged; allowed in both with the allowance; second apply no change); `dnf_repository_generated_content` (plan and apply); `tests/dnf_repository.rs::{a_file_replaced_between_observation_and_publication_is_not_overwritten, a_same_size_in_place_change_after_the_read_is_refused_by_content}`; **(R1 new)** `tests/package_trust.rs::apply_decides_on_the_content_it_publishes` (plan: no change; host changed; apply refused, nothing written) | INT pass; R1 pass. GAP closed |
| 7. no secret values in errors/records | `Finding` carries location (section/key, `line N`/`stanza N` + option, key path) and fixed wording only; `describe`; sensitive resource → `describe(…, None)` (no path); `dnf_repository_engine::refused` withholds details of a sensitive resource; `AllowanceUse::text/to_json` sanitise | `pkgtrust::tests::describe_names_no_value`; `tests/package_trust.rs::a_sensitive_resource_shows_the_key_only` (no path, no canary in refusal or allowance listing); canary checks in `weakening`, `a_repo_file_and_dnf_repository`, `dnf_repository_generated_content`; `tests/dnf_repository.rs::{a_resource_declared_sensitive_withholds_the_details_of_a_refusal, a_sensitive_value_never_appears_in_plan_apply_or_audit_output, credentials_already_in_the_file_never_appear_in_any_output}` | INT pass |

## 2. P2B-F02 allowance (`accept_risk` + `--accept-risk`)

| Item | Implementing code | Tests | Result |
|---|---|---|---|
| both halves required | `allowance::AllowState::of`; `engine.rs:Engine::{allowance_state, use_allowance, allowance_hint}`; `allowance::refusal_hint`, `run_notes` | `allowance::tests::{state_and_hints_name_the_missing_half, run_notes_report_both_halves}`; `tests/package_trust.rs` `weakening` (every case: neither, declared only, flag only, both); `tests/writable_parents.rs::the_allowance_needs_both_halves`; `tests/crypto_policy.rs::the_allowance_needs_the_declaration_and_the_run_flag_and_is_listed` | INT pass |
| scoped to resource and rule | `use_allowance` reads `res.accept_risk` of the resource being run; one `RiskRule` per check site (`resources.rs:package_trust_check`, `cryptopol_engine.rs:crypto_policy_waive`, `targetfs.rs:check_parent_stat`) | `tests/writable_parents.rs::{a_bundle_recipe_never_gets_another_recipes_allowance, loading_a_declaration_warns_once_per_resource}`; **(R1 new)** `tests/package_trust.rs::the_allowance_is_scoped_to_its_resource_and_rule` (all three flags; a resource declaring writable-parent is still refused by package-trust, naming the missing declaration; only the declaring resource's use is listed) | INT pass; R1 pass. GAP (rule scoping and per-resource in one recipe) closed |
| unknown rule id refused | `allowance::parse_declaration`, `parse_flags`; `main.rs:accept_risk_flags` | `allowance::tests::{ids_round_trip_and_the_list_is_closed, declaration_is_a_literal_list_of_known_ids_for_the_type, flags_are_known_ids}`; `tests/accept_risk_cli.rs::an_unknown_rule_is_a_usage_error_listing_the_valid_rules`; `tests/crypto_policy.rs::the_declaration_is_refused_on_other_types_and_handlers` | INT pass |
| wrong resource type / handler refused | `parse_declaration` (`RiskRule::types`); `document.rs:parse_resource`, `parse_handler` ("not allowed on a handler"); no expressions | `allowance::tests::declaration_is_a_literal_list_of_known_ids_for_the_type`; `tests/crypto_policy.rs::{the_declaration_is_refused_on_other_types_and_handlers, a_policy_from_a_variable_is_checked_at_load_and_the_flag_cannot_be_one}` | INT pass |
| plan display and approval digest match the allowance | `output.rs` (text line, JSON `allowances`); `approved_plan.rs:frozen_part` (declared list, only when present) and `applied_body` (`accept_risk_enabled` = declared ∩ flags, only when present) | `weakening` (plan text/JSON line naming the location); `tests/writable_parents.rs::the_allowance_needs_both_halves` (text and JSON); `approved_plan::tests::the_allowance_is_bound_only_when_present` | INT pass. Note: the digest binds the *enabled* set; which finding the allowance is used for is recomputed at apply on the host content (limit L-12) |
| apply with other flags or declaration refused before change | applied-digest comparison before dispatch (`approved_plan_mismatch`) | `approved_plan::tests::the_allowance_is_bound_only_when_present` (flags differ, both directions, nothing written); **(R1 new)** `approved_plan::tests::a_declaration_changed_after_approval_is_refused_before_any_write` (declaration removed / added with the same flags, nothing written) | INT pass; R1 pass. GAP (declaration change) closed |
| MCP boundary | `mcp.rs:check_mcp_manifest_authority` (by key, before load) and `check_mcp_model_authority` (after load), `accept_risk_refused`; MCP never calls `with_accept_risk` | `tests/mcp.rs::allow_writable_parents_and_accept_risk_are_refused_by_every_manifest_tool`; `mcp::boundary_tests::refused_manifests_never_reach_the_host` (`src/mcp_boundary_tests.rs`) | INT pass; R1 pass |
| tunnel boundary | `operate/policy.rs:value_refusals` ("not accepted through the tunnel") plus the MCP manifest check the request passes | `operate::tests::accept_risk_is_refused_through_the_tunnel` | INT pass; R1 pass |
| serve / runner never enable a rule | only `main.rs` (`sinter plan`/`apply`) calls `Engine::with_accept_risk`; `accept_risk_flags` refuses audit | `allowance::tests::only_the_terminal_cli_enables_a_rule` (source scan); `tests/accept_risk_cli.rs::{audit_refuses_the_flag_before_any_contact, other_commands_do_not_have_the_flag, the_help_of_plan_and_apply_names_the_flag}` | INT pass. NON-BLOCKER: the scan is textual (skips files with `test` in the path, matches four spellings); a new constructor spelling would not be seen |
| migration from `allow_weaker` / `allow_writable_parents` | `cryptopol.rs:check_removed_fields` (`ALLOW_WEAKER_MIGRATION`); `document.rs:writable_parents_migration` | `tests/crypto_policy.rs::{invalid_declarations_are_rejected_at_load, a_policy_from_a_variable_is_checked_at_load_and_the_flag_cannot_be_one}`; `tests/writable_parents.rs::{the_removed_field_is_a_load_error_naming_the_paths_and_the_new_form, a_bundle_recipe_never_gets_another_recipes_allowance}` (bundle field refused); MCP: `allow_writable_parents_and_accept_risk_are_refused_by_every_manifest_tool` | INT pass |
| recipes without allowances unaffected | declared part and applied body add keys only when present | `approved_plan::tests::the_allowance_is_bound_only_when_present` (key list of the declared part unchanged; flags do not change the digest of an undeclared resource; no new report keys) | INT pass |

## 3. Defect found and fixed in R1

**D-1 (P2B-F01 items 3/5): removing the whole `[main]` section dropped its true trust keys without a
finding.** `dnf_removed_true_keys` skipped every section that the after-content no longer has. For a repository
section that is right (the repository goes), but `[main]` of `dnf.conf`/`yum.conf`/a libdnf5 drop-in holds the
defaults of every repository: a `file`/`template` writing `/etc/dnf/dnf.conf` without `[main]` (or emptied) was
ordinary, while the same file with an empty `[main]` was refused (design §3.3: "Removing a DNF key … that was
true is a finding"). Fix (`src/pkgtrust.rs`, `dnf_removed_true_keys`): a `[main]` that is gone counts as all its
true trust keys removed; repository sections are unchanged. Negative control: with the fix reverted, the new
unit case and `removing_a_true_key_is_decided_alike_by_every_writer` fail (logs `negctl-*.log`); with the fix,
they pass. No other behaviour changes: `[main]` without a true trust key may still go.

## 4. Guarantee scope and limits of package-trust

package-trust is **not a guarantee of OS-wide package trust.** It is a content rule applied by Sinter's own file
writers to the exact paths of design §3.1, for the settings of §3.2. What it guarantees, in Sinter's own
decision (fake-target tests): a `file`, `template`, `file_merge`, `ini_file` or `dnf_repository` change of one of
those paths that adds a §3.2 finding (or removes a true DNF trust key, including through removing `[main]`) is
refused without the allowance in plan and again in apply on the content it publishes, and the refusal names the
location and the rule, never a value. Limits:

- **L-1 Paths outside §3.1** are ordinary configuration: e.g. `/usr/share/dnf5/**`, `/usr/lib/rpm/macros.d/*`,
  `~/.rpmmacros`, `/etc/dnf/vars/*`, `/etc/dnf/plugins/*`, `/etc/pki/rpm-gpg/*`, `/etc/apt/trusted.gpg.d/*`,
  `/etc/apt/keyrings/*`, `/etc/apt/preferences.d/*`, files in subdirectories, `*.repo` with other case or
  suffix, and a `reposdir=`/`Dir::Etc::*` setting that points the package manager elsewhere.
- **L-2 Indirection is not followed**: apt.conf `#include` (a file with `#include` and no trust word is no
  finding; the included file is checked only if it is itself a §3.1 path), `#clear`, DNF `$variables` in a trust
  value (a finding "cannot read", but changing the variable's file is not), the `APT_CONFIG` environment.
- **L-3 Aliases**: the rule decides by the declared path. A symlinked §3.1 trust directory is refused by the
  parent walk; since R1 (`78a730bb`) the refusal says that the path is a package trust configuration directory,
  to replace the symbolic link with a real directory and manage the files at this path, and that the path the
  link resolves to is outside Sinter's package trust check (`pkgtrust::is_trust_dir`; other directories keep
  "use the path the symlink resolves to"; `a_symlinked_trust_directory_is_not_followed` and
  `tests/plan_apply_consistency.rs` pin both texts). A recipe that declares the resolved path itself is
  ordinary configuration (not a §3.1 path), and bind mounts and hard links made by other means are not seen.
- **L-4 Settings outside §3.2** are not findings: `gpgkey`/`signed-by` changes, `baseurl` over http,
  `sslcacert`, `%_pkgverify_flags`, `Acquire::Check-Valid-Until`, `APT::Authentication::TrustCDROM`, dpkg
  `--force-*` options, pinning, adding keys.
- **L-5 Other writers** are not covered: `link` (a link created in `/etc/yum.repos.d`), `command`, `package`
  (a package that installs a `.repo` file), plugins, restore and backup paths, anything outside Sinter.
- **L-6 Interpretation differences**: Sinter lower-cases DNF/APT key and option names, checks every name in
  `apt.conf.d` (APT ignores some), and checks `Enabled: no` deb822 stanzas; these err on the refusing side. How
  DNF 4/5, RPM and APT really read the result is a V0 item.
- **L-7 Deleting a file** (`state: absent` of `file`/`template`) is not a finding even when the file held true
  trust keys (e.g. `dnf.conf` `gpgcheck=1`, a `repos.override.d` file); removing a section of a
  `repos.override.d` file is not a finding either (Owner item OD-R1-1).
- **L-8 Before-content unavailable** (absent, larger than 256 KiB, withheld in a directory others can write to,
  unreadable) counts as empty: every after-finding is new (refusing side), but the removal of a true key is then
  **not detected**. An indeterminate read is an error. A whole-file writer's read that returns fewer bytes than
  the file has (exit 0) is used as it is; it can only make findings look new or hide a removal.
- **L-9 `dnf_repository` is stricter than the content rule**: it also refuses enabling a repository whose
  section has no `gpgcheck=1`; `ini_file`/`file_merge`/`file` setting `enabled=1` on such a section is ordinary
  (existing weak settings the change does not touch never block it, §3.3).
- **L-10 An unparsable after-content without a trust word**: the removed-key check needs both contents parsable;
  a broken DNF file that also dropped `gpgcheck=1` gives no finding (DNF itself refuses such a file).
- **L-11 Whole-file writes** read the before-content once for the check; it is not re-verified at publication
  (it only decides which findings are "existing"; what is published is the declared content). Partial edits
  re-verify the content digest before publishing.
- **L-12 Approval binding** covers the declaration and the enabled flags, not the findings: an approved apply
  recomputes the findings on the host content at apply and may use the allowance for a finding plan did not list
  (the apply report lists what was used).

## 5. Real-host items (V0)

V0-PT-1 DNF 4 reads `gpgcheck`/`pkg_gpgcheck`/`repo_gpgcheck`/`localpkg_gpgcheck`/`sslverify` with the value
words and case Sinter assumes, and the defaults that apply when `[main]` or a key is removed (EL8, EL9 and EL10
targets; the DNF version actually installed is recorded in V0). DNF 5 is not in V0 (no V0 target has it, see
`v0-plan.md` §4): its reading stays not verified and no DNF 5 support is claimed (N/A). V0-PT-2
`repos.override.d` and `libdnf5.conf.d` precedence only where the installed DNF reads those directories
(otherwise N/A with the version recorded). V0-PT-3 RPM `%_pkgverify_level`
default per distribution and the `%{_pkgverify_level}` spelling. V0-PT-4 APT one-line option and deb822 field
parsing (case, `trusted=yes`, `Enabled: no`), `apt.conf.d` file-name ignore rules, nested scopes, `#include`,
`#clear`. V0-PT-5 `dnf_repository` with `gpgcheck: false` plus the allowance installs from an unsigned
repository; APT `[trusted=yes]` refused/allowed. V0-PT-6 SELinux labels of edited trust files are kept.
V0-PT-7 a symlinked `/etc/yum.repos.d` (refusal wording, L-3).

## 6. Remaining GAPs, Owner items, logs

- GAP remaining: item 4 "withheld" has no dedicated test (same branch as "too large", which is tested).
- Owner items: **OD-R1-1** whether deleting a trust file (`state: absent`) or a `repos.override.d` section that
  holds true keys should become a finding (would refuse ordinary deletions without the allowance; not changed in
  R1). **OD-R1-2** whether the symlink refusal wording should stop pointing at the resolved path for §3.1
  directories (L-3), or `link` should be added to the package-trust writers (L-5).
  Resolved by the integrator as a minimal wording fix (no rule change): for a §3.1 directory the refusal now
  says to replace the link with a real directory and that the resolved path is outside the check
  (`pkgtrust::is_trust_dir`, `targetfs` parent check; asserted in `a_symlinked_trust_directory_is_not_followed`).
  Adding `link` to the writers (L-5) stays open.
- Owner decisions after the R1 audit (2026-12-22, `SINTER_V1220_PHASE2_B_R1_INDEPENDENT_AUDIT_CONDITIONAL_GO`;
  no separate R2 step): **OD-R1-1** deleting a trust file (`state: absent`) or a `repos.override.d` section is
  not refused across the board; the current rule stays (no finding, L-7) and its limit is stated here and in
  `safe-system-config-edit.md` §3.5. Any additional measure needs concrete grounds (a real-host case where a
  deletion weakens checking unnoticed) and a compatibility analysis first; none is proposed for v1.22.0.
  **OD-R1-2b** adding `link` to the package-trust writers (L-5) is tracked in the future-feature register and
  not implemented in V0. **OD-R1-3** converter note for the generic `package` module: implemented as the
  conditional note `package_weak_deps_backend_unknown` (`ansible-convert.md` §5.18). **OD-R1-4** fixed words
  such as `false` in a converter detail are allowed only where accurate and not mistakable for the conversion
  result (`ansible-convert.md` §5.18).
- R1 logs (`<CODEX_ROOT>/tmp/v1220-phase2b-r1/logs/safety/`, copied to the evidence area by the integrator):
  `test-<binary>-3.log`, `lib-<module>-3.log`, `fmt-check-3.log`, `clippy-3.log`, `negctl-*.log`, final runs
  `*-final.log`.
