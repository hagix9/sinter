//! Deterministic platform/backend selection and dnf-behavior tests.
//!
//! These tests run against a scripted in-process target (FakeTarget) so they
//! exercise the production engine/model/targetfs/result path on any host,
//! without requiring a real Rocky Linux machine. Real-host behavior still
//! requires the documented Rocky 9 x86_64 validation run.
mod common;

use common::*;
use sinter::engine::{AggregateStatus, Mode};
use sinter::error::ErrorKind;
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::model::load_model;
use sinter::result::{Change, Disposition, Execution, Verification};

fn pkg_recipe(dir: &std::path::Path, name: &str, state: &str) -> std::path::PathBuf {
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: {}\n      state: {}\n",
            name, state
        ),
    )
}

fn commands_with<'a>(
    report: &'a sinter::engine::RunReport,
    prog: &str,
) -> Vec<&'a sinter::executor::CommandRecord> {
    report
        .commands
        .iter()
        .filter(|c| c.program == prog)
        .collect()
}

#[test]
fn ubuntu_target_selects_apt_backend() {
    let dir = trusted_root("plat-ubuntu");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(&recipe, Mode::Plan, false, FakeTarget::ubuntu2404());
    let p = find(&r, "p");
    // Absent package on apt platform plans a change without mutation.
    assert_eq!(p.change, Change::Changed);
    assert!(!commands_with(&r, "/usr/bin/dpkg-query").is_empty());
    assert!(commands_with(&r, "/usr/bin/rpm").is_empty());
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
    assert_eq!(mutation_command_count(&r), 0);
}

#[test]
fn rocky9_target_selects_dnf_backend() {
    let dir = trusted_root("plat-rocky");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(&recipe, Mode::Plan, false, FakeTarget::rocky9());
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert!(!commands_with(&r, "/usr/bin/rpm").is_empty());
    assert!(commands_with(&r, "/usr/bin/dpkg-query").is_empty());
    assert_eq!(r.facts.os_family, "redhat");
    assert_eq!(mutation_command_count(&r), 0);
}

#[test]
fn unsupported_os_with_package_resource_fails_safely() {
    let dir = trusted_root("plat-unsupported");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let err = match try_run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::unsupported()) {
        Err(e) => e,
        Ok(_) => panic!("package recipe on unsupported OS must not run"),
    };
    // Capability error, not a silent backend guess.
    assert_eq!(err.kind, ErrorKind::Connect);
    assert!(
        err.message.contains("no supported package manager"),
        "unexpected error: {}",
        err.message
    );
}

#[test]
fn unsupported_os_without_package_resources_still_runs() {
    // A recipe that never manages packages must not require a package
    // backend: non-package recipes keep working on unrecognized platforms.
    let dir = trusted_root("plat-unsupported-nopkg");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/true\n",
    );
    // The command program must be declared executable on the target; an
    // undeclared program would fail deterministically rather than fake
    // success (audit P1-05).
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        false,
        FakeTarget::unsupported().with_executable("/bin/true"),
    );
    assert_success(&r);
}

#[test]
fn supported_family_missing_dnf_is_capability_error() {
    let dir = trusted_root("plat-nodnf");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.executables.remove("/usr/bin/dnf");
    let err = match try_run_recipe_fake(&recipe, Mode::Apply, false, t) {
        Err(e) => e,
        Ok(_) => panic!("missing dnf must be a capability error"),
    };
    assert_eq!(err.kind, ErrorKind::Connect);
    assert!(err.message.contains("/usr/bin/dnf"), "err: {}", err.message);
}

#[test]
fn dnf_observes_absent_and_installs() {
    let dir = trusted_root("plat-dnf-install");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::rocky9());
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Succeeded);
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.verification, Verification::Verified);
    let dnf = commands_with(&r, "/usr/bin/dnf");
    // DESIGN §27: snapshot completeness check, repository enumeration,
    // transaction dry-run, native download-only payload transport, then
    // the strictly cache-only install mutation against the snapshot.
    assert_eq!(dnf.len(), 5);
    // Every snapshot-dispatched dnf call begins with the completion-cache
    // plugin disabled: that plugin writes a live-cache packages.db even with
    // a private cachedir (tests/remediation_r2.rs scope test).
    const DISABLE_COMPLETION_CACHE: &str = "--disableplugin=generate_completion_cache";
    assert_eq!(
        dnf[0].args,
        vec![
            DISABLE_COMPLETION_CACHE,
            "-C",
            "--setopt=cachedir=/var/tmp/sinter-dnf.fakesnap",
            "--setopt=*.skip_if_unavailable=0",
            "repoquery",
            "--queryformat",
            "%{name}",
            "nano"
        ]
    );
    assert_eq!(
        dnf[1].args,
        vec![DISABLE_COMPLETION_CACHE, "-C", "repolist", "-v"]
    );
    assert_eq!(
        dnf[2].args,
        vec![
            DISABLE_COMPLETION_CACHE,
            "-C",
            "--setopt=cachedir=/var/tmp/sinter-dnf.fakesnap",
            "--setopt=*.skip_if_unavailable=0",
            "install",
            "--assumeno",
            "nano"
        ]
    );
    // Payload transport is native dnf/librepo against the snapshot
    // cachedir: exact NEVRA operands only, metadata expiry pinned so the
    // prepared metadata stays authoritative, payloads retained for the
    // cache-only install. `-C` cannot appear here — it would block the
    // payload transfer itself.
    assert_eq!(
        dnf[3].args,
        vec![
            DISABLE_COMPLETION_CACHE,
            "--setopt=cachedir=/var/tmp/sinter-dnf.fakesnap",
            "--setopt=*.metadata_expire=-1",
            "--setopt=*.skip_if_unavailable=0",
            "--setopt=*.keepcache=1",
            "-y",
            "install",
            "--downloadonly",
            "nano-1.0-1.el9.x86_64"
        ]
    );
    // The mutation is cache-only against the snapshot: it cannot fetch
    // repository metadata — the payload was prefetched into it.
    assert_eq!(
        dnf[4].args,
        vec![
            DISABLE_COMPLETION_CACHE,
            "-C",
            "--setopt=cachedir=/var/tmp/sinter-dnf.fakesnap",
            "--setopt=*.skip_if_unavailable=0",
            "-y",
            "install",
            "nano"
        ]
    );
    // Every dnf invocation is cache-only or repo-disabled except the one
    // payload-transport call, which pins metadata expiry instead of `-C`:
    // no process can refresh repository metadata.
    assert!(dnf
        .iter()
        .all(|c| c.args.iter().any(|a| a == "-C") || c.args.iter().any(|a| a == "--downloadonly")));
    let dl = dnf
        .iter()
        .find(|c| c.args.iter().any(|a| a == "--downloadonly"))
        .expect("a payload transport call");
    assert!(dl.args.iter().all(|a| a != "-C"));
    assert!(dl.args.iter().any(|a| a == "--setopt=*.metadata_expire=-1"));
    // Snapshot lifecycle: created, the live cache root enumerated (children
    // only, so the private root's own 0700 metadata is never a copy target),
    // populated, listed, the copied payloads enumerated and discarded, payloads
    // downloaded natively then enumerated and rpm-verified, removed (R4-A04).
    assert_eq!(commands_with(&r, "/usr/bin/mktemp").len(), 1);
    assert_eq!(commands_with(&r, "/usr/bin/cp").len(), 1);
    // The four enumerations, in order: the live cache root's children, the
    // snapshot's per-repository layout, the copied payloads to discard, and
    // the payloads the transport placed.
    let finds = commands_with(&r, "/usr/bin/find");
    assert_eq!(finds.len(), 4);
    assert!(
        finds[2].args.iter().any(|a| a == "-print0") && finds[2].args.iter().any(|a| a == "*.rpm"),
        "the third enumeration is the NUL-framed copied-payload listing: {:?}",
        finds[2].args
    );
    assert!(
        finds[3].args.iter().any(|a| a == "*.rpm") && !finds[3].args.iter().any(|a| a == "-print0"),
        "the fourth enumeration is the line-framed payload listing: {:?}",
        finds[3].args
    );
    assert_eq!(commands_with(&r, "/usr/bin/mkdir").len(), 1);
    // No explicit fetcher is ever dispatched: librepo owns the transfer.
    assert!(commands_with(&r, "/usr/bin/curl").is_empty());
    assert!(commands_with(&r, "/usr/bin/wget").is_empty());
    // The downloaded payload was identity-verified by rpm before install.
    let qp = commands_with(&r, "/usr/bin/rpm");
    assert!(qp.iter().any(|c| c.args.iter().any(|a| a == "-qp")
        && c.args
            .last()
            .map(|a| a.ends_with("/baseos-cafebabecafebabe/packages/nano-1.0-1.el9.x86_64.rpm"))
            .unwrap_or(false)));
    // The identity query must not verify signatures: rpm warns NOKEY on stderr for a payload signed with a key
    // that is not in the rpm database (found on a real host: CentOS NFV SIG Open vSwitch), and the stderr guard
    // would then refuse the install. Regression for that real-host failure.
    for c in qp.iter().filter(|c| c.args.iter().any(|a| a == "-qp")) {
        assert!(
            c.args.iter().any(|a| a == "--nosignature"),
            "payload identity query without --nosignature: {:?}",
            c.args
        );
    }
    assert_eq!(commands_with(&r, "/usr/bin/rm").len(), 1);
    // Observation used rpm -q, never dpkg-query.
    assert!(commands_with(&r, "/usr/bin/dpkg-query").is_empty());
}

#[test]
fn dnf_observes_present_and_is_unchanged() {
    let dir = trusted_root("plat-dnf-present");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        false,
        FakeTarget::rocky9().with_package("nano"),
    );
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::None);
    // No dnf mutation was dispatched on an already-satisfied target.
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
    assert_eq!(mutation_command_count(&r), 0);
}

#[test]
fn dnf_removes_installed_package() {
    let dir = trusted_root("plat-dnf-remove");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let r = run_recipe_fake(
        &recipe,
        Mode::Apply,
        false,
        FakeTarget::rocky9().with_package("nano"),
    );
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.verification, Verification::Verified);
    // Removal never asks dnf for a removal set: rpm removes exactly the
    // installed package's own NEVRA, after a dry-run of the same operand, and
    // runs under dnf's lock so a dnf transaction cannot overlap it.
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
    let rpm = commands_with(&r, "/usr/bin/rpm");
    let test: Vec<_> = rpm
        .iter()
        .filter(|c| c.args.iter().any(|a| a == "--test"))
        .collect();
    assert_eq!(test.len(), 1);
    assert_eq!(
        test[0].args,
        vec!["-e", "--test", "--", "nano-1.0-1.el9.x86_64"]
    );
    let erase = commands_with(&r, "/usr/bin/sh");
    assert_eq!(erase.len(), 1);
    assert_eq!(
        erase[0].args.last().map(String::as_str),
        Some("nano-1.0-1.el9.x86_64")
    );
    assert!(erase[0].args[1].contains("/usr/bin/rpm' -e -- \"$1\""));
}

#[test]
fn dnf_absent_already_absent_is_unchanged() {
    let dir = trusted_root("plat-dnf-already-absent");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::rocky9());
    assert_success(&r);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::None);
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
    assert_eq!(mutation_command_count(&r), 0);
}

#[test]
fn dnf_unusable_metadata_cache_fails_closed() {
    // DESIGN §27: when the snapshot completeness check fails and the
    // automatic metadata refresh cannot make the cache complete, the mutation
    // is never attempted — dnf must not fall back to retrieving metadata
    // during the install. Nothing was mutated, so the truth is Failed/None,
    // not Possible.
    let dir = trusted_root("plat-dnf-nocache");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n  - id: marker\n    type: command\n    with:\n      program: /bin/touch\n      args: [/tmp/plat-dnf-nocache-marker]\n",
    );
    let mut t = FakeTarget::rocky9();
    t.probe_completion = Some(Completion::Exited(1));
    t.dnf_makecache_output = Some(Output {
        completion: Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"Error: Failed to download metadata for repo 'baseos'\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    });
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert_eq!(p.verification, Verification::NotPerformed);
    let reason = p.reason.as_deref().unwrap_or("");
    // DNF-09: the refresh failed with dnf's own repository error, which is
    // reported as such.
    assert!(
        reason.contains("could not download the metadata of repository baseos"),
        "{}",
        reason
    );
    // The check ran, the refresh was attempted exactly once, and the re-check
    // failed; no install/remove was dispatched.
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(
        dnf.iter()
            .filter(|c| c.args.iter().any(|a| a == "makecache"))
            .count(),
        1
    );
    assert!(dnf.iter().any(|c| c.args.iter().any(|a| a == "repoquery")));
    assert!(dnf
        .iter()
        .all(|c| !c.args.iter().any(|a| a == "install" || a == "remove")));
    let marker = find(&r, "marker");
    assert_eq!(marker.disposition, Disposition::BlockedByFailFast);
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn dnf_missing_repodata_with_failed_refresh_blocks_mutation() {
    // Case B: an enabled repo without cached repodata makes the snapshot
    // unusable; Sinter refreshes the host's metadata cache once, and when
    // that cannot establish the metadata it fails closed before any package
    // mutation (DESIGN §27). The automatic refresh itself is exercised in
    // tests/dnf_metadata_refresh.rs.
    let dir = trusted_root("plat-dnf-norepodata");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.dnf_repos[0].repodata_cached = false;
    t.dnf_makecache_output = Some(Output {
        completion: Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"Error: Failed to download metadata for repo 'baseos'\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    });
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert_eq!(p.verification, Verification::NotPerformed);
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(
        dnf.iter()
            .filter(|c| c.args.iter().any(|a| a == "repoquery"))
            .count(),
        1
    );
    assert_eq!(
        dnf.iter()
            .filter(|c| c.args.iter().any(|a| a == "makecache"))
            .count(),
        1
    );
    assert!(dnf.iter().all(|c| !c.args.iter().any(|a| a == "install")));
    // The first snapshot was cleaned up before the refresh; the refresh
    // failed, so no second snapshot was created.
    assert_eq!(commands_with(&r, "/usr/bin/rm").len(), 1);
}

#[test]
fn dnf_missing_mirrorlist_blocks_mutation() {
    // An enabled mirror-resolving repo whose mirror list is absent from the
    // snapshot would re-resolve over the network during install — the
    // mutation must fail closed even though repodata checks passed.
    let dir = trusted_root("plat-dnf-nomirror");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.dnf_repos[0].mirrorlist_cached = false;
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert_eq!(p.verification, Verification::NotPerformed);
    let reason = p.reason.as_deref().unwrap_or("");
    assert!(reason.contains("not locally complete"), "{}", reason);
    // No install mutation was dispatched; repodata check + repolist ran.
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(dnf.len(), 2);
    assert!(!dnf.iter().any(|c| c.args.iter().any(|a| a == "install")));
    assert_eq!(commands_with(&r, "/usr/bin/rm").len(), 1);
}

#[test]
fn dnf_payload_download_failure_blocks_mutation() {
    // The native payload transport failed: the transaction's payloads were
    // not fetched — fail closed rather than let the cache-only mutation
    // reach for the network.
    let dir = trusted_root("plat-dnf-dlfail");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.dnf_downloadonly_output = Some(sinter::executor::Output {
        completion: Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"Error: Transaction failed\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    });
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert_eq!(p.verification, Verification::NotPerformed);
    let reason = p.reason.as_deref().unwrap_or("");
    // DNF-09: an unclassified download failure is reported as a download
    // failure, not as incomplete metadata.
    assert!(
        reason.contains("could not download the packages required for nano"),
        "{}",
        reason
    );
    // No install mutation was dispatched; check + repolist + dry-run +
    // the failed download-only ran.
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(dnf.len(), 4);
    assert_eq!(commands_with(&r, "/usr/bin/rm").len(), 1);
}

#[test]
fn dnf_missing_payload_blocks_mutation() {
    // The download-only transport exited successfully but the expected
    // payload never landed in the snapshot — the frozen transaction set is
    // not satisfied, so the mutation must never run.
    let dir = trusted_root("plat-dnf-nopayload");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.snap_rpm_listing = Some(String::new());
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert_eq!(p.verification, Verification::NotPerformed);
    let reason = p.reason.as_deref().unwrap_or("");
    assert!(reason.contains("missing"), "{}", reason);
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(dnf.len(), 4);
    assert_eq!(commands_with(&r, "/usr/bin/rm").len(), 1);
}

#[test]
fn dnf_failure_reports_failed_possible_and_stops() {
    let dir = trusted_root("plat-dnf-fail");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n  - id: marker\n    type: command\n    with:\n      program: /bin/touch\n      args: [/tmp/plat-dnf-fail-marker]\n",
    );
    let mut t = FakeTarget::rocky9();
    t.manager_completion = Some(Completion::Exited(1));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    // A dispatched package mutation that failed is conservatively possible.
    assert_eq!(p.change, Change::Possible);
    assert_eq!(p.verification, Verification::Unknown);
    // Fail-fast: the later resource must not run.
    let marker = find(&r, "marker");
    assert_eq!(marker.disposition, Disposition::BlockedByFailFast);
    assert!(commands_with(&r, "/bin/touch").is_empty());
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn dnf_indeterminate_reports_possible() {
    let dir = trusted_root("plat-dnf-ind");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let mut t = FakeTarget::rocky9();
    t.manager_completion = Some(Completion::Indeterminate {
        started: true,
        reason: "lost response after dispatch".into(),
    });
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Indeterminate);
    assert_eq!(p.change, Change::Possible);
    assert_eq!(p.verification, Verification::Unknown);
    assert_eq!(r.status, AggregateStatus::Indeterminate);
}

#[test]
fn dnf_mutation_then_reobserve_failure_keeps_changed() {
    // A completed dnf mutation followed by a failed re-observation must keep
    // Change::Changed and fail the resource (mutation truth).
    let dir = trusted_root("plat-dnf-reobs");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake_fault(
        &recipe,
        Mode::Apply,
        false,
        FakeTarget::rocky9(),
        "package_reobserve_fail",
    );
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.verification, Verification::Failed);
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn dnf_verification_mismatch_fails_and_blocks() {
    // Mutation dispatched successfully but the package is still absent at
    // re-observation: verification failure must fail the resource and
    // fail-fast must block later resources.
    let dir = trusted_root("plat-dnf-verify");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n  - id: marker\n    type: command\n    with:\n      program: /bin/touch\n      args: [/tmp/plat-dnf-verify-marker]\n",
    );
    let mut t = FakeTarget::rocky9();
    // dnf exits 0 but never installs: verification must fail.
    t.manager_completion = Some(Completion::Exited(0));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.verification, Verification::Failed);
    let marker = find(&r, "marker");
    assert_eq!(marker.disposition, Disposition::BlockedByFailFast);
    assert!(commands_with(&r, "/bin/touch").is_empty());
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn dnf_ambiguous_absent_query_is_an_error_not_absent() {
    // rpm -q exit 1 without the "is not installed" marker is an inspection
    // failure, never silently absent.
    let dir = trusted_root("plat-dnf-ambig");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let mut t = FakeTarget::rocky9();
    t.query_completion = Some(Completion::Exited(2));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
}

#[test]
fn dnf_sudo_path_records_sudo() {
    let dir = trusted_root("plat-dnf-sudo");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(&recipe, Mode::Apply, true, FakeTarget::rocky9());
    assert_success(&r);
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert_eq!(dnf.len(), 5);
    assert!(
        dnf.iter().all(|c| c.sudo),
        "dnf checks and mutation must run under sudo identity"
    );
}

#[test]
fn sensitive_package_never_records_raw_name() {
    let dir = trusted_root("plat-dnf-sens");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: secretpkg\n      state: present\n",
    );
    let mut t = FakeTarget::rocky9();
    t.manager_completion = Some(Completion::Exited(1));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    // Every recorded command line for this resource is redacted.
    for c in r.commands.iter().filter(|c| c.sensitive) {
        assert_eq!(c.program, "[redacted]");
        assert_eq!(c.args, vec!["[redacted]".to_string()]);
    }
    let leaked = r
        .commands
        .iter()
        .any(|c| c.program.contains("secretpkg") || c.args.iter().any(|a| a.contains("secretpkg")));
    assert!(!leaked, "sensitive package name leaked into CommandRecord");
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    let reason = p.reason.clone().unwrap_or_default();
    assert!(
        !reason.contains("secretpkg"),
        "reason leaked name: {}",
        reason
    );
    assert!(reason.contains("[redacted]"));
}

#[test]
fn rocky_service_uses_same_systemd_path() {
    // systemd is platform-independent: the same service logic must work on a
    // RHEL-family target without a forked implementation.
    let dir = trusted_root("plat-rocky-svc");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: fakehttpd\n      state: running\n      enabled: true\n",
    );
    let t = FakeTarget::rocky9().with_service("fakehttpd", ("loaded", "inactive", "disabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_success(&r);
    let s = find(&r, "s");
    assert_eq!(s.change, Change::Changed);
    assert_eq!(s.verification, Verification::Verified);
    // Apply ordering: enable then start (DESIGN §28).
    let ctl = commands_with(&r, "/usr/bin/systemctl");
    let verbs: Vec<String> = ctl.iter().map(|c| c.args[0].clone()).collect();
    assert_eq!(
        verbs
            .iter()
            .filter(|v| *v == "enable" || *v == "start")
            .count(),
        2
    );
    let en = verbs.iter().position(|v| v == "enable").unwrap();
    let st = verbs.iter().position(|v| v == "start").unwrap();
    assert!(en < st, "enable must precede start: {:?}", verbs);
}

#[test]
fn rocky_service_already_running_is_unchanged() {
    let dir = trusted_root("plat-rocky-svc-unchanged");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: fakehttpd\n      state: running\n",
    );
    let t = FakeTarget::rocky9().with_service("fakehttpd", ("loaded", "active", "enabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_success(&r);
    let s = find(&r, "s");
    assert_eq!(s.change, Change::None);
    // No mutating systemctl verb was issued.
    let ctl = commands_with(&r, "/usr/bin/systemctl");
    assert!(ctl
        .iter()
        .all(|c| c.args.first().map(|a| a.as_str()) == Some("show")));
}

#[test]
fn rpm_marker_plus_db_error_is_observation_failure() {
    // Audit P1-02: "package X is not installed" accompanied by an rpmdb
    // error is an observation failure, never absence — and no mutation may
    // be dispatched on an uninterpretable observation.
    let dir = trusted_root("plat-rpm-mixed");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let t = FakeTarget::rocky9()
        .with_package("nano")
        .with_query_results(vec![sinter::executor::Output {
            completion: Completion::Exited(1),
            stdout: b"package nano is not installed\n".to_vec(),
            stderr: b"error: cannot open Packages database in /var/lib/rpm\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }]);
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.change, Change::None);
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn rpm_substring_marker_is_not_absent() {
    // The marker embedded in unrelated output must not classify as absent.
    let dir = trusted_root("plat-rpm-substr");
    let recipe = pkg_recipe(&dir, "nano", "absent");
    let t = FakeTarget::rocky9().with_query_results(vec![sinter::executor::Output {
        completion: Completion::Exited(1),
        stdout: Vec::new(),
        stderr: b"note: package nano is not installed in the build root\n".to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }]);
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.execution, Execution::Failed);
    assert!(commands_with(&r, "/usr/bin/dnf").is_empty());
}

#[test]
fn rpm_reobserve_db_error_after_mutation_keeps_changed() {
    // Audit P1-02: a mutation followed by an uninterpretable re-observation
    // must preserve Change::Changed and fail verification — mutation truth
    // is never weakened to None and verification never falsely succeeds.
    let dir = trusted_root("plat-rpm-reobs");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let t = FakeTarget::rocky9().with_query_results(vec![
        // Initial observation: clean, unambiguous absent — the real rpm
        // prints this marker to stdout (verified rpm 4.16, Rocky 9.8).
        sinter::executor::Output {
            completion: Completion::Exited(1),
            stdout: b"package nano is not installed\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
        // Re-observation: marker text plus an rpmdb error is not a valid
        // absent answer.
        sinter::executor::Output {
            completion: Completion::Exited(1),
            stdout: b"package nano is not installed\n".to_vec(),
            stderr: b"error: cannot open Packages database in /var/lib/rpm\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        },
    ]);
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let p = find(&r, "p");
    assert_eq!(p.change, Change::Changed);
    assert_eq!(p.execution, Execution::Failed);
    assert_eq!(p.verification, Verification::Failed);
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
    // The dnf mutation really was dispatched.
    let dnf = commands_with(&r, "/usr/bin/dnf");
    assert!(dnf.iter().any(|c| c.args.iter().any(|a| a == "install")));
}

#[test]
fn fake_target_unmodeled_command_fails_deterministically() {
    // Audit P1-05: an unmodeled program must not silently succeed.
    let dir = trusted_root("plat-fake-unmodeled");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: c\n    type: command\n    with:\n      program: /bin/definitely-not-modeled\n",
    );
    let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::rocky9());
    let c = find(&r, "c");
    assert_eq!(c.execution, Execution::Failed);
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn package_name_rejects_option_injection() {
    let dir = trusted_root("plat-badname");
    for bad in ["-x", "--download-only", "pkg*name", "pkg;rm", "a b", ""] {
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: {:?}\n      state: present\n",
                bad
            ),
        );
        let r = sinter::model::load_model(&recipe);
        assert!(r.is_err(), "package name {:?} must be rejected", bad);
    }
}

#[test]
fn package_env_reaches_apt_mutation_and_plan_is_non_mutating() {
    let dir = trusted_root("package-env-apt");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      env:\n        HTTP_PROXY: 'http://proxy.example:3128'\n        NO_PROXY: 'localhost,127.0.0.1'\n",
    );
    let plan = run_recipe_fake(&recipe, Mode::Plan, true, FakeTarget::ubuntu2404());
    assert_eq!(mutation_command_count(&plan), 0);
    let applied = run_recipe_fake(&recipe, Mode::Apply, true, FakeTarget::ubuntu2404());
    // v1.22.0 Phase 2-D: the read-only side-effect simulation runs right
    // before the install; the install argv itself is unchanged.
    let (sim, apt): (Vec<_>, Vec<_>) = commands_with(&applied, "/usr/bin/apt-get")
        .into_iter()
        .partition(|c| c.args.iter().any(|a| a == "-s"));
    assert_eq!(sim.len(), 1);
    assert_eq!(
        sim[0].args,
        vec![
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
            "-s",
            "install",
            "nano"
        ]
    );
    assert_eq!(
        sim[0].env.get("HTTP_PROXY"),
        apt.first().and_then(|c| c.env.get("HTTP_PROXY"))
    );
    assert_eq!(apt.len(), 1);
    assert_eq!(
        apt[0].env.get("HTTP_PROXY"),
        Some(&"http://proxy.example:3128".to_string())
    );
    assert_eq!(
        apt[0].env.get("NO_PROXY"),
        Some(&"localhost,127.0.0.1".to_string())
    );
    assert!(apt[0].sudo);
}

#[test]
fn package_null_env_is_empty_and_keeps_existing_behavior() {
    let dir = trusted_root("package-env-null");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      env: null\n",
    );
    let report = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::ubuntu2404());
    // v1.22.0 Phase 2-D: the read-only side-effect simulation runs right
    // before the install; the install argv itself is unchanged.
    let (sim, apt): (Vec<_>, Vec<_>) = commands_with(&report, "/usr/bin/apt-get")
        .into_iter()
        .partition(|c| c.args.iter().any(|a| a == "-s"));
    assert_eq!(sim.len(), 1);
    assert_eq!(
        sim[0].args,
        vec![
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
            "-s",
            "install",
            "nano"
        ]
    );
    assert_eq!(apt.len(), 1);
    assert!(!apt[0].env.contains_key("HTTP_PROXY"));
    assert!(!sim[0].env.contains_key("HTTP_PROXY"));
}

#[test]
fn package_env_reaches_dnf_mutation_and_special_values_are_argv_safe() {
    let dir = trusted_root("package-env-dnf");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      env:\n        HTTPS_PROXY: 'http://user:p a$s;word@proxy.example:3128'\n        NO_PROXY: 'a.example,127.0.0.1'\n",
    );
    let applied = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::rocky9());
    let dnf = commands_with(&applied, "/usr/bin/dnf");
    let mutation = dnf
        .iter()
        .find(|c| {
            c.args.iter().any(|a| a == "-C") && c.args.windows(2).any(|w| w == ["-y", "install"])
        })
        .unwrap();
    assert_eq!(
        mutation.env.get("HTTPS_PROXY"),
        Some(&"http://user:p a$s;word@proxy.example:3128".to_string())
    );
    assert_eq!(
        mutation.env.get("NO_PROXY"),
        Some(&"a.example,127.0.0.1".to_string())
    );
    // The payload-transport call (native dnf download-only) inherits the
    // resource env too — proxy configuration must reach librepo.
    let dl = dnf
        .iter()
        .find(|c| c.args.iter().any(|a| a == "--downloadonly"))
        .expect("a payload transport call");
    assert_eq!(
        dl.env.get("HTTPS_PROXY"),
        Some(&"http://user:p a$s;word@proxy.example:3128".to_string())
    );
    assert!(commands_with(&applied, "/usr/bin/curl").is_empty());
}

#[test]
fn package_env_rejects_invalid_names_and_redacts_sensitive_values() {
    let dir = trusted_root("package-env-validation");
    let invalid = write_recipe(
        &dir,
        "invalid.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: nano\n      state: present\n      env:\n        BAD-NAME: value\n",
    );
    let err = load_model(&invalid).unwrap_err();
    assert!(err.message.contains("invalid environment variable name"));

    let sensitive = write_recipe(
        &dir,
        "sensitive.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: nano\n      state: present\n      env:\n        HTTPS_PROXY: 'http://user:SINTER_V021_PROXY_SECRET_DO_NOT_LEAK_7F31@proxy.example:3128'\n",
    );
    let report = run_recipe_fake(&sensitive, Mode::Apply, false, FakeTarget::ubuntu2404());
    let joined = format!("{:?}", report.commands);
    assert!(!joined.contains("SINTER_V021_PROXY_SECRET_DO_NOT_LEAK_7F31"));
    assert!(joined.contains("[redacted]"));
}

#[test]
fn sensitive_invalid_package_name_is_redacted() {
    // Audit P1-01: a rejected sensitive package name must never appear raw
    // in validation diagnostics.
    let dir = trusted_root("plat-pkg-sens-badlit");
    let secret = "P2_SECRET_f71e9;invalid";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: {:?}\n      state: present\n",
            secret
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(secret),
        "sensitive package name leaked: {}",
        err.message
    );
    assert!(err.message.contains("redacted"), "err: {}", err.message);
}

#[test]
fn sensitive_derived_invalid_package_name_is_redacted() {
    // Audit P1-01: an invalid evaluated name on a sensitive resource is
    // redacted at freeze-time validation too.
    let dir = trusted_root("plat-pkg-sens-badeval");
    let secret = "EVAL_SECRET_a1b2;oops";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nvars:\n  n:\n    value: {:?}\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: \"prefix-{{{{ vars.n }}}}\"\n      state: present\n",
            secret
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(secret),
        "sensitive-derived package name leaked: {}",
        err.message
    );
    assert!(err.message.contains("redacted"), "err: {}", err.message);
}

#[test]
fn sensitive_var_package_name_is_redacted() {
    // A name built from a sensitive variable is rejected without echoing
    // either the resolved value or the variable's secret.
    let dir = trusted_root("plat-pkg-sens-var");
    let secret = "VARSECRET_9z;bad";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nvars:\n  pkg:\n    value: {:?}\n    sensitive: true\nresources:\n  - id: p\n    type: package\n    with:\n      name: \"{{{{ vars.pkg }}}}\"\n      state: present\n",
            secret
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(secret),
        "sensitive var package name leaked: {}",
        err.message
    );
}

#[test]
fn sensitive_interpolation_error_is_redacted_at_reference_analysis() {
    // Audit P1-01 round 2: register-reference analysis runs before package
    // validation; a sentinel inside an unparseable interpolation on a
    // sensitive resource must never reach the schema diagnostic.
    let dir = trusted_root("plat-pkg-sens-interp");
    let sentinel = "SINTER_P1_01_SECRET_SENTINEL_9c4d";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    with:\n      name: \"{{{{ {} }}}}\"\n      state: present\n",
            sentinel
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(sentinel),
        "sensitive interpolation leaked: {}",
        err.message
    );
    assert!(
        err.message.contains("(value redacted)"),
        "err: {}",
        err.message
    );
}

#[test]
fn sensitive_var_malformed_interpolation_is_redacted() {
    // A malformed interpolation that textually names a sensitive variable
    // is treated as sensitive-adjacent even though it cannot be parsed.
    let dir = trusted_root("plat-pkg-sens-varinterp");
    let sentinel = "SINTER_P1_01_SECRET_SENTINEL_7f3a";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nvars:\n  pkg:\n    value: {}\n    sensitive: true\nresources:\n  - id: p\n    type: package\n    with:\n      name: \"{{{{ vars.pkg {} }}}}\"\n      state: present\n",
            sentinel, sentinel
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(sentinel),
        "sensitive-derived interpolation leaked: {}",
        err.message
    );
    assert!(
        err.message.contains("(value redacted)"),
        "err: {}",
        err.message
    );
}

#[test]
fn sensitive_when_expression_error_is_redacted() {
    // The `when` parse path is equally covered for sensitive resources.
    let dir = trusted_root("plat-pkg-sens-when");
    let sentinel = "SINTER_P1_01_SECRET_SENTINEL_when9";
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: p\n    type: package\n    sensitive: true\n    when: \"{}\"\n    with:\n      name: nano\n      state: present\n",
            sentinel
        ),
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        !err.message.contains(sentinel),
        "sensitive when expression leaked: {}",
        err.message
    );
    assert!(
        err.message.contains("(value redacted)"),
        "err: {}",
        err.message
    );
}

#[test]
fn nonsensitive_interpolation_error_stays_descriptive_model() {
    // Model level: a non-sensitive parse error keeps full token detail.
    let dir = trusted_root("plat-pkg-badinterp");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: \"{{ BARETOKEN_9z }}\"\n      state: present\n",
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        err.message.contains("BARETOKEN_9z"),
        "non-sensitive error lost token detail: {}",
        err.message
    );
    assert!(!err.message.contains("redacted"));
}

#[test]
fn nonsensitive_invalid_package_name_stays_descriptive() {
    // The non-sensitive error must remain useful: it still names the value.
    let dir = trusted_root("plat-pkg-badlit");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: p\n    type: package\n    with:\n      name: \"pkg;bad\"\n      state: present\n",
    );
    let err = sinter::model::load_model(&recipe).unwrap_err();
    assert!(
        err.message.contains("pkg;bad"),
        "non-sensitive error lost the value: {}",
        err.message
    );
    assert!(!err.message.contains("redacted"));
}

#[test]
fn apt_backend_mutation_args_unchanged() {
    // The v0.1 apt argv contract must be preserved exactly.
    let dir = trusted_root("plat-apt-argv");
    let recipe = pkg_recipe(&dir, "nano", "present");
    let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::ubuntu2404());
    assert_success(&r);
    // v1.22.0 Phase 2-D: the read-only side-effect simulation runs right
    // before the install; the install argv itself is unchanged.
    let (sim, apt): (Vec<_>, Vec<_>) = commands_with(&r, "/usr/bin/apt-get")
        .into_iter()
        .partition(|c| c.args.iter().any(|a| a == "-s"));
    assert_eq!(sim.len(), 1);
    assert_eq!(
        sim[0].args,
        vec![
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
            "-s",
            "install",
            "nano"
        ]
    );
    assert_eq!(apt.len(), 1);
    assert_eq!(apt[0].args, vec!["-y", "install", "nano"]);
}

// ---------------------------------------------------------------------------
// Mutating systemctl argv: the unit name is an operand after `--`
// ---------------------------------------------------------------------------

/// Every mutating (non-`show`) systemctl argv of a run, in dispatch order.
fn systemctl_mutations(r: &sinter::engine::RunReport) -> Vec<Vec<String>> {
    commands_with(r, "/usr/bin/systemctl")
        .into_iter()
        .filter(|c| c.args.first().map(|a| a.as_str()) != Some("show"))
        .map(|c| c.args.clone())
        .collect()
}

fn argv(verb: &str, unit: &str) -> Vec<String> {
    vec![verb.to_string(), "--".to_string(), unit.to_string()]
}

fn service_with_handler(
    dir: &std::path::Path,
    unit: &str,
    state: &str,
    enabled: bool,
) -> std::path::PathBuf {
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: \"{unit}\"\n      state: {state}\n      enabled: {enabled}\n    notify:\n      - h\nhandlers:\n  - id: h\n    service: \"{unit}\"\n    action: restart\n"
        ),
    )
}

#[test]
fn systemctl_mutation_argv_is_option_injection_safe() {
    // A manifest-controlled unit name must only ever occupy the operand slot
    // after `--`, as the observation argv already does. A leading-dash name
    // would otherwise be parsed by systemctl as an option (-H selects a host).
    let hostile = "-Hevil.invalid";

    // enable, start, then the notified handler's restart.
    let dir = trusted_root("plat-svc-hostile-start");
    let recipe = service_with_handler(&dir, hostile, "running", true);
    let t = FakeTarget::rocky9().with_service(hostile, ("loaded", "inactive", "disabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_success(&r);
    assert_eq!(
        systemctl_mutations(&r),
        [
            argv("enable", hostile),
            argv("start", hostile),
            argv("restart", hostile)
        ]
    );

    // stop (with its reset-failed), then disable.
    let dir = trusted_root("plat-svc-hostile-stop");
    let recipe = service_with_handler(&dir, hostile, "stopped", false);
    let t = FakeTarget::rocky9().with_service(hostile, ("loaded", "active", "enabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_eq!(find(&r, "s").change, Change::Changed);
    let muts = systemctl_mutations(&r);
    assert_eq!(
        muts[..3],
        [
            argv("stop", hostile),
            argv("reset-failed", hostile),
            argv("disable", hostile)
        ]
    );
    assert!(muts
        .iter()
        .all(|a| a[1] == "--" && a[2] == hostile && a.len() == 3));
}

#[test]
fn systemctl_mutation_argv_keeps_ordinary_unit_names() {
    let dir = trusted_root("plat-svc-normal-argv");
    let recipe = service_with_handler(&dir, "fakehttpd", "running", true);
    let t = FakeTarget::rocky9().with_service("fakehttpd", ("loaded", "inactive", "disabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_success(&r);
    let s = find(&r, "s");
    assert_eq!(s.change, Change::Changed);
    assert_eq!(s.verification, Verification::Verified);
    assert_eq!(
        systemctl_mutations(&r),
        [
            argv("enable", "fakehttpd"),
            argv("start", "fakehttpd"),
            argv("restart", "fakehttpd")
        ]
    );
}

// ---------------------------------------------------------------------------
// link state: a runtime-resolved value outside present/absent fails closed
// ---------------------------------------------------------------------------

fn interpolated_link_state(dir: &std::path::Path, state: &str) -> std::path::PathBuf {
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nvars:\n  s:\n    value: banana\nresources:\n  - id: l\n    type: link\n    with:\n      path: /opt/link\n      target: /opt/target\n      state: \"{state}\"\n"
        ),
    )
}

#[test]
fn interpolated_invalid_link_state_fails_closed_at_runtime() {
    // Loading cannot know a value that reads a fact; the resolved value must
    // never fall back to `present`. A value it does know is refused there
    // (v1.20.0 S2).
    let dir = trusted_root("plat-link-state-runtime");
    let e = load_model(&interpolated_link_state(&dir, "{{ vars.s }}"))
        .expect_err("a known bad state is refused at load");
    assert_eq!(e.kind.exit_code(), 2);
    assert_eq!(e.message, "l: link state must resolve to present or absent");
    let recipe = interpolated_link_state(&dir, "{{ facts.os.family }}");
    load_model(&recipe).expect("an interpolated state is resolved at runtime");

    let Err(e) = try_run_recipe_fake(&recipe, Mode::Plan, false, FakeTarget::ubuntu2404()) else {
        panic!("plan must not preview an unknown link state");
    };
    assert_eq!(e.kind, ErrorKind::Plan);
    assert!(
        e.message.contains("link state must be present or absent"),
        "{}",
        e.message
    );

    let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::ubuntu2404());
    let l = find(&r, "l");
    assert_eq!(l.execution, Execution::Failed);
    assert_eq!(l.change, Change::None);
    assert!(
        !r.commands.iter().any(|c| c.program == "/bin/ln"),
        "no link may be created for an unknown state"
    );
    assert_eq!(r.status, AggregateStatus::ApplyFailed);
}

#[test]
fn blank_handler_service_fails_without_a_mutating_systemctl() {
    // A whitespace-only handler service is passed through unchanged (as a
    // service resource name is); systemd reports it not-found, so the handler
    // fails before any restart is dispatched.
    let dir = trusted_root("plat-handler-blank");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: s\n    type: service\n    with:\n      name: fakehttpd\n      state: running\n    notify:\n      - h\nhandlers:\n  - id: h\n    service: \"   \"\n    action: restart\n",
    );
    let t = FakeTarget::rocky9().with_service("fakehttpd", ("loaded", "inactive", "enabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    assert_eq!(r.handlers_run.len(), 1);
    assert_eq!(
        r.handlers_run[0].state,
        sinter::result::HandlerOutcomeState::Failed
    );
    assert_eq!(systemctl_mutations(&r), [argv("start", "fakehttpd")]);
}

// ---------------------------------------------------------------------------
// file / directory / template: a runtime-resolved state outside
// present/absent fails closed before anything is observed or changed
// ---------------------------------------------------------------------------

fn interpolated_state(dir: &std::path::Path, kind: &str, state: &str) -> std::path::PathBuf {
    std::fs::write(dir.join("t.conf"), "x\n").unwrap();
    let base = match kind {
        "file" => "      path: /opt/f\n      content: x\n",
        "directory" => "      path: /opt/d\n",
        "template" => "      path: /opt/t\n      source: t.conf\n",
        other => panic!("no base for {other}"),
    };
    write_recipe(
        dir,
        "r.yaml",
        &format!(
            "version: 1\nvars:\n  s:\n    value: banana\nresources:\n  - id: r\n    type: {kind}\n    with:\n{base}      state: \"{state}\"\n"
        ),
    )
}

#[test]
fn interpolated_invalid_resource_state_fails_closed_at_runtime() {
    for kind in ["file", "directory", "template"] {
        let dir = trusted_root(&format!("plat-{kind}-state-runtime"));
        let e = load_model(&interpolated_state(&dir, kind, "{{ vars.s }}"))
            .expect_err("a known bad state is refused at load");
        assert_eq!(e.kind.exit_code(), 2);
        assert_eq!(
            e.message,
            format!("r: {kind} state must resolve to present or absent")
        );
        let recipe = interpolated_state(&dir, kind, "{{ facts.os.family }}");
        load_model(&recipe).expect("an interpolated state is resolved at runtime");
        let message = format!("{kind} state must be present or absent");

        let Err(e) = try_run_recipe_fake(&recipe, Mode::Plan, false, FakeTarget::ubuntu2404())
        else {
            panic!("{kind}: plan must not preview an unknown state");
        };
        assert_eq!(e.kind, ErrorKind::Plan, "{kind}");
        assert!(e.message.contains(&message), "{kind}: {}", e.message);

        let r = run_recipe_fake(&recipe, Mode::Apply, false, FakeTarget::ubuntu2404());
        let res = find(&r, "r");
        assert_eq!(res.execution, Execution::Failed, "{kind}");
        assert_eq!(res.change, Change::None, "{kind}");
        assert!(
            res.reason.as_deref().unwrap_or("").contains(&message),
            "{kind}: {:?}",
            res.reason
        );
        // Nothing was even observed: the state is checked first.
        assert!(
            r.commands.is_empty()
                || r.commands
                    .iter()
                    .all(|c| !c.args.iter().any(|a| a.starts_with("/opt/"))),
            "{kind}: {:?}",
            r.commands
        );
    }
}

#[test]
fn interpolated_non_boolean_service_enabled_fails_closed_at_runtime() {
    let dir = trusted_root("plat-service-enabled-runtime");
    let recipe = |value: &str| {
        write_recipe(
            &dir,
            "r.yaml",
            &format!("version: 1\nvars:\n  b:\n    value: \"yes\"\nresources:\n  - id: s\n    type: service\n    with:\n      name: fakehttpd\n      enabled: \"{value}\"\n"),
        )
    };
    // A value known at load is refused there (v1.20.0 S2).
    let e =
        load_model(&recipe("{{ vars.b }}")).expect_err("a known non-boolean is refused at load");
    assert_eq!(e.kind.exit_code(), 2);
    assert_eq!(e.message, "s: with.enabled must be a boolean, got string");
    let recipe = recipe("{{ facts.os.family }}");
    load_model(&recipe).expect("an interpolated value is resolved at runtime");
    let t = FakeTarget::rocky9().with_service("fakehttpd", ("loaded", "active", "disabled"));
    let r = run_recipe_fake(&recipe, Mode::Apply, false, t);
    let s = find(&r, "s");
    assert_eq!(s.execution, Execution::Failed);
    assert_eq!(s.change, Change::None);
    assert!(systemctl_mutations(&r).is_empty());
}
