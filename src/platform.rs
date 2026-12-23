use crate::error::{Result, SinterError};
use crate::executor::{Completion, Output};
use crate::resources::PackageState;

/// The package-management backend selected for a detected target platform.
///
/// Backend selection is driven by the target's `/etc/os-release` identity
/// (via `facts.os.family`), never by probing for a package manager binary or
/// by guessing. An unknown/unsupported family yields `None` and callers must
/// fail explicitly rather than falling back to either backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageBackend {
    /// Debian/Ubuntu family: dpkg-query + apt-get.
    Apt,
    /// RHEL family (Rocky, AlmaLinux, RHEL, CentOS, Fedora, ...): rpm + dnf.
    Dnf,
}

/// The system CA trust-store refresh tool for a detected OS family (the
/// `ca_trust` handler).
///
/// Like [`PackageBackend`], the tool is chosen from the target's detected OS
/// identity (`facts.os.family`), never by probing which binary exists. A
/// family without a known tool yields `None` and callers must fail rather than
/// try another family's command. The program is a fixed absolute path and the
/// argument list is fixed: nothing here comes from the recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaTrustTool {
    /// Debian/Ubuntu: `update-ca-certificates` (no `--fresh`: the existing
    /// store is not rebuilt).
    UpdateCaCertificates,
    /// RHEL family: `update-ca-trust extract`.
    UpdateCaTrust,
}

impl CaTrustTool {
    pub fn for_os_family(family: &str) -> Option<Self> {
        match family {
            "debian" => Some(Self::UpdateCaCertificates),
            "redhat" => Some(Self::UpdateCaTrust),
            _ => None,
        }
    }

    /// The tool's name, for diagnostics.
    pub fn label(&self) -> &'static str {
        match self {
            Self::UpdateCaCertificates => "update-ca-certificates",
            Self::UpdateCaTrust => "update-ca-trust",
        }
    }

    pub fn program(&self) -> &'static str {
        match self {
            Self::UpdateCaCertificates => "/usr/sbin/update-ca-certificates",
            Self::UpdateCaTrust => "/usr/bin/update-ca-trust",
        }
    }

    pub fn args(&self) -> &'static [&'static str] {
        match self {
            Self::UpdateCaCertificates => &[],
            Self::UpdateCaTrust => &["extract"],
        }
    }
}

impl PackageBackend {
    /// Select the backend for a detected OS family string.
    /// `None` means the platform has no supported package manager.
    pub fn for_os_family(family: &str) -> Option<Self> {
        match family {
            "debian" => Some(Self::Apt),
            "redhat" => Some(Self::Dnf),
            _ => None,
        }
    }

    /// Human-facing backend name used in diagnostics ("apt"/"dnf").
    pub fn label(&self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
        }
    }

    /// The package-database query binary required for observation.
    pub fn query_program(&self) -> &'static str {
        match self {
            Self::Apt => "/usr/bin/dpkg-query",
            Self::Dnf => "/usr/bin/rpm",
        }
    }

    /// The package-manager binary required for mutation.
    pub fn manager_program(&self) -> &'static str {
        match self {
            Self::Apt => "/usr/bin/apt-get",
            Self::Dnf => "/usr/bin/dnf",
        }
    }

    /// Extra argv that makes the backend emit machine-readable progress on
    /// its standard output, for the duration of one mutation.
    ///
    /// APT has a documented protocol (`APT::Status-Fd`): the records are
    /// plain `dlstatus:`/`pmstatus:` lines on fd 1, which the existing capture
    /// already reads over both the local pipes and SSH. DNF has no equivalent
    /// (its non-TTY progress is disabled by design), so the list is empty and
    /// Phase 3 parses its human-readable stage lines instead.
    pub fn progress_args(&self) -> &'static [&'static str] {
        match self {
            Self::Apt => &["-o", "APT::Status-Fd=1"],
            Self::Dnf => &[],
        }
    }

    /// Exact argv (excluding the program) for an install/remove mutation.
    ///
    /// DESIGN §27: no version pinning, and automatic repository metadata
    /// refresh is never performed. dnf has no flag combination for "cached
    /// metadata only, but package payloads may still download" (the
    /// apt-get contract):
    ///
    /// - `-C` (`--cacheonly`) alone is too strong: it also blocks package
    ///   payload downloads, breaking installs on hosts that do not retain
    ///   downloaded packages (the default `keepcache=0`).
    /// - `metadata_expire=-1` prevents refresh of *present* metadata, but
    ///   dnf still fetches when a repository's metadata is absent, and
    ///   librepo re-resolves mirror lists over the network whenever a
    ///   package payload must be downloaded — even when a cached mirror
    ///   list exists.
    ///
    /// So an install mutation runs strictly cache-only (`-C`) against a
    /// private snapshot of the metadata cache (`dnf_snapshot`): every
    /// enabled repository's repodata and resolved mirror list is verified
    /// usable offline in the snapshot, and every payload the transaction
    /// needs is prefetched into the snapshot's package directories
    /// beforehand (payload downloads are allowed; metadata downloads are
    /// not). `-C` then makes a metadata fetch impossible by construction.
    /// `*.skip_if_unavailable=0` turns any unusable repository into a hard
    /// error rather than a silent skip. Removal needs no repository at
    /// all: `--disablerepo=*` makes a fetch impossible by construction.
    ///
    /// `dnf_snapshot` is the verified private cachedir path; it is
    /// mandatory for dnf installs.
    ///
    /// `resolution` (v1.22.0 P2A-01, P2A-07) is the one install-resolution
    /// setting of this install ([`Self::install_resolution_args`]): on DNF
    /// `install_weak_deps`, on APT `APT::Install-Recommends`. `None` adds
    /// nothing, so the argv is exactly the one of earlier releases. A removal
    /// never takes it (removal never asks the resolver).
    pub fn mutate_args(
        &self,
        want_installed: bool,
        name: &str,
        dnf_snapshot: Option<&str>,
        resolution: Option<bool>,
    ) -> Vec<String> {
        match self {
            Self::Apt => {
                let action = if want_installed { "install" } else { "remove" };
                let mut v = if want_installed {
                    self.install_resolution_args(resolution)
                } else {
                    Vec::new()
                };
                v.extend(["-y".to_string(), action.to_string(), name.to_string()]);
                v
            }
            Self::Dnf => {
                if want_installed {
                    let snap =
                        dnf_snapshot.expect("dnf install requires a verified metadata snapshot");
                    let mut v = vec![
                        "-C".to_string(),
                        format!("--setopt=cachedir={}", snap),
                        "--setopt=*.skip_if_unavailable=0".to_string(),
                    ];
                    v.extend(self.install_resolution_args(resolution));
                    v.extend(["-y".to_string(), "install".to_string(), name.to_string()]);
                    v
                } else {
                    vec![
                        "--disablerepo=*".to_string(),
                        "-y".to_string(),
                        "remove".to_string(),
                        name.to_string(),
                    ]
                }
            }
        }
    }

    /// The argv of the one install-resolution setting of a package install
    /// (v1.22.0 P2A-01, P2A-07), built from the one effective value of the
    /// resource. Every argv of the same install takes it from here: on DNF
    /// the cache-only dry run, the payload download and the cache-only
    /// install (a different value in one of them would resolve another
    /// transaction), on APT the one `apt-get install`.
    ///
    /// - DNF: `--setopt=install_weak_deps=True|False`, a main-section option
    ///   for this one invocation (`dnf.conf` is not written). DNF 5 keeps the
    ///   option name.
    /// - APT: `-o APT::Install-Recommends=true|false` (apt.conf(5)).
    ///
    /// `None`: nothing, the host's own configuration decides.
    pub fn install_resolution_args(&self, resolution: Option<bool>) -> Vec<String> {
        match (self, resolution) {
            (_, None) => Vec::new(),
            (Self::Dnf, Some(v)) => vec![format!(
                "--setopt=install_weak_deps={}",
                if v { "True" } else { "False" }
            )],
            (Self::Apt, Some(v)) => vec![
                "-o".to_string(),
                format!(
                    "APT::Install-Recommends={}",
                    if v { "true" } else { "false" }
                ),
            ],
        }
    }

    /// argv of the read-only APT install simulation that shows what an
    /// install would also change (v1.22.0 Phase 2-D, OD-V0-1): the same
    /// install-resolution argv as the install ([`Self::install_resolution_args`])
    /// and the same package operand, with `-s` instead of `-y`.
    ///
    /// `apt-get -s` changes nothing on the system and takes no lock (apt-get(8):
    /// locking is deactivated for a simulation). The two empty
    /// `Dir::Cache::*pkgcache` values keep it from writing apt's binary
    /// package caches (apt.conf(5): an empty value disables the cache file),
    /// so it writes nothing at all; they do not change the resolution.
    pub fn apt_install_simulation_args(name: &str, resolution: Option<bool>) -> Vec<String> {
        let mut v = Self::Apt.install_resolution_args(resolution);
        v.extend(
            [
                "-o",
                "Dir::Cache::pkgcache=",
                "-o",
                "Dir::Cache::srcpkgcache=",
                "-s",
                "install",
            ]
            .iter()
            .map(|a| (*a).to_string()),
        );
        v.push(name.to_string());
        v
    }

    /// Whether `args` is exactly an [`Self::apt_install_simulation_args`]
    /// argv for some operand and resolution value: the shape check of the
    /// read-only channel plan uses for it.
    pub fn is_apt_install_simulation(args: &[String]) -> bool {
        let Some(name) = args.last() else {
            return false;
        };
        if name.is_empty() || name.starts_with('-') {
            return false;
        }
        [None, Some(true), Some(false)]
            .into_iter()
            .any(|r| Self::apt_install_simulation_args(name, r) == args)
    }

    /// The versioned installed-package listing read before and after an
    /// install to report what it actually changed (v1.22.0 Phase 2-D):
    /// `dpkg-query -W` with `name[:arch]`, version, architecture and status,
    /// the record [`crate::package_removal`] inventory format; on DNF
    /// `rpm -qa` with `name`, `epoch:version-release` and architecture.
    /// Read-only queries.
    pub fn versioned_inventory_args(&self) -> Vec<String> {
        match self {
            Self::Apt => vec![
                "-W".to_string(),
                "-f=${binary:Package}\\t${Version}\\t${Architecture}\\t${Status}\\n".to_string(),
            ],
            Self::Dnf => vec![
                "-qa".to_string(),
                "--queryformat".to_string(),
                "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n".to_string(),
            ],
        }
    }

    /// Exact argv for a DNF5 removal preview. The preview and the mutation
    /// share `--disablerepo=*` and `--no-autoremove`; only the confirmation
    /// flag differs (`--assumeno` vs `-y`). R2 only uses this for a detected
    /// DNF5 target; DNF4 argv is unchanged.
    pub fn dnf5_remove_preview_args(name: &str) -> Vec<String> {
        Self::dnf5_remove_preview_args_for(name, true)
    }

    /// Preview argv with the exact auto-remove setting. R2 runs both the
    /// default policy probe (`false`) and the execution-matched preview
    /// (`true`); a caller must keep the execution on `true`.
    pub fn dnf5_remove_preview_args_for(name: &str, no_autoremove: bool) -> Vec<String> {
        let mut args = vec!["--disablerepo=*".to_string(), "remove".to_string()];
        if no_autoremove {
            args.push("--no-autoremove".to_string());
        }
        args.push("--assumeno".to_string());
        args.push(name.to_string());
        args
    }

    /// Exact argv for the DNF5 removal that follows a passing preview. It is
    /// the execution counterpart of [`Self::dnf5_remove_preview_args`].
    pub fn dnf5_remove_args(name: &str) -> Vec<String> {
        vec![
            "--disablerepo=*".to_string(),
            "-y".to_string(),
            "remove".to_string(),
            "--no-autoremove".to_string(),
            name.to_string(),
        ]
    }

    /// argv that loads every enabled repository's metadata strictly from a
    /// private snapshot cachedir. Exits non-zero when any enabled
    /// repository's repodata is missing or unusable offline — proving the
    /// snapshot is complete enough that the subsequent install mutation
    /// can never fetch repository metadata (DESIGN §27).
    pub fn dnf_snapshot_check_args(snap: &str, name: &str) -> Vec<String> {
        vec![
            "-C".to_string(),
            format!("--setopt=cachedir={}", snap),
            "--setopt=*.skip_if_unavailable=0".to_string(),
            "repoquery".to_string(),
            "--queryformat".to_string(),
            "%{name}".to_string(),
            name.to_string(),
        ]
    }

    /// argv for the cache-only dry-run install whose transaction table is
    /// the exact payload set the real mutation needs. `--assumeno` aborts
    /// after resolution (exit 1, "Operation aborted") without touching the
    /// rpmdb or the network.
    /// `weak_deps` is the install's one `install_weak_deps` value
    /// ([`Self::install_resolution_args`]).
    pub fn dnf_dry_run_args(snap: &str, name: &str, weak_deps: Option<bool>) -> Vec<String> {
        let mut v = vec![
            "-C".to_string(),
            format!("--setopt=cachedir={}", snap),
            "--setopt=*.skip_if_unavailable=0".to_string(),
        ];
        v.extend(Self::Dnf.install_resolution_args(weak_deps));
        v.extend([
            "install".to_string(),
            "--assumeno".to_string(),
            name.to_string(),
        ]);
        v
    }

    /// argv that delegates payload transport to native dnf/librepo:
    /// download — but never install — the exact resolved package set into
    /// the snapshot's per-repository package caches. This is the one step
    /// allowed to touch the network (DESIGN §27): repository transport,
    /// mirror resolution and any per-repository client authentication are
    /// librepo's, not Sinter's. `*.metadata_expire=-1` keeps the prepared
    /// snapshot metadata authoritative — no refresh — and
    /// `*.skip_if_unavailable=0` keeps every enabled repository a hard
    /// requirement rather than a silent skip. `*.keepcache=1` retains the
    /// downloaded payloads for the later `dnf -C install`. `-C` cannot be
    /// used here because it would also block the payload transfer itself;
    /// metadata freshness is pinned by `metadata_expire` instead, and the
    /// earlier `-C` snapshot check has already proven every repository's
    /// metadata is present. The requested operands are exact
    /// `name-[epoch:]version-release.arch` identities from the frozen
    /// transaction, never bare names dnf could re-resolve.
    ///
    /// `weak_deps` is the install's one `install_weak_deps` value
    /// ([`Self::install_resolution_args`]): without it, `install
    /// --downloadonly` of the exact identities would add the weak
    /// dependencies the dry run left out, and the payload check would refuse
    /// them.
    pub fn dnf_payload_download_args(
        snap: &str,
        nevras: &[String],
        weak_deps: Option<bool>,
    ) -> Vec<String> {
        let mut v = vec![
            format!("--setopt=cachedir={}", snap),
            "--setopt=*.metadata_expire=-1".to_string(),
            "--setopt=*.skip_if_unavailable=0".to_string(),
            "--setopt=*.keepcache=1".to_string(),
        ];
        v.extend(Self::Dnf.install_resolution_args(weak_deps));
        v.extend([
            "-y".to_string(),
            "install".to_string(),
            "--downloadonly".to_string(),
        ]);
        v.extend(nevras.iter().cloned());
        v
    }

    /// argv reading the identity metadata of one RPM payload file: one
    /// `|`-separated `name|epoch|version|release|arch` record, verified
    /// against the frozen transaction row before the payload may satisfy
    /// it. A file name only locates a candidate; rpm's own parse of the
    /// header is what proves the payload's identity.
    ///
    /// `--nosignature`: this query reads identity only. Without it rpm prints
    /// `warning: ...: Header V4 RSA/SHA256 Signature, key ID ...: NOKEY` on
    /// stderr for any payload signed with a key that is not in the rpm
    /// database (CentOS SIG, RDO, third-party repositories), and the stderr
    /// guard then refuses the whole transaction. Whether a signature is
    /// required is the repository's `gpgcheck` and dnf's business at install
    /// time, not this identity check's; the header digest is still verified.
    /// What this gives up on purpose: an early refusal of a payload whose
    /// signature is BAD against a key that IS in the rpm database. With
    /// `gpgcheck=0` that is the repository owner's choice (dnf would install it
    /// too); with `gpgcheck=1` dnf itself rejects it at install time.
    pub fn rpm_package_file_args(path: &str) -> Vec<String> {
        vec![
            "-qp".to_string(),
            "--nosignature".to_string(),
            "--queryformat".to_string(),
            "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n".to_string(),
            path.to_string(),
        ]
    }

    /// argv listing enabled repositories verbosely (id plus mirror
    /// resolution configuration).
    pub fn dnf_repolist_args() -> Vec<String> {
        vec!["-C".to_string(), "repolist".to_string(), "-v".to_string()]
    }

    /// argv that populates the target's own dnf metadata cache, exactly as an
    /// operator's `dnf makecache` does.
    ///
    /// `dnf install` is deterministic only against metadata the host already
    /// holds; a fresh image, or a repository added since the last refresh,
    /// has no cached repodata and the private snapshot cannot be shown
    /// complete. Rather than refuse and require a manual `dnf makecache`
    /// first, Sinter fetches the metadata itself when — and only when — the
    /// snapshot proves it missing.
    ///
    /// `*.metadata_expire=-1` keeps *present* metadata authoritative: nothing
    /// already cached is refreshed or re-downloaded, so a warm host pays no
    /// extra network traffic. `*.skip_if_unavailable=0` keeps every enabled
    /// repository a hard requirement rather than a silent skip. Only
    /// repository metadata is fetched — no package payload is downloaded and
    /// no transaction runs — and this step only decides whether the metadata
    /// is *obtainable*; the private-snapshot completeness check that follows
    /// is still what authorizes the install, so nothing about it is trusted
    /// on this step's word.
    pub fn dnf_makecache_args() -> Vec<String> {
        vec![
            "--setopt=*.metadata_expire=-1".to_string(),
            "--setopt=*.skip_if_unavailable=0".to_string(),
            "-y".to_string(),
            "makecache".to_string(),
        ]
    }

    /// Classify a completed package-database query into a clean state.
    ///
    /// Both backends distinguish a positively-confirmed "not installed" from
    /// an ambiguous/errored query: anything that cannot be interpreted is an
    /// observation error, never silently "absent" (DESIGN §27), and a Present
    /// answer likewise requires a complete, unambiguous record — exit 0 alone
    /// is not proof of installation (IA-01). `name_disp` is the presentation
    /// form of the package name (already redacted when the resource is
    /// sensitive); the raw name is only matched internally.
    pub fn classify_observation(
        &self,
        out: &Output,
        name: &str,
        name_disp: &str,
        sensitive: bool,
    ) -> Result<PackageState> {
        self.classify_observation_detail(out, name, name_disp, sensitive)
            .map(|o| o.state)
    }

    /// [`Self::classify_observation`] with the number of installed instances
    /// the answer proved: `0` for `Absent`; for `Installed`, `1` on APT (the
    /// `${Status}` query has exactly one record) and the number of distinct
    /// records on DNF, where several versions (installonly packages such as
    /// `kernel-core`) or several architectures of the requested name are a
    /// valid installed set.
    pub fn classify_observation_detail(
        &self,
        out: &Output,
        name: &str,
        name_disp: &str,
        sensitive: bool,
    ) -> Result<PackageObservation> {
        match self {
            Self::Apt => match &out.completion {
                Completion::Exited(0) => {
                    // Present contract: a complete, single-record, valid
                    // capture whose record is one dpkg status line.
                    require_package_record(out, name_disp)?;
                    let status = utf8_package_stream(out, name_disp, sensitive)?;
                    // dpkg-query -f=${Status} emits exactly one status record with
                    // no terminator, so the complete capture is the record. The
                    // bytes are never trimmed or otherwise normalized: leading or
                    // trailing whitespace the protocol does not emit, a blank
                    // record, or a second record is output the contract does not
                    // define and must not be rounded to a state (RA2-01).
                    if status.is_empty() {
                        return Err(SinterError::apply(format!(
                            "package observation for {} produced no status record",
                            name_disp
                        )));
                    }
                    if status.contains('\n') || status.contains('\r') {
                        return Err(SinterError::apply(format!(
                            "package observation for {} produced multiple result records",
                            name_disp
                        )));
                    }
                    crate::resources::classify_dpkg_status(status).map(PackageObservation::single)
                }
                // Confirmed absent: dpkg-query found no matching package. Only
                // the narrow absence contract applies — an exit-1 capture that
                // carries stdout, extra diagnostics, truncation, or an
                // unrecognized message leaves the state undetermined.
                Completion::Exited(1) if dpkg_reports_absent(out, name) => {
                    Ok(PackageObservation::ABSENT)
                }
                Completion::Exited(c) => {
                    Err(observation_error(*self, name_disp, *c, out, sensitive))
                }
                Completion::Signaled(s) => Err(SinterError::apply(format!(
                    "package observation for {} terminated by signal {}",
                    name_disp, s
                ))),
                Completion::Indeterminate { reason, .. } => {
                    Err(SinterError::indeterminate(format!(
                        "package observation for {} did not complete: {}",
                        name_disp, reason
                    )))
                }
            },
            Self::Dnf => match &out.completion {
                Completion::Exited(0) => {
                    // Present contract: exit 0 alone does not prove installation.
                    // Every record of the complete capture must be a valid,
                    // terminated identity record of exactly the requested
                    // name (RA2-01, revised 2026-12-01 for multi-version
                    // packages); see `parse_rpm_installed_records`.
                    let records = parse_rpm_installed_records(out, name, name_disp, sensitive)?;
                    Ok(PackageObservation {
                        state: PackageState::Installed,
                        instances: records.len(),
                    })
                }
                // rpm -q exits 1 for "not installed" but also for other
                // failures (e.g. a broken rpmdb). Only a positive
                // "is not installed" marker counts as absent.
                Completion::Exited(1) if rpm_reports_absent(out, name) => {
                    Ok(PackageObservation::ABSENT)
                }
                Completion::Exited(c) => {
                    Err(observation_error(*self, name_disp, *c, out, sensitive))
                }
                Completion::Signaled(s) => Err(SinterError::apply(format!(
                    "package observation for {} terminated by signal {}",
                    name_disp, s
                ))),
                Completion::Indeterminate { reason, .. } => {
                    Err(SinterError::indeterminate(format!(
                        "package observation for {} did not complete: {}",
                        name_disp, reason
                    )))
                }
            },
        }
    }
}

/// What a package observation proved: the state and, for `Installed`, how
/// many installed instances (versions x architectures) carry the requested
/// name. `instances` is `0` exactly when `state` is `Absent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageObservation {
    pub state: PackageState,
    pub instances: usize,
}

impl PackageObservation {
    pub const ABSENT: PackageObservation = PackageObservation {
        state: PackageState::Absent,
        instances: 0,
    };

    /// A single-record answer (APT `${Status}`): installed is one instance.
    pub fn single(state: PackageState) -> PackageObservation {
        PackageObservation {
            state,
            instances: usize::from(state == PackageState::Installed),
        }
    }
}

/// The RPM architecture tokens a DNF package name may carry as a `.ARCH`
/// suffix (DNF's and RPM's `NAME.ARCH` form, e.g. `glibc.i686`). These are
/// rpm's own architecture names (rpmrc `arch_canon` / `buildarch_compat`,
/// plus `noarch`); source architectures (`src`, `nosrc`) are deliberately
/// absent: a source package is never installed. Exact, case-sensitive
/// tokens only. Which architecture is installable on a host is the host's
/// dnf and repositories' business, not Sinter's: an unavailable one fails
/// through dnf's own "no match" refusal.
pub const RPM_ARCHES: &[&str] = &[
    "noarch",
    // x86 (32-bit)
    "i386",
    "i486",
    "i586",
    "i686",
    "athlon",
    "geode",
    "pentium3",
    "pentium4",
    // x86-64
    "x86_64",
    "x86_64_v2",
    "x86_64_v3",
    "x86_64_v4",
    "amd64",
    "ia32e",
    // Arm
    "aarch64",
    "armv7hl",
    "armv7hnl",
    "armv7l",
    "armv6hl",
    "armv6l",
    // POWER
    "ppc64le",
    "ppc64",
    "ppc",
    // IBM Z
    "s390x",
    "s390",
    // others
    "riscv64",
    "loongarch64",
    "mips",
    "mipsel",
    "mips64",
    "mips64el",
];

/// Split a DNF package name into its package name and the architecture of
/// DNF's arch-qualified form `NAME.ARCH`.
///
/// The text after the LAST `.` is an architecture only when it is exactly
/// one of [`RPM_ARCHES`] and the name before it is not empty; otherwise the
/// whole text is the name and the architecture is `None` (so `python3.11`,
/// `libc6.1` or `foo.bar` stay whole names). This is the DNF backend's
/// rule only: APT names are always matched verbatim.
///
/// The requested text itself is never changed: Sinter still passes it to
/// rpm and dnf as written (both understand `NAME.ARCH`), binds it in the
/// approval digest as written, and only uses the split to read their
/// answers, which name the package and its architecture separately.
pub fn split_rpm_arch(requested: &str) -> (&str, Option<&str>) {
    match requested.rsplit_once('.') {
        Some((name, arch)) if !name.is_empty() && RPM_ARCHES.contains(&arch) => (name, Some(arch)),
        _ => (requested, None),
    }
}

/// Whether a package identity `(name, arch)` that rpm or dnf reported is the
/// requested DNF package: the whole name for a plain request; the name AND
/// the architecture for an arch-qualified one ([`split_rpm_arch`]).
pub fn rpm_request_matches(requested: &str, name: &str, arch: &str) -> bool {
    match split_rpm_arch(requested) {
        (base, Some(want)) => name == base && arch == want,
        (whole, None) => name == whole,
    }
}

/// The fixed `rpm -q --queryformat` of the installed-package observation:
/// one `NAME|EPOCH|VERSION|RELEASE|ARCH` record per installed instance of
/// the queried name, each terminated by a newline (rpm expands the `\n`
/// escape). `|` cannot occur in any of these tags. `%{EPOCH}` prints
/// `(none)` for a package without an epoch tag.
pub const RPM_OBSERVATION_QUERYFORMAT: &str = "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n";

/// One installed instance from the rpm observation query, kept as parsed so
/// that a later version-pinning contract can compare it. `epoch` is `None`
/// when rpm printed `(none)`; an explicit `0` is kept as `Some("0")`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RpmInstalledRecord {
    pub name: String,
    pub epoch: Option<String>,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl std::fmt::Debug for RpmInstalledRecord {
    // Package identities can belong to a sensitive resource: never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpmInstalledRecord")
            .field("name", &"<redacted>")
            .finish()
    }
}

/// Longest accepted EPOCH, VERSION/RELEASE and ARCH tokens of an
/// observation record (the exact-removal parser uses the same bounds).
const RPM_MAX_EPOCH: usize = 10;
const RPM_MAX_EVR: usize = 128;
const RPM_MAX_ARCH: usize = 32;

fn rpm_evr_part_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= RPM_MAX_EVR
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^'))
}

fn rpm_arch_ok(s: &str) -> bool {
    // `(none)` is rpm's own token for a package without an architecture
    // (`gpg-pubkey`); every other value is a plain architecture name.
    s == "(none)"
        || (!s.is_empty()
            && s.len() <= RPM_MAX_ARCH
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
}

/// Parse the complete exit-0 capture of the rpm observation query
/// (RA2-01, revised 2026-12-01).
///
/// The answer proves installation only when ALL of the following hold, and
/// is an observation error otherwise — never `Installed` by default:
///
/// - the capture is complete (no truncation), stderr is empty, and stdout is
///   valid UTF-8 without `\r`;
/// - stdout is non-empty and ends with the record terminator (a missing
///   final newline is a truncated record);
/// - every record has exactly five `|`-separated fields; NAME is exactly the
///   requested name (no prefix, substring or other package: rpm also matches
///   `name-version` operands, whose records then name a different package);
///   for DNF's arch-qualified request `NAME.ARCH` ([`split_rpm_arch`], v1.22.0
///   Phase 2-D) NAME is exactly the name part AND ARCH exactly the
///   architecture part: rpm filters the answer by the operand, so a record of
///   another architecture, or of the whole text as a name, is not a state rpm
///   produces for it and is refused; EPOCH is `(none)` or 1-10 digits;
///   VERSION and RELEASE are non-empty RPM version tokens; ARCH is a plain
///   architecture or `(none)`;
/// - no record appears twice (an identical NEVRA twice is not a state rpm
///   produces).
///
/// Several distinct records — several versions (installonly packages such as
/// `kernel-core`) and/or several architectures — are a valid installed set.
/// Every record is validated; none is skipped and the first is not taken on
/// its own.
pub fn parse_rpm_installed_records(
    out: &Output,
    name: &str,
    name_disp: &str,
    sensitive: bool,
) -> Result<Vec<RpmInstalledRecord>> {
    require_package_record(out, name_disp)?;
    let text = utf8_package_stream(out, name_disp, sensitive)?;
    if text.is_empty() {
        return Err(SinterError::apply(format!(
            "package observation for {} produced no package identity record",
            name_disp
        )));
    }
    if !text.ends_with('\n') {
        return Err(SinterError::apply(format!(
            "package observation for {} produced an unterminated record: the result is incomplete",
            name_disp
        )));
    }
    let malformed = || {
        SinterError::apply(format!(
            "package observation for {} produced a malformed package identity record",
            name_disp
        ))
    };
    if text.contains('\r') {
        return Err(malformed());
    }
    let mut records: Vec<RpmInstalledRecord> = Vec::new();
    for line in text.split_terminator('\n') {
        let fields: Vec<&str> = line.split('|').collect();
        let [n, epoch, version, release, arch] = fields.as_slice() else {
            return Err(malformed());
        };
        // Whole-field equality on NAME (and on ARCH for `NAME.ARCH`): a
        // prefix such as `<name>-garbage`, a record about another package
        // or architecture, or a fragment is rejected.
        if !rpm_request_matches(name, n, arch) {
            return Err(SinterError::apply(format!(
                "package observation for {} named a different package",
                name_disp
            )));
        }
        let epoch = match *epoch {
            "(none)" => None,
            e if !e.is_empty()
                && e.len() <= RPM_MAX_EPOCH
                && e.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(e.to_string())
            }
            _ => return Err(malformed()),
        };
        if !rpm_evr_part_ok(version) || !rpm_evr_part_ok(release) || !rpm_arch_ok(arch) {
            return Err(malformed());
        }
        let record = RpmInstalledRecord {
            name: (*n).to_string(),
            epoch,
            version: (*version).to_string(),
            release: (*release).to_string(),
            arch: (*arch).to_string(),
        };
        if records.contains(&record) {
            return Err(SinterError::apply(format!(
                "package observation for {} produced a duplicate package identity record",
                name_disp
            )));
        }
        records.push(record);
    }
    if records.is_empty() {
        return Err(malformed());
    }
    Ok(records)
}

impl PackageBackend {
    /// Whether an APT status answer that could not be read as one record looks
    /// like several instances of the package run together.
    ///
    /// `dpkg-query -W -f=${Status} -- NAME` prints one status per instance
    /// (one per architecture) without a separator, so a second architecture
    /// that is only left as `config-files` turns a clean answer into
    /// `install ok installeddeinstall ok config-files`. A complete, valid
    /// exit-0 capture with a single line that holds two or more `<want> ok
    /// <state>` statuses is that symptom; anything else is not, and keeps
    /// its original error.
    pub(crate) fn looks_like_several_apt_instances(out: &Output) -> bool {
        if !matches!(out.completion, Completion::Exited(0))
            || out.stdout_truncated
            || out.stderr_truncated
            || !out.stderr.is_empty()
        {
            return false;
        }
        let Ok(text) = std::str::from_utf8(&out.stdout) else {
            return false;
        };
        !text.contains(['\n', '\r']) && text.matches(" ok ").count() >= 2
    }

    /// Classify `dpkg-query -W -f=${Status}\t${Package}\t${Architecture}\n --
    /// NAME`: one record per instance. Instances that are only configuration
    /// files or not installed (another architecture's leftover) do not count;
    /// exactly one clean installed instance is `Installed`, none is `Absent`.
    /// More than one installed instance, an instance in any other state, or
    /// any record that is not exactly what was asked for fails closed.
    pub(crate) fn classify_apt_instances(
        out: &Output,
        name: &str,
        name_disp: &str,
        sensitive: bool,
    ) -> Result<PackageState> {
        match &out.completion {
            Completion::Exited(0) => {}
            Completion::Exited(c) => {
                return Err(observation_error(Self::Apt, name_disp, *c, out, sensitive))
            }
            Completion::Signaled(s) => {
                return Err(SinterError::apply(format!(
                    "package observation for {} terminated by signal {}",
                    name_disp, s
                )))
            }
            Completion::Indeterminate { reason, .. } => {
                return Err(SinterError::indeterminate(format!(
                    "package observation for {} did not complete: {}",
                    name_disp, reason
                )))
            }
        }
        require_package_record(out, name_disp)?;
        let text = utf8_package_stream(out, name_disp, sensitive)?;
        let malformed = || {
            SinterError::apply(format!(
                "package observation for {} produced instance records that cannot be read",
                name_disp
            ))
        };
        if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
            return Err(malformed());
        }
        let mut installed = 0usize;
        for record in text.split_terminator('\n') {
            let fields: Vec<&str> = record.split('\t').collect();
            let [status, package, arch] = fields.as_slice() else {
                return Err(malformed());
            };
            let arch_ok = !arch.is_empty()
                && arch
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
            // A name dpkg only knows by reference has no architecture.
            if *package != name || !(arch_ok || (arch.is_empty() && *status == NO_STANZA_STATUS)) {
                return Err(malformed());
            }
            if crate::resources::classify_dpkg_status(status)? == PackageState::Installed {
                installed += 1;
            }
        }
        match installed {
            0 => Ok(PackageState::Absent),
            1 => Ok(PackageState::Installed),
            _ => Err(SinterError::apply(format!(
                "package observation for {} found more than one installed instance \
                 (another architecture is installed too)",
                name_disp
            ))),
        }
    }
}

/// The record dpkg 1.22 prints for a name that has no status stanza.
const NO_STANZA_STATUS: &str = "unknown ok not-installed";

/// A package answer must come from a complete capture: a truncated stream
/// cannot prove the record is the whole answer (IA-01). A diagnostic on stderr
/// alongside an apparent success makes the result ambiguous.
fn require_package_record(out: &Output, name_disp: &str) -> Result<()> {
    if out.stdout_truncated || out.stderr_truncated {
        return Err(SinterError::apply(format!(
            "package observation for {} captured truncated output: the result is incomplete",
            name_disp
        )));
    }
    if !out.stderr.is_empty() {
        return Err(SinterError::apply(format!(
            "package observation for {} carried an unexpected diagnostic",
            name_disp
        )));
    }
    Ok(())
}

/// Strictly decode the package record stream as UTF-8. Both backends emit
/// textual records; lossy decoding could repair malformed bytes into a
/// syntactically valid record (IA-01 §10).
fn utf8_package_stream<'a>(out: &'a Output, name_disp: &str, sensitive: bool) -> Result<&'a str> {
    std::str::from_utf8(&out.stdout).map_err(|_| {
        SinterError::apply(format!(
            "package observation for {} captured invalid UTF-8 output{}",
            name_disp,
            if sensitive { " (value redacted)" } else { "" }
        ))
    })
}

/// Whether an `rpm -q` exit-1 result positively and unambiguously reports
/// the package as not installed.
///
/// Reference behavior (rpm 4.16, Rocky Linux 9.8, verified on-target):
/// `rpm -q <absent>` exits 1, writes exactly
/// `package <name> is not installed\n` to stdout, and writes nothing to
/// stderr. The marker is locale-stable (identical under LC_ALL=ja_JP.UTF-8).
///
/// Fail closed (DESIGN §27: observation failure is never absence): the
/// marker must be the complete, exact byte content of stdout with stderr
/// empty. A marker on the wrong stream, leading/trailing whitespace, an
/// extra blank line, mixed diagnostics (e.g. an rpmdb error), substring
/// matches inside unrelated output, truncation, or malformed bytes all
/// make the observation uninterpretable and are classified as errors by
/// the caller, never as `Absent`.
fn rpm_reports_absent(out: &Output, name: &str) -> bool {
    if out.stdout_truncated || out.stderr_truncated {
        return false;
    }
    // Byte-exact comparison also rejects non-UTF-8 output.
    let marker = format!("package {} is not installed\n", name);
    out.stdout == marker.as_bytes() && out.stderr.is_empty()
}

/// Whether a `dpkg-query -W -f=${Status} -- <name>` exit-1 result positively
/// and unambiguously reports the package as not installed.
///
/// Reference behavior (dpkg 1.21/1.22, Debian and Ubuntu, verified
/// on-target): the query exits 1, writes nothing to stdout, and writes
/// exactly `dpkg-query: no packages found matching <name>\n` to stderr.
///
/// Fail closed (IA-01/RA2-01): exit 1 is *also* what a broken query reports, so
/// the absence answer must be the complete, exact, single-line diagnostic with
/// empty stdout, no truncation, and valid bytes. Byte-exact comparison with
/// the defined marker also rejects non-UTF-8 output, a missing terminator, an
/// extra blank record, and leading/trailing whitespace. A marker mixed with
/// another diagnostic, a truncated stream, a marker on the wrong stream, or an
/// exit-1 with an unrecognized message is an observation error, never
/// `Absent`.
fn dpkg_reports_absent(out: &Output, name: &str) -> bool {
    if out.stdout_truncated || out.stderr_truncated {
        return false;
    }
    if !out.stdout.is_empty() {
        return false;
    }
    let canonical = format!("dpkg-query: no packages found matching {}\n", name);
    let bare = format!("no packages found matching {}\n", name);
    out.stderr == canonical.as_bytes() || out.stderr == bare.as_bytes()
}

/// A package query that exited with a code no contract accepts. The captured
/// output is target text that may carry anything (N151-03), so it is never
/// copied into the message: only the size of the withheld output is shown,
/// as for a failed dnf mutation. A sensitive resource does not get even that.
fn observation_error(
    backend: PackageBackend,
    name_disp: &str,
    code: i32,
    out: &Output,
    sensitive: bool,
) -> SinterError {
    let withheld = out.stdout.len() + out.stderr.len();
    if sensitive || withheld == 0 {
        SinterError::apply(format!(
            "package observation failed for {}: {} query exited {}",
            name_disp,
            backend.label(),
            code
        ))
    } else {
        SinterError::apply(format!(
            "package observation failed for {}: {} query exited {} ({} bytes of query output \
             withheld; run `{}` for this package on the target to see it)",
            name_disp,
            backend.label(),
            code,
            withheld,
            backend.query_program()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CA trust-store tool is a fixed table keyed by OS family: two
    /// families, an absolute program each, no recipe-controlled text, and never
    /// `--fresh`. Every other family has no tool (callers must fail, not guess).
    #[test]
    fn ca_trust_tool_is_a_fixed_table_by_os_family() {
        let deb = CaTrustTool::for_os_family("debian").unwrap();
        assert_eq!(deb.program(), "/usr/sbin/update-ca-certificates");
        assert!(deb.args().is_empty());
        let rpm = CaTrustTool::for_os_family("redhat").unwrap();
        assert_eq!(rpm.program(), "/usr/bin/update-ca-trust");
        assert_eq!(rpm.args(), &["extract"]);
        for tool in [deb, rpm] {
            assert!(tool.program().starts_with('/'));
            assert!(!tool.args().iter().any(|a| a.contains("fresh")));
        }
        for family in ["", "arch", "suse", "Debian", "RedHat", "alpine", "debian "] {
            assert!(CaTrustTool::for_os_family(family).is_none(), "{family:?}");
        }
    }

    fn exited(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            completion: Completion::Exited(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn family_selects_backend() {
        assert_eq!(
            PackageBackend::for_os_family("debian"),
            Some(PackageBackend::Apt)
        );
        assert_eq!(
            PackageBackend::for_os_family("redhat"),
            Some(PackageBackend::Dnf)
        );
        assert_eq!(PackageBackend::for_os_family("arch"), None);
        assert_eq!(PackageBackend::for_os_family("alpine"), None);
        assert_eq!(PackageBackend::for_os_family(""), None);
    }

    #[test]
    fn dnf_mutation_args_are_exact() {
        // Install runs strictly cache-only against a verified private
        // metadata snapshot whose payloads were prefetched: the mutation
        // has no path to the network for repository metadata at all.
        assert_eq!(
            PackageBackend::Dnf.mutate_args(true, "httpd", Some("/var/tmp/snap"), None),
            vec![
                "-C",
                "--setopt=cachedir=/var/tmp/snap",
                "--setopt=*.skip_if_unavailable=0",
                "-y",
                "install",
                "httpd"
            ]
        );
        // Remove consults no repository at all, so a metadata fetch is
        // impossible by construction.
        assert_eq!(
            PackageBackend::Dnf.mutate_args(false, "httpd", None, None),
            vec!["--disablerepo=*", "-y", "remove", "httpd"]
        );
        // apt argv is unchanged from v0.1.
        assert_eq!(
            PackageBackend::Apt.mutate_args(true, "nano", None, None),
            vec!["-y", "install", "nano"]
        );
    }

    #[test]
    #[should_panic(expected = "verified metadata snapshot")]
    fn dnf_install_without_snapshot_is_rejected() {
        let _ = PackageBackend::Dnf.mutate_args(true, "httpd", None, None);
    }

    #[test]
    fn dnf_payload_download_args_are_exact() {
        // Native payload transport: exact NEVRA operands, the snapshot
        // cachedir, metadata expiry pinned (never refreshed), payloads
        // retained for the `-C` install — and never `-C` itself, which
        // would block the transfer.
        assert_eq!(
            PackageBackend::dnf_payload_download_args(
                "/var/tmp/snap",
                &[
                    "nano-1.0-1.el9.x86_64".to_string(),
                    "libnano-2:3.0-1.el9.x86_64".to_string()
                ],
                None
            ),
            vec![
                "--setopt=cachedir=/var/tmp/snap".to_string(),
                "--setopt=*.metadata_expire=-1".to_string(),
                "--setopt=*.skip_if_unavailable=0".to_string(),
                "--setopt=*.keepcache=1".to_string(),
                "-y".to_string(),
                "install".to_string(),
                "--downloadonly".to_string(),
                "nano-1.0-1.el9.x86_64".to_string(),
                "libnano-2:3.0-1.el9.x86_64".to_string()
            ]
        );
        // The payload identity query is the fixed `|`-separated record.
        assert_eq!(
            PackageBackend::rpm_package_file_args(
                "/var/tmp/snap/baseos-x/packages/a-1-1.x86_64.rpm"
            ),
            vec![
                "-qp".to_string(),
                "--nosignature".to_string(),
                "--queryformat".to_string(),
                "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n".to_string(),
                "/var/tmp/snap/baseos-x/packages/a-1-1.x86_64.rpm".to_string()
            ]
        );
    }

    /// v1.22.0 P2A-01 design §11 test 2: for both values the dry run, the
    /// payload download and the install each carry exactly one
    /// `--setopt=install_weak_deps=…`, the same one, built from the one value;
    /// without a value none of them changes (byte for byte the earlier argv).
    #[test]
    fn install_weak_deps_reaches_all_three_dnf_argv_identically() {
        let snap = "/var/tmp/snap";
        let nevras = ["nano-1.0-1.el9.x86_64".to_string()];
        let three = |w: Option<bool>| {
            [
                PackageBackend::dnf_dry_run_args(snap, "nano", w),
                PackageBackend::dnf_payload_download_args(snap, &nevras, w),
                PackageBackend::Dnf.mutate_args(true, "nano", Some(snap), w),
            ]
        };
        for (w, want) in [
            (true, "--setopt=install_weak_deps=True"),
            (false, "--setopt=install_weak_deps=False"),
        ] {
            let argvs = three(Some(w));
            let without = three(None);
            for (argv, base) in argvs.iter().zip(&without) {
                let opts: Vec<&String> = argv
                    .iter()
                    .filter(|a| a.starts_with("--setopt=install_weak_deps="))
                    .collect();
                assert_eq!(opts, vec![want], "{argv:?}");
                // The option is the only difference, placed before the
                // subcommand, and it is a main-section option for this
                // invocation only (never a write of dnf.conf).
                let mut stripped = argv.clone();
                stripped.retain(|a| a != want);
                assert_eq!(&stripped, base);
                let at = argv.iter().position(|a| a == want).unwrap();
                let cmd = argv.iter().position(|a| a == "install").unwrap();
                assert!(at < cmd, "{argv:?}");
            }
        }
        // Unset: the exact argv of earlier releases.
        let [dry, dl, inst] = three(None);
        assert_eq!(
            dry,
            vec![
                "-C",
                "--setopt=cachedir=/var/tmp/snap",
                "--setopt=*.skip_if_unavailable=0",
                "install",
                "--assumeno",
                "nano"
            ]
        );
        assert_eq!(
            dl,
            vec![
                "--setopt=cachedir=/var/tmp/snap",
                "--setopt=*.metadata_expire=-1",
                "--setopt=*.skip_if_unavailable=0",
                "--setopt=*.keepcache=1",
                "-y",
                "install",
                "--downloadonly",
                "nano-1.0-1.el9.x86_64"
            ]
        );
        assert_eq!(
            inst,
            vec![
                "-C",
                "--setopt=cachedir=/var/tmp/snap",
                "--setopt=*.skip_if_unavailable=0",
                "-y",
                "install",
                "nano"
            ]
        );
        // A removal never takes it.
        assert_eq!(
            PackageBackend::Dnf.mutate_args(false, "nano", None, Some(false)),
            vec!["--disablerepo=*", "-y", "remove", "nano"]
        );
    }

    /// v1.22.0 P2A-07 (OD-W1): APT's `install_recommends` is
    /// `-o APT::Install-Recommends=true|false` on the one `apt-get install`
    /// of the resource; unset, the argv is unchanged; a removal never takes
    /// it; and the DNF option never appears on APT (nor APT's on DNF).
    #[test]
    fn install_recommends_reaches_the_apt_install_only() {
        for (v, want) in [
            (true, "APT::Install-Recommends=true"),
            (false, "APT::Install-Recommends=false"),
        ] {
            assert_eq!(
                PackageBackend::Apt.mutate_args(true, "nano", None, Some(v)),
                vec!["-o", want, "-y", "install", "nano"]
            );
            assert_eq!(
                PackageBackend::Apt.install_resolution_args(Some(v)),
                vec!["-o", want]
            );
            assert!(!PackageBackend::Dnf
                .install_resolution_args(Some(v))
                .iter()
                .any(|a| a.contains("Recommends")));
            assert!(!PackageBackend::Apt
                .install_resolution_args(Some(v))
                .iter()
                .any(|a| a.contains("weak")));
        }
        assert_eq!(
            PackageBackend::Apt.mutate_args(true, "nano", None, None),
            vec!["-y", "install", "nano"]
        );
        assert_eq!(
            PackageBackend::Apt.mutate_args(false, "nano", None, Some(false)),
            vec!["-y", "remove", "nano"]
        );
        assert!(PackageBackend::Apt.install_resolution_args(None).is_empty());
        assert!(PackageBackend::Dnf.install_resolution_args(None).is_empty());
    }

    #[test]
    fn dnf_snapshot_check_args_are_exact() {
        // The snapshot-usability check runs entirely from the snapshot
        // cache (`-C`) so it can never retrieve metadata itself; forced
        // skip_if_unavailable=0 turns a missing repo into an error, never
        // a silent skip.
        assert_eq!(
            PackageBackend::dnf_snapshot_check_args("/var/tmp/snap", "httpd"),
            vec![
                "-C".to_string(),
                "--setopt=cachedir=/var/tmp/snap".to_string(),
                "--setopt=*.skip_if_unavailable=0".to_string(),
                "repoquery".to_string(),
                "--queryformat".to_string(),
                "%{name}".to_string(),
                "httpd".to_string()
            ]
        );
        assert_eq!(
            PackageBackend::dnf_repolist_args(),
            vec!["-C".to_string(), "repolist".to_string(), "-v".to_string()]
        );
        // The metadata-cache refresh runs against the host's own cache (no
        // `cachedir` override, no `-C`), fetches only absent metadata
        // (`metadata_expire=-1`), and treats every enabled repository as a
        // hard requirement (`skip_if_unavailable=0`).
        assert_eq!(
            PackageBackend::dnf_makecache_args(),
            vec![
                "--setopt=*.metadata_expire=-1".to_string(),
                "--setopt=*.skip_if_unavailable=0".to_string(),
                "-y".to_string(),
                "makecache".to_string(),
            ]
        );
    }

    #[test]
    fn rpm_classification() {
        // The fixed observation queryformat: exit 0 with one terminated
        // record of exactly the requested NAME proves installation.
        let installed = exited(0, "nano|(none)|7.2|2.el9|x86_64\n", "");
        assert_eq!(
            PackageBackend::Dnf
                .classify_observation(&installed, "nano", "nano", false)
                .unwrap(),
            PackageState::Installed
        );
        // Reference rpm 4.16: absent marker on stdout, stderr empty.
        let absent = exited(1, "package nano is not installed\n", "");
        assert_eq!(
            PackageBackend::Dnf
                .classify_observation(&absent, "nano", "nano", false)
                .unwrap(),
            PackageState::Absent
        );
        // exit 1 without the positive marker is an error, not absence.
        let ambiguous = exited(1, "", "error: rpmdb open failed");
        assert!(PackageBackend::Dnf
            .classify_observation(&ambiguous, "nano", "nano", false)
            .is_err());
        // A NEVRA-shaped record is not the defined identity record: the old
        // prefix-based acceptance (`<name>-<anything>`) is gone (RA2-01).
        let nevra = exited(0, "nano-7.2-2.el9.x86_64\n", "");
        assert!(PackageBackend::Dnf
            .classify_observation(&nevra, "nano", "nano", false)
            .is_err());
        // other non-zero exits are errors.
        let err = exited(2, "", "");
        assert!(PackageBackend::Dnf
            .classify_observation(&err, "nano", "nano", false)
            .is_err());
        // signaled -> definite failure, indeterminate -> indeterminate.
        let sig = Output {
            completion: Completion::Signaled(9),
            stdout: vec![],
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let e = PackageBackend::Dnf
            .classify_observation(&sig, "nano", "nano", false)
            .unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Apply);
        let ind = Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "timeout".into(),
            },
            stdout: vec![],
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let e = PackageBackend::Dnf
            .classify_observation(&ind, "nano", "nano", false)
            .unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
    }

    #[test]
    fn rpm_absent_marker_is_exact_stdout_only() {
        // Reference: exit 1 + stdout exactly "package <name> is not
        // installed\n" + stderr empty. Anything looser is an error.
        let out = exited(1, "package nano is not installed\n", "");
        assert!(rpm_reports_absent(&out, "nano"));
        // Marker on the wrong stream is not a valid absent answer.
        let out = exited(1, "", "package nano is not installed\n");
        assert!(!rpm_reports_absent(&out, "nano"));
        // Whitespace anywhere invalidates the exact contract.
        let out = exited(1, " package nano is not installed\n", "");
        assert!(!rpm_reports_absent(&out, "nano"));
        let out = exited(1, "package nano is not installed\n ", "");
        assert!(!rpm_reports_absent(&out, "nano"));
        let out = exited(1, "package nano is not installed\n\n", "");
        assert!(!rpm_reports_absent(&out, "nano"));
        let out = exited(1, "package nano is not installed\n", " ");
        assert!(!rpm_reports_absent(&out, "nano"));
        let out = exited(1, "package nano is not installed", "");
        assert!(!rpm_reports_absent(&out, "nano"));
        // A different package's marker does not prove this one absent.
        let out = exited(1, "package other is not installed\n", "");
        assert!(!rpm_reports_absent(&out, "nano"));
    }

    #[test]
    fn rpm_absent_classification_fails_closed_on_any_ambiguity() {
        // Marker plus an rpmdb/database error is an observation failure,
        // never absence (audit P1-02).
        let mixed = exited(
            1,
            "package nano is not installed\n",
            "error: cannot open Packages database in /var/lib/rpm\n",
        );
        assert!(PackageBackend::Dnf
            .classify_observation(&mixed, "nano", "nano", false)
            .is_err());
        let mixed_rev = exited(
            1,
            "error: cannot open Packages database in /var/lib/rpm\n",
            "package nano is not installed\n",
        );
        assert!(PackageBackend::Dnf
            .classify_observation(&mixed_rev, "nano", "nano", false)
            .is_err());
        // Marker only as a substring of unrelated output is not absence.
        let substr = exited(1, "", "warning: package nano is not installed anyway\n");
        assert!(PackageBackend::Dnf
            .classify_observation(&substr, "nano", "nano", false)
            .is_err());
        // Additional diagnostics on the same stream invalidate the result.
        let extra_line = exited(1, "package nano is not installed\nextra noise\n", "");
        assert!(PackageBackend::Dnf
            .classify_observation(&extra_line, "nano", "nano", false)
            .is_err());
        // An extra blank line after the marker is unexpected output.
        let blank = exited(1, "package nano is not installed\n\n", "");
        assert!(PackageBackend::Dnf
            .classify_observation(&blank, "nano", "nano", false)
            .is_err());
        // Whitespace-only opposite stream is unexpected stream usage.
        let ws_err = exited(1, "package nano is not installed\n", "  \n");
        assert!(PackageBackend::Dnf
            .classify_observation(&ws_err, "nano", "nano", false)
            .is_err());
        // Marker embedded in unrelated stdout text is a substring match.
        let substr_out = exited(1, "warning: package nano is not installed anyway\n", "");
        assert!(PackageBackend::Dnf
            .classify_observation(&substr_out, "nano", "nano", false)
            .is_err());
        // Truncated output cannot prove the marker is the complete result.
        let mut trunc_out = exited(1, "package nano is not installed\n", "");
        trunc_out.stdout_truncated = true;
        assert!(PackageBackend::Dnf
            .classify_observation(&trunc_out, "nano", "nano", false)
            .is_err());
        let mut trunc_err = exited(1, "", "package nano is not installed\n");
        trunc_err.stderr_truncated = true;
        assert!(PackageBackend::Dnf
            .classify_observation(&trunc_err, "nano", "nano", false)
            .is_err());
        // Malformed bytes cannot establish a clean absent result.
        let bad = Output {
            completion: Completion::Exited(1),
            stdout: vec![0xff, 0xfe],
            stderr: b"package nano is not installed\n".to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert!(PackageBackend::Dnf
            .classify_observation(&bad, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn sensitive_observation_error_is_redacted() {
        let out = exited(2, "", "leaks secret pkg name in stderr");
        let e = PackageBackend::Dnf
            .classify_observation(&out, "secretpkg", "[redacted]", true)
            .unwrap_err();
        assert!(!e.message.contains("secret pkg name"));
        assert!(e.message.contains("[redacted]"));
    }

    // -----------------------------------------------------------------
    // IA-01: fail-closed package observation contracts. Each case asserts
    // the semantic outcome (Installed / Absent / observation failure), never
    // merely that a string was rejected.
    // -----------------------------------------------------------------

    fn trunc(mut o: Output, stdout: bool, stderr: bool) -> Output {
        o.stdout_truncated = stdout;
        o.stderr_truncated = stderr;
        o
    }

    #[test]
    fn apt_present_contract_requires_a_complete_clean_record() {
        // Clean present answer: dpkg-query -f=${Status} emits exactly one
        // unterminated status record.
        let o = exited(0, "install ok installed", "");
        assert_eq!(
            PackageBackend::Apt
                .classify_observation(&o, "nano", "nano", false)
                .unwrap(),
            PackageState::Installed
        );
        // Clean absent answer (reference dpkg form).
        let o = exited(1, "", "dpkg-query: no packages found matching nano\n");
        assert_eq!(
            PackageBackend::Apt
                .classify_observation(&o, "nano", "nano", false)
                .unwrap(),
            PackageState::Absent
        );
        // Legacy/bare absence form is still a complete, exact record.
        let o = exited(1, "", "no packages found matching nano\n");
        assert_eq!(
            PackageBackend::Apt
                .classify_observation(&o, "nano", "nano", false)
                .unwrap(),
            PackageState::Absent
        );
    }

    #[test]
    fn apt_present_record_never_normalizes_whitespace() {
        // Leading/trailing whitespace the protocol never emits, or a second
        // record, must not be trimmed into a trusted state (RA2-01).
        for bad in [
            " install ok installed",
            "install ok installed ",
            "install ok installed\n",
            "install ok installed\n\n",
            "install ok installed\ninstall ok installed",
        ] {
            let o = exited(0, bad, "");
            assert!(
                PackageBackend::Apt
                    .classify_observation(&o, "nano", "nano", false)
                    .is_err(),
                "dpkg record {:?} must not classify as a clean state",
                bad
            );
        }
    }

    #[test]
    fn apt_exit_zero_with_truncated_stdout_is_not_installed() {
        let o = trunc(exited(0, "install ok installed", ""), true, false);
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        let o = trunc(exited(0, "install ok installed", ""), false, true);
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn apt_exit_zero_with_malformed_status_output_is_not_installed() {
        // Half-configured is a real dpkg state: it is not "installed" and the
        // observation must fail rather than be rounded either way.
        let o = exited(0, "install ok half-configured", "");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        // An empty status with a successful exit is not an answer.
        let o = exited(0, "", "");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn apt_exit_zero_with_unexpected_diagnostic_is_not_installed() {
        let o = exited(
            0,
            "install ok installed",
            "dpkg-query: warning: database unreadable\n",
        );
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn apt_exit_one_with_an_unrelated_error_is_not_absent() {
        let o = exited(1, "", "dpkg-query: error: cannot open dpkg status file\n");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn apt_exit_one_with_an_ambiguous_absence_diagnostic_is_not_absent() {
        // The marker plus a second diagnostic line is ambiguous.
        let o = exited(
            1,
            "",
            "dpkg-query: no packages found matching nano\nwarning: db corrupt\n",
        );
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        // Truncated absence diagnostic.
        let o = trunc(
            exited(1, "", "dpkg-query: no packages found matchin"),
            true,
            false,
        );
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        // Marker on the wrong stream.
        let o = exited(1, "dpkg-query: no packages found matching nano\n", "");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        // A different package's marker does not prove this one absent.
        let o = exited(1, "", "dpkg-query: no packages found matching other\n");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        // A substring of unrelated output is not the exact record.
        let o = exited(
            1,
            "",
            "note: no packages found matching nano in this build root\n",
        );
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    #[test]
    fn apt_invalid_utf8_never_becomes_a_state() {
        let o = Output {
            completion: Completion::Exited(0),
            stdout: b"install ok installed".to_vec(),
            stderr: vec![0xff, 0xfe],
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
    }

    fn dnf_detail(o: &Output, name: &str) -> Result<PackageObservation> {
        PackageBackend::Dnf.classify_observation_detail(o, name, name, false)
    }

    const NANO: &str = "nano|(none)|7.2|2.el9|x86_64\n";

    #[test]
    fn rpm_observation_queryformat_is_exact() {
        // The literal `\n` is rpm's own escape: rpm, not the shell, expands
        // it into the record terminator.
        assert_eq!(
            RPM_OBSERVATION_QUERYFORMAT,
            "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}\\n"
        );
    }

    #[test]
    fn rpm_present_contract_requires_complete_records() {
        // Clean single-version answer.
        let o = exited(0, NANO, "");
        assert_eq!(
            dnf_detail(&o, "nano").unwrap(),
            PackageObservation {
                state: PackageState::Installed,
                instances: 1
            }
        );
        let recs = parse_rpm_installed_records(&o, "nano", "nano", false).unwrap();
        assert_eq!(
            recs,
            vec![RpmInstalledRecord {
                name: "nano".into(),
                epoch: None,
                version: "7.2".into(),
                release: "2.el9".into(),
                arch: "x86_64".into(),
            }]
        );
        // Records never print their identity through Debug.
        assert!(!format!("{:?}", recs).contains("nano"));
        // An explicit epoch is kept as given.
        let o = exited(0, "nano|2|7.2|2.el9|x86_64\n", "");
        let recs = parse_rpm_installed_records(&o, "nano", "nano", false).unwrap();
        assert_eq!(recs[0].epoch.as_deref(), Some("2"));
        // Clean absent answer (reference rpm 4.16 form).
        let o = exited(1, "package nano is not installed\n", "");
        assert_eq!(dnf_detail(&o, "nano").unwrap(), PackageObservation::ABSENT);
    }

    #[test]
    fn rpm_several_versions_of_the_name_are_installed() {
        // installonly: several kernel-core versions side by side (the case
        // the single-record contract always refused).
        let o = exited(
            0,
            "kernel-core|(none)|6.12.0|55.9.1.el10_0|aarch64\n\
             kernel-core|(none)|6.12.0|55.12.1.el10_0|aarch64\n\
             kernel-core|(none)|6.12.0|124.8.1.el10_1|aarch64\n",
            "",
        );
        assert_eq!(
            dnf_detail(&o, "kernel-core").unwrap(),
            PackageObservation {
                state: PackageState::Installed,
                instances: 3
            }
        );
        let recs = parse_rpm_installed_records(&o, "kernel-core", "kernel-core", false).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].release, "124.8.1.el10_1");
    }

    #[test]
    fn rpm_several_architectures_of_the_name_are_installed() {
        // No arch spec exists in the package resource: every architecture
        // of the exact name is part of the installed set.
        let o = exited(
            0,
            "glibc|(none)|2.34|100.el9|x86_64\nglibc|(none)|2.34|100.el9|i686\n",
            "",
        );
        assert_eq!(
            dnf_detail(&o, "glibc").unwrap(),
            PackageObservation {
                state: PackageState::Installed,
                instances: 2
            }
        );
        // gpg-pubkey has rpm's `(none)` architecture token.
        let o = exited(0, "gpg-pubkey|(none)|8483c65d|5ccc5b19|(none)\n", "");
        assert_eq!(
            dnf_detail(&o, "gpg-pubkey").unwrap().state,
            PackageState::Installed
        );
    }

    #[test]
    fn rpm_present_record_rejects_prefix_garbage_and_wrong_identity() {
        // The reproduced false PASS: `<name>-garbage` used to be accepted as
        // proof `nano` was installed. Whole-field NAME equality rejects it
        // (RA2-01), for a single record and inside a set.
        for (name, out) in [
            ("nano", "nano-garbage|(none)|1|1|x86_64\n"),
            ("nano", "nan|(none)|1|1|x86_64\n"),
            ("nano", "other|(none)|1|1|x86_64\n"),
            ("nano", "NANO|(none)|1|1|x86_64\n"),
            ("nano", " nano|(none)|1|1|x86_64\n"),
            // A name-version operand matches the package but the records
            // name a different (the real) package. (`name.arch` is DNF's
            // arch-qualified request since v1.22.0 Phase 2-D: its records
            // must carry that architecture; another one is refused.)
            ("kernel-core-6.12.0", "kernel-core|(none)|6.12.0|1.el10|aarch64\n"),
            ("kernel-core.x86_64", "kernel-core|(none)|6.12.0|1.el10|aarch64\n"),
            ("kernel", "kernel-core|(none)|6.12.0|1.el10|aarch64\n"),
            (
                "kernel-core",
                "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel-core-garbage|(none)|1|1|aarch64\n",
            ),
            (
                "kernel-core",
                "kernel-core|(none)|6.12.0|1.el10|aarch64\nkernel|(none)|6.12.0|1.el10|aarch64\n",
            ),
        ] {
            let o = exited(0, out, "");
            let e = dnf_detail(&o, name).unwrap_err();
            assert!(e.message.contains("named a different package"), "{out:?}: {}", e.message);
        }
    }

    #[test]
    fn split_rpm_arch_only_splits_a_known_architecture_suffix() {
        for (req, want) in [
            ("glibc.i686", ("glibc", Some("i686"))),
            ("glibc.x86_64", ("glibc", Some("x86_64"))),
            ("libstdc++.i686", ("libstdc++", Some("i686"))),
            ("kernel-core.aarch64", ("kernel-core", Some("aarch64"))),
            ("foo.noarch", ("foo", Some("noarch"))),
            ("a.b.ppc64le", ("a.b", Some("ppc64le"))),
            ("zlib.x86_64_v2", ("zlib", Some("x86_64_v2"))),
            // the last `.` only
            ("python3.11.i686", ("python3.11", Some("i686"))),
            // not an architecture: a whole name
            ("python3.11", ("python3.11", None)),
            ("libc6.1", ("libc6.1", None)),
            ("foo.bar", ("foo.bar", None)),
            ("glibc.I686", ("glibc.I686", None)),
            ("glibc.i686 ", ("glibc.i686 ", None)),
            ("glibc.src", ("glibc.src", None)),
            ("glibc.nosrc", ("glibc.nosrc", None)),
            ("glibc.", ("glibc.", None)),
            ("glibc", ("glibc", None)),
            ("i686", ("i686", None)),
            (".i686", (".i686", None)),
            ("", ("", None)),
        ] {
            assert_eq!(split_rpm_arch(req), want, "{req:?}");
        }
        assert!(!RPM_ARCHES.contains(&"src") && !RPM_ARCHES.contains(&"nosrc"));
        assert!(RPM_ARCHES
            .iter()
            .all(|a| rpm_arch_ok(a) && !a.contains('.')));
        assert!(rpm_request_matches("glibc.i686", "glibc", "i686"));
        assert!(!rpm_request_matches("glibc.i686", "glibc", "x86_64"));
        assert!(!rpm_request_matches("glibc.i686", "glibc.i686", "i686"));
        assert!(rpm_request_matches("glibc", "glibc", "i686"));
        assert!(rpm_request_matches("python3.11", "python3.11", "x86_64"));
        assert!(!rpm_request_matches("python3.11", "python3", "x86_64"));
    }

    /// v1.22.0 Phase 2-D: DNF's arch-qualified request `NAME.ARCH`. rpm
    /// answers the records of NAME for that architecture; they prove that
    /// instance installed. A record of another architecture, of the whole
    /// text as a name, or of another name is an observation error.
    #[test]
    fn rpm_arch_qualified_request_matches_name_and_arch() {
        let o = exited(0, "glibc|(none)|2.34|100.el9|i686\n", "");
        assert_eq!(
            dnf_detail(&o, "glibc.i686").unwrap(),
            PackageObservation {
                state: PackageState::Installed,
                instances: 1
            }
        );
        // Two i686 versions (installonly-like) are two instances.
        let o = exited(
            0,
            "glibc|(none)|2.34|100.el9|i686\nglibc|(none)|2.34|101.el9|i686\n",
            "",
        );
        assert_eq!(dnf_detail(&o, "glibc.i686").unwrap().instances, 2);
        // rpm's absent marker repeats the operand as given.
        let o = exited(1, "package glibc.i686 is not installed\n", "");
        assert_eq!(
            dnf_detail(&o, "glibc.i686").unwrap(),
            PackageObservation::ABSENT
        );
        let o = exited(1, "package glibc is not installed\n", "");
        assert!(dnf_detail(&o, "glibc.i686").is_err());
        for bad in [
            "glibc|(none)|2.34|100.el9|x86_64\n",
            "glibc|(none)|2.34|100.el9|i686\nglibc|(none)|2.34|100.el9|x86_64\n",
            "glibc.i686|(none)|2.34|100.el9|i686\n",
            "glibc-devel|(none)|2.34|100.el9|i686\n",
        ] {
            let e = dnf_detail(&exited(0, bad, ""), "glibc.i686").unwrap_err();
            assert!(
                e.message.contains("named a different package"),
                "{bad:?}: {}",
                e.message
            );
        }
        // A dotted name whose suffix is not an architecture is a whole name.
        let o = exited(0, "python3.11|(none)|3.11.7|1.el9|x86_64\n", "");
        assert_eq!(
            dnf_detail(&o, "python3.11").unwrap().state,
            PackageState::Installed
        );
        let o = exited(0, "python3|(none)|3.9.18|1.el9|x86_64\n", "");
        assert!(dnf_detail(&o, "python3.11").is_err());
    }

    #[test]
    fn rpm_malformed_records_are_never_installed() {
        for out in [
            // old single-NAME form and NEVRA text
            "nano",
            "nano\n",
            "nano-7.2-2.el9.x86_64\n",
            // field count
            "nano|(none)|7.2|2.el9\n",
            "nano|(none)|7.2|2.el9|x86_64|extra\n",
            "nano||7.2|2.el9|x86_64\n",
            // field shapes
            "nano|-1|7.2|2.el9|x86_64\n",
            "nano|none|7.2|2.el9|x86_64\n",
            "nano|12345678901|7.2|2.el9|x86_64\n",
            "nano|(none)||2.el9|x86_64\n",
            "nano|(none)|7.2||x86_64\n",
            "nano|(none)|7.2|2.el9|\n",
            "nano|(none)|7-2|2.el9|x86_64\n",
            "nano|(none)|7.2|2 el9|x86_64\n",
            "nano|(none)|7.2|2.el9|x86 64\n",
            "nano|(none)|7.2|2.el9|x86_64 \n",
            "nano|(none)|7.2|2.el9|x86_64\r\n",
            // blank records, stray diagnostics on stdout
            "\n",
            "nano|(none)|7.2|2.el9|x86_64\n\n",
            "\nnano|(none)|7.2|2.el9|x86_64\n",
            "nano|(none)|7.2|2.el9|x86_64\nwarning: something\n",
            // a valid record mixed with an invalid one, in either order
            "nano|(none)|7.2|2.el9|x86_64\nnano|(none)|7.3|bad release|x86_64\n",
            "nano|(none)|7.3||x86_64\nnano|(none)|7.2|2.el9|x86_64\n",
        ] {
            let o = exited(0, out, "");
            assert!(
                dnf_detail(&o, "nano").is_err(),
                "{out:?} must not be a state"
            );
        }
    }

    #[test]
    fn rpm_duplicate_record_is_an_error() {
        let o = exited(0, &format!("{NANO}{NANO}"), "");
        let e = dnf_detail(&o, "nano").unwrap_err();
        assert!(e.message.contains("duplicate"), "{}", e.message);
        // Duplicates hidden among distinct records too.
        let o = exited(
            0,
            &format!("{NANO}nano|(none)|7.3|1.el9|x86_64\n{NANO}"),
            "",
        );
        assert!(dnf_detail(&o, "nano").is_err());
    }

    #[test]
    fn rpm_unterminated_record_is_truncated() {
        // A missing final terminator means the record (or the set) may be
        // cut off: never a state.
        for out in [
            "nano|(none)|7.2|2.el9|x86_64",
            "nano|(none)|7.2|2.el9|x86_64\nnano|(none)|7.3|1.el9|x86_64",
            "nano|(none)|7.2|2.el9|x86_",
        ] {
            let o = exited(0, out, "");
            let e = dnf_detail(&o, "nano").unwrap_err();
            assert!(e.message.contains("unterminated"), "{out:?}: {}", e.message);
        }
    }

    #[test]
    fn rpm_exit_zero_with_truncated_output_is_not_installed() {
        let o = trunc(exited(0, NANO, ""), true, false);
        assert!(dnf_detail(&o, "nano").is_err());
        let o = trunc(exited(0, NANO, ""), false, true);
        assert!(dnf_detail(&o, "nano").is_err());
    }

    #[test]
    fn rpm_exit_zero_with_malformed_output_is_not_installed() {
        // No record at all: exit 0 proves nothing on its own.
        let o = exited(0, "", "");
        assert!(dnf_detail(&o, "nano").is_err());
    }

    #[test]
    fn rpm_exit_zero_with_contradictory_diagnostic_is_not_installed() {
        // An installed answer printed alongside an rpmdb error is not a
        // trustworthy observation.
        let o = exited(
            0,
            NANO,
            "error: cannot open Packages database in /var/lib/rpm\n",
        );
        assert!(dnf_detail(&o, "nano").is_err());
    }

    #[test]
    fn rpm_database_error_is_never_absent_or_installed() {
        for (code, out, err) in [
            (1, "", "error: rpmdb: BDB0113 Thread/process failed\n"),
            (
                1,
                "package nano is not installed\n",
                "error: db5 error(-30969)\n",
            ),
            (2, NANO, ""),
            (255, "", ""),
        ] {
            let o = exited(code, out, err);
            assert!(dnf_detail(&o, "nano").is_err(), "{code} {out:?} {err:?}");
        }
    }

    #[test]
    fn rpm_invalid_utf8_never_becomes_a_state() {
        let o = Output {
            completion: Completion::Exited(0),
            stdout: b"nano|(none)|7.2|2.el9|x86_64\n\xff\xfe\n".to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert!(dnf_detail(&o, "nano").is_err());
    }

    #[test]
    fn rpm_sensitive_record_errors_never_name_the_package() {
        for out in [
            "secretpkg-x|(none)|1|1|x86_64\n",
            "secretpkg|(none)|1|1|x86_64",
            "secretpkg|(none)|1|1|x86_64\nsecretpkg|(none)|1|1|x86_64\n",
            "secretpkg|bad|1|1|x86_64\n",
        ] {
            let o = exited(0, out, "");
            let e = PackageBackend::Dnf
                .classify_observation(&o, "secretpkg", "[redacted]", true)
                .unwrap_err();
            assert!(!e.message.contains("secretpkg"), "{}", e.message);
            assert!(e.message.contains("[redacted]"), "{}", e.message);
        }
    }

    #[test]
    fn apt_detail_counts_one_instance() {
        let o = exited(0, "install ok installed", "");
        assert_eq!(
            PackageBackend::Apt
                .classify_observation_detail(&o, "nano", "nano", false)
                .unwrap(),
            PackageObservation {
                state: PackageState::Installed,
                instances: 1
            }
        );
        let o = exited(0, "deinstall ok config-files", "");
        assert_eq!(
            PackageBackend::Apt
                .classify_observation_detail(&o, "nano", "nano", false)
                .unwrap(),
            PackageObservation::ABSENT
        );
    }

    #[test]
    fn a_failed_query_never_copies_its_output_into_the_message() {
        // N151-03: not sensitive, both backends and both observation paths.
        // The canary is synthetic; the message keeps the backend, the name,
        // the exit status and the size of what was withheld.
        let o = exited(
            2,
            "SINTER-TEST-CANARY-OUT\n",
            "error: SINTER-TEST-CANARY-ERR token=example-not-a-secret\n\x1b[31mmore\n",
        );
        let withheld = o.stdout.len() + o.stderr.len();
        for (backend, label, program) in [
            (PackageBackend::Apt, "apt", "/usr/bin/dpkg-query"),
            (PackageBackend::Dnf, "dnf", "/usr/bin/rpm"),
        ] {
            let mut messages = vec![
                backend
                    .classify_observation(&o, "nano", "nano", false)
                    .unwrap_err()
                    .message,
            ];
            if backend == PackageBackend::Apt {
                messages.push(
                    PackageBackend::classify_apt_instances(&o, "nano", "nano", false)
                        .unwrap_err()
                        .message,
                );
            }
            for m in messages {
                assert!(!m.contains("CANARY"), "{}", m);
                assert!(!m.contains("example-not-a-secret"), "{}", m);
                assert!(!m.contains('\x1b') && !m.contains('\n'), "{:?}", m);
                assert!(
                    m.starts_with(&format!(
                        "package observation failed for nano: {} query exited 2 ({} bytes of query output withheld; run `{}`",
                        label, withheld, program
                    )),
                    "{}",
                    m
                );
            }
        }
    }

    #[test]
    fn a_failed_query_without_output_says_only_the_exit_status() {
        let o = exited(3, "", "");
        let e = PackageBackend::Dnf
            .classify_observation(&o, "nano", "nano", false)
            .unwrap_err();
        assert_eq!(
            e.message,
            "package observation failed for nano: dnf query exited 3"
        );
    }

    #[test]
    fn a_sensitive_failed_query_shows_neither_output_nor_its_size() {
        let o = exited(2, "SINTER-TEST-CANARY-OUT", "SINTER-TEST-CANARY-ERR");
        for backend in [PackageBackend::Apt, PackageBackend::Dnf] {
            let e = backend
                .classify_observation(&o, "secretpkg", "[redacted]", true)
                .unwrap_err();
            assert!(!e.message.contains("CANARY"), "{}", e.message);
            assert!(!e.message.contains("withheld"), "{}", e.message);
            assert!(!e.message.contains("secretpkg"), "{}", e.message);
        }
    }

    #[test]
    fn sensitive_package_errors_never_include_raw_stderr() {
        // A sensitive resource's observation error must not echo captured
        // output that could carry secret-derived material.
        let o = exited(2, "", "secret value in stderr");
        let e = PackageBackend::Apt
            .classify_observation(&o, "secretpkg", "[redacted]", true)
            .unwrap_err();
        assert!(!e.message.contains("secret value in stderr"));
        assert!(e.message.contains("[redacted]"));
    }

    // ----------------------------------------------- several architectures

    const INST: &str = "install ok installed";
    const CONF: &str = "deinstall ok config-files";

    fn instances(text: &str) -> Result<PackageState> {
        let o = exited(0, text, "");
        PackageBackend::classify_apt_instances(&o, "nano", "nano", false)
    }

    #[test]
    fn run_together_statuses_are_recognised_but_never_trusted() {
        // What dpkg-query prints for amd64 installed + i386 config-files.
        let both = format!("{INST}{CONF}");
        let o = exited(0, &both, "");
        assert!(PackageBackend::Apt
            .classify_observation(&o, "nano", "nano", false)
            .is_err());
        assert!(PackageBackend::looks_like_several_apt_instances(&o));
        // One status is not the symptom, whatever it says.
        for single in [
            INST,
            CONF,
            "deinstall ok installed",
            "install ok half-configured",
        ] {
            assert!(
                !PackageBackend::looks_like_several_apt_instances(&exited(0, single, "")),
                "{single}"
            );
        }
        // Neither is a failed, noisy, truncated, multi-line or empty answer.
        assert!(!PackageBackend::looks_like_several_apt_instances(&exited(
            1, &both, ""
        )));
        assert!(!PackageBackend::looks_like_several_apt_instances(&exited(
            0,
            &both,
            "warning\n"
        )));
        assert!(!PackageBackend::looks_like_several_apt_instances(&exited(
            0,
            &format!("{both}\n"),
            ""
        )));
        assert!(!PackageBackend::looks_like_several_apt_instances(&exited(
            0, "", ""
        )));
        let mut cut = exited(0, &both, "");
        cut.stdout_truncated = true;
        assert!(!PackageBackend::looks_like_several_apt_instances(&cut));
        let mut cut = exited(0, &both, "");
        cut.stderr_truncated = true;
        assert!(!PackageBackend::looks_like_several_apt_instances(&cut));
        let bad = Output {
            completion: Completion::Exited(0),
            stdout: [both.as_bytes(), &[0xff]].concat(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert!(!PackageBackend::looks_like_several_apt_instances(&bad));
        let sig = Output {
            completion: Completion::Signaled(9),
            ..exited(0, &both, "")
        };
        assert!(!PackageBackend::looks_like_several_apt_instances(&sig));
    }

    #[test]
    fn one_installed_instance_with_other_architectures_left_as_config_files_is_installed() {
        assert_eq!(
            instances(&format!("{INST}\tnano\tamd64\n")).unwrap(),
            PackageState::Installed
        );
        assert_eq!(
            instances(&format!("{INST}\tnano\tamd64\n{CONF}\tnano\ti386\n")).unwrap(),
            PackageState::Installed
        );
        // Whatever order dpkg lists them in.
        assert_eq!(
            instances(&format!("{CONF}\tnano\ti386\n{INST}\tnano\tamd64\n")).unwrap(),
            PackageState::Installed
        );
        assert_eq!(
            instances(&format!(
                "{CONF}\tnano\ti386\n{INST}\tnano\tamd64\nunknown ok not-installed\tnano\tarm64\n"
            ))
            .unwrap(),
            PackageState::Installed
        );
        assert_eq!(
            instances(&format!(
                "{INST}\tnano\tamd64\npurge ok not-installed\tnano\ti386\n"
            ))
            .unwrap(),
            PackageState::Installed
        );
    }

    #[test]
    fn instances_that_are_all_left_over_make_the_package_absent() {
        assert_eq!(
            instances(&format!("{CONF}\tnano\ti386\n")).unwrap(),
            PackageState::Absent
        );
        assert_eq!(
            instances(&format!("{CONF}\tnano\ti386\n{CONF}\tnano\tamd64\n")).unwrap(),
            PackageState::Absent
        );
        assert_eq!(
            instances("purge ok not-installed\tnano\tamd64\n").unwrap(),
            PackageState::Absent
        );
        // A name dpkg only knows by reference has no architecture.
        assert_eq!(
            instances("unknown ok not-installed\tnano\t\n").unwrap(),
            PackageState::Absent
        );
    }

    #[test]
    fn two_installed_instances_stay_ambiguous() {
        let e = instances(&format!("{INST}\tnano\tamd64\n{INST}\tnano\ti386\n")).unwrap_err();
        assert!(
            e.message.contains("more than one installed instance"),
            "{}",
            e.message
        );
        let e = instances(&format!(
            "{INST}\tnano\tamd64\n{CONF}\tnano\tarm64\n{INST}\tnano\ti386\n"
        ))
        .unwrap_err();
        assert!(e.message.contains("more than one installed instance"));
        // The name is redacted for a sensitive resource.
        let o = exited(0, &format!("{INST}\tnano\tamd64\n{INST}\tnano\ti386\n"), "");
        let e = PackageBackend::classify_apt_instances(&o, "nano", "[redacted]", true).unwrap_err();
        assert!(!e.message.contains("nano"), "{}", e.message);
    }

    #[test]
    fn an_instance_in_any_other_state_fails_closed() {
        for bad in [
            "deinstall ok installed",
            "install ok half-configured",
            "install ok unpacked",
            "install reinstreq installed",
            "install ok triggers-awaited",
            "deinstall ok half-installed",
            "hold ok installed",
            "install ok  installed",
            " install ok installed",
            "",
        ] {
            assert!(
                instances(&format!("{bad}\tnano\tamd64\n")).is_err(),
                "alone: {bad:?}"
            );
            // Also next to a clean installed instance of another architecture.
            assert!(
                instances(&format!("{INST}\tnano\tamd64\n{bad}\tnano\ti386\n")).is_err(),
                "next to a clean one: {bad:?}"
            );
        }
        // `unknown` is only the defined record for a name without a stanza.
        assert!(instances("unknown ok installed\tnano\tamd64\n").is_err());
        assert!(instances("unknown ok not-installed\tnano\tamd64\n").is_ok());
    }

    #[test]
    fn malformed_unrelated_or_incomplete_instance_records_fail_closed() {
        let one = format!("{INST}\tnano\tamd64\n");
        for bad in [
            // no terminator, CR, blank, empty
            format!("{INST}\tnano\tamd64"),
            format!("{INST}\tnano\tamd64\r\n"),
            format!("{one}\n"),
            String::new(),
            "\n".to_string(),
            // field counts
            format!("{INST}\tnano\n"),
            format!("{INST}\tnano\tamd64\t1.0\n"),
            format!("{INST}\tnano\tamd64\t\n"),
            format!("{INST}\n"),
            // records concatenated without the separator
            format!("{INST}\tnano\tamd64{CONF}\tnano\ti386\n"),
            format!("{INST}{CONF}\n"),
            // another package, a prefix of the name, a different case
            format!("{INST}\tnano2\tamd64\n"),
            format!("{INST}\tnan\tamd64\n"),
            format!("{INST}\tNANO\tamd64\n"),
            format!("{INST}\tnano:amd64\tamd64\n"),
            format!("{one}{INST}\tother\ti386\n"),
            // the architecture
            format!("{INST}\tnano\t\n"),
            format!("{INST}\tnano\tamd 64\n"),
            format!("{INST}\tnano\tamd64;rm\n"),
            format!("{INST}\tnano\tamd64:i386\n"),
            // a record that is only partly valid next to a valid one
            format!("{one}{CONF}\tnano\n"),
            format!("{one}garbage\n"),
        ] {
            assert!(instances(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_failed_noisy_truncated_or_invalid_instance_query_never_gives_a_state() {
        let good = format!("{INST}\tnano\tamd64\n");
        let call = |o: &Output| PackageBackend::classify_apt_instances(o, "nano", "nano", false);
        assert!(call(&exited(0, &good, "dpkg-query: warning: x\n")).is_err());
        assert!(call(&exited(1, &good, "")).is_err());
        assert!(call(&exited(
            1,
            "",
            "dpkg-query: no packages found matching nano\n"
        ))
        .is_err());
        assert!(call(&exited(2, &good, "")).is_err());
        let mut cut = exited(0, &good, "");
        cut.stdout_truncated = true;
        assert!(call(&cut).is_err());
        let mut cut = exited(0, &good, "");
        cut.stderr_truncated = true;
        assert!(call(&cut).is_err());
        let bad = Output {
            completion: Completion::Exited(0),
            stdout: [good.as_bytes(), &[0xff, 0xfe]].concat(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
        assert!(call(&bad).is_err());
        let sig = Output {
            completion: Completion::Signaled(11),
            ..exited(0, &good, "")
        };
        assert!(call(&sig).is_err());
        let ind = Output {
            completion: Completion::Indeterminate {
                started: true,
                reason: "timed out".to_string(),
            },
            ..exited(0, &good, "")
        };
        let e = call(&ind).unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::Indeterminate);
    }
}
