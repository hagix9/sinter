//! v1.18.0 F1 (the facts beyond the required ones) and F4 (their records,
//! freshness and the per-resource `inputs_digest`), design
//! vars-facts-when-register-template.md §8 and §11, through the production
//! loader and engine on the scripted target.
//!
//! The fixtures (tests/fixtures/facts/) have the real layout of each
//! platform's files and tools with made-up values. What only a real host can
//! show (the real tools' output on each platform) is NOT verified here.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{AggregateStatus, Mode, RunReport};
use sinter::executor::{Completion, FakeTarget, Output};
use sinter::facts::{FactName, FactQuery, FactStatus, MAX_FACT_READ};
use sinter::result::{Change, Execution};
use sinter::value::Value;
use std::path::PathBuf;

const LABELS: [&str; 4] = ["rocky9", "rocky10", "alma9", "ubuntu2404"];

/// `stat -c %F|%a|%u|%g|%s|%d|%i|%y|%z -- /sys/firmware/efi` answers.
const STAT_EFI_DIR: &str = "directory|755|0|0|0|23|1234|2026-12-05 12:00:00.000000000 +0000|2026-12-05 12:00:00.000000000 +0000\n";
const STAT_EFI_LINK: &str = "symbolic link|777|0|0|20|23|1235|2026-12-05 12:00:00.000000000 +0000|2026-12-05 12:00:00.000000000 +0000\n";
const STAT_EFI_NOENT: &str = "stat: cannot statx '/sys/firmware/efi': No such file or directory\n";

fn out(code: i32, stdout: &[u8], stderr: &[u8]) -> Output {
    Output {
        completion: Completion::Exited(code),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

fn fixture(label: &str, name: &str) -> String {
    let p: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "facts",
        label,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
}

/// The answers of every fact query on `label`, from the fixtures.
fn answers(label: &str) -> Vec<(FactQuery, Output)> {
    let file = |n: &str| out(0, fixture(label, n).as_bytes(), b"");
    // `systemd-detect-virt` prints `none` with exit status 1.
    let virt = |n: &str| {
        let t = fixture(label, n);
        out(if t == "none\n" { 1 } else { 0 }, t.as_bytes(), b"")
    };
    let firmware = match fixture(label, "firmware").as_str() {
        "uefi\n" => out(0, STAT_EFI_DIR.as_bytes(), b""),
        "bios\n" => out(1, b"", STAT_EFI_NOENT.as_bytes()),
        other => panic!("firmware fixture {:?}", other),
    };
    vec![
        (FactQuery::KernelOsRelease, file("osrelease")),
        (FactQuery::KernelVersion, file("version")),
        (FactQuery::MemInfo, file("meminfo")),
        (FactQuery::Uptime, file("uptime")),
        (FactQuery::BootId, file("boot_id")),
        (FactQuery::CpuCount, file("nproc")),
        (FactQuery::VirtVm, virt("virt-vm")),
        (FactQuery::VirtContainer, virt("virt-container")),
        (FactQuery::Firmware, firmware),
    ]
}

fn base_fake(label: &str) -> FakeTarget {
    let mut f = match label {
        "rocky9" | "alma9" => FakeTarget::rocky9(),
        "rocky10" => FakeTarget::rocky10(),
        "ubuntu2404" => FakeTarget::ubuntu2404(),
        other => panic!("{}", other),
    };
    f.os_release = fixture(label, "os-release");
    f.with_fake_fs()
}

fn fake(label: &str) -> FakeTarget {
    base_fake(label).with_fact_answers(answers(label))
}

/// Every fact F1 adds, in one template body (and one `when`).
const ALL_NEW: &str = "{{ facts.os.id }}|{{ length(facts.os.id_like) }}|{{ facts.kernel.release }}|{{ facts.kernel.version }}|{{ facts.cpu.count }}|{{ facts.memory.total_bytes }}|{{ facts.swap.total_bytes }}|{{ facts.swap.free_bytes }}|{{ facts.virtualization.type }}|{{ facts.virtualization.container }}|{{ facts.boot.firmware }}|{{ facts.uptime_seconds }}|{{ facts.boot.id }}";

fn all_facts_recipe(label: &str) -> PathBuf {
    let dir = trusted_root(&format!("f1-{}", label));
    let body = format!(
        "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/f1-facts\n      content: {:?}\n",
        format!("{}\n", ALL_NEW)
    );
    write_recipe(&dir, "r.yaml", &body)
}

fn plan(recipe: &std::path::Path, fake: FakeTarget) -> RunReport {
    run_recipe_fake(recipe, Mode::Plan, false, fake)
}

fn status(r: &RunReport, n: FactName) -> FactStatus {
    r.facts
        .records
        .get(&n)
        .unwrap_or_else(|| panic!("no record of {}", n.path()))
        .status
        .clone()
}

fn s(v: &str) -> FactStatus {
    FactStatus::Ok(Value::Str(v.to_string()))
}

fn i(v: i64) -> FactStatus {
    FactStatus::Ok(Value::Int(v))
}

// ---------------------------------------------------------------------------
// §8.5 1-3: the platforms' answers give the documented values; the existing
// facts keep their values.
// ---------------------------------------------------------------------------

#[test]
fn every_platform_fixture_gives_the_documented_values() {
    struct Want {
        id: &'static str,
        like: &'static [&'static str],
        family: &'static str,
        name: &'static str,
        version: &'static str,
        major: i64,
        kernel: &'static str,
        cpu: i64,
        mem_kb: i64,
        swap_kb: i64,
        swap_free_kb: i64,
        vm: &'static str,
        ct: &'static str,
        fw: &'static str,
        up: i64,
    }
    let wants = [
        (
            "rocky9",
            Want {
                id: "rocky",
                like: &["rhel", "centos", "fedora"],
                family: "redhat",
                name: "Rocky Linux",
                version: "9.6",
                major: 9,
                kernel: "5.14.0-570.12.1.el9_6.x86_64",
                cpu: 2,
                mem_kb: 3735552,
                swap_kb: 2097148,
                swap_free_kb: 2097148,
                vm: "kvm",
                ct: "none",
                fw: "uefi",
                up: 8123,
            },
        ),
        (
            "rocky10",
            Want {
                id: "rocky",
                like: &["rhel", "centos", "fedora"],
                family: "redhat",
                name: "Rocky Linux",
                version: "10.0",
                major: 10,
                kernel: "6.12.0-55.12.1.el10_0.aarch64",
                cpu: 4,
                mem_kb: 8016384,
                swap_kb: 0,
                swap_free_kb: 0,
                vm: "apple",
                ct: "none",
                fw: "uefi",
                up: 59,
            },
        ),
        (
            "alma9",
            Want {
                id: "almalinux",
                like: &["rhel", "centos", "fedora"],
                family: "redhat",
                name: "AlmaLinux",
                version: "9.6",
                major: 9,
                kernel: "5.14.0-570.17.1.el9_6.x86_64",
                cpu: 1,
                mem_kb: 1817600,
                swap_kb: 1048572,
                swap_free_kb: 1040380,
                vm: "microsoft",
                ct: "none",
                fw: "bios",
                up: 1209600,
            },
        ),
        (
            "ubuntu2404",
            Want {
                id: "ubuntu",
                like: &["debian"],
                family: "debian",
                name: "Ubuntu",
                version: "24.04",
                major: 24,
                kernel: "6.8.0-60-generic",
                cpu: 2,
                mem_kb: 4013256,
                swap_kb: 4194300,
                swap_free_kb: 4194300,
                vm: "qemu",
                ct: "podman",
                fw: "uefi",
                up: 333,
            },
        ),
    ];
    for (label, w) in wants {
        let r = plan(&all_facts_recipe(label), fake(label));
        assert_eq!(r.status, AggregateStatus::Success, "{}", label);
        // The existing facts: the same values as before F1.
        assert_eq!(r.facts.os_name, w.name, "{}", label);
        assert_eq!(r.facts.os_family, w.family, "{}", label);
        assert_eq!(r.facts.os_version, w.version, "{}", label);
        assert_eq!(
            status(&r, FactName::OsVersionMajor),
            i(w.major),
            "{}",
            label
        );
        assert_eq!(status(&r, FactName::OsId), s(w.id), "{}", label);
        assert_eq!(
            status(&r, FactName::OsIdLike),
            FactStatus::Ok(Value::List(
                w.like.iter().map(|x| Value::Str(x.to_string())).collect()
            )),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::KernelRelease),
            s(w.kernel),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::KernelVersion),
            s(fixture(label, "version").trim_end()),
            "{}",
            label
        );
        assert_eq!(status(&r, FactName::CpuCount), i(w.cpu), "{}", label);
        assert_eq!(
            status(&r, FactName::MemoryTotalBytes),
            i(w.mem_kb * 1024),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::SwapTotalBytes),
            i(w.swap_kb * 1024),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::SwapFreeBytes),
            i(w.swap_free_kb * 1024),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::VirtualizationType),
            s(w.vm),
            "{}",
            label
        );
        assert_eq!(
            status(&r, FactName::VirtualizationContainer),
            s(w.ct),
            "{}",
            label
        );
        assert_eq!(status(&r, FactName::BootFirmware), s(w.fw), "{}", label);
        assert_eq!(status(&r, FactName::UptimeSeconds), i(w.up), "{}", label);
        assert_eq!(
            status(&r, FactName::BootId),
            s(fixture(label, "boot_id").trim_end()),
            "{}",
            label
        );
        // Every fact has a record with its source and time; generation 0.
        for n in FactName::ALL {
            let rec = &r.facts.records[&n];
            assert!(rec.collected_at.unix_ms > 0, "{}", n.path());
            assert_eq!(rec.source, n.source(), "{}", n.path());
            assert!(!rec.source.is_empty(), "{}", n.path());
            assert_eq!(rec.generation, 0);
        }
    }
}

/// The five facts of v0.1 (and `os.version_major`) give the values the
/// required collection always gave, with or without the new queries.
#[test]
fn the_existing_facts_do_not_change() {
    for label in LABELS {
        let dir = trusted_root(&format!("f1-compat-{}", label));
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/f1-compat\n      content: \"{{ facts.hostname }}|{{ facts.os.name }}|{{ facts.os.family }}|{{ facts.os.version }}|{{ facts.os.version_major }}|{{ facts.arch }}\\n\"\n",
        );
        let legacy = plan(&recipe, base_fake(label));
        let with_new = plan(&all_facts_recipe(label), fake(label));
        for (a, b) in [
            (&legacy.facts.hostname, &with_new.facts.hostname),
            (&legacy.facts.os_name, &with_new.facts.os_name),
            (&legacy.facts.os_family, &with_new.facts.os_family),
            (&legacy.facts.os_version, &with_new.facts.os_version),
            (&legacy.facts.arch, &with_new.facts.arch),
        ] {
            assert_eq!(a, b, "{}", label);
        }
        // A recipe that references no new fact runs no fact query.
        assert!(
            !legacy
                .commands
                .iter()
                .any(|c| FactQuery::from_argv(&c.program, &c.args).is_some()),
            "{}",
            label
        );
    }
}

/// The queries are the closed set with the documented argv: no shell, no
/// recipe value, one each, and only those the recipe references.
#[test]
fn the_queries_are_the_documented_fixed_argv() {
    let want: Vec<(&str, Vec<&str>)> = vec![
        (
            "/usr/bin/head",
            vec!["-c", "65537", "--", "/proc/sys/kernel/osrelease"],
        ),
        (
            "/usr/bin/head",
            vec!["-c", "65537", "--", "/proc/sys/kernel/version"],
        ),
        ("/usr/bin/head", vec!["-c", "65537", "--", "/proc/meminfo"]),
        ("/usr/bin/head", vec!["-c", "65537", "--", "/proc/uptime"]),
        (
            "/usr/bin/head",
            vec!["-c", "65537", "--", "/proc/sys/kernel/random/boot_id"],
        ),
        ("/usr/bin/nproc", vec!["--all"]),
        ("/usr/bin/systemd-detect-virt", vec!["--vm"]),
        ("/usr/bin/systemd-detect-virt", vec!["--container"]),
        (
            "/usr/bin/stat",
            vec![
                "-c",
                "%F|%a|%u|%g|%s|%d|%i|%y|%z",
                "--",
                "/sys/firmware/efi",
            ],
        ),
    ];
    let got: Vec<(&str, Vec<String>)> = FactQuery::ALL.iter().map(|q| q.argv()).collect();
    assert_eq!(got.len(), want.len());
    for ((gp, ga), (wp, wa)) in got.iter().zip(&want) {
        assert_eq!(gp, wp);
        assert_eq!(ga, wa);
    }
    assert_eq!(MAX_FACT_READ, 64 * 1024);
    // In a run: each query once, as a plain argv (no shell).
    let r = plan(&all_facts_recipe("rocky9"), fake("rocky9"));
    for q in FactQuery::ALL {
        let (p, a) = q.argv();
        let n = r
            .commands
            .iter()
            .filter(|c| c.program == p && c.args == a)
            .count();
        assert_eq!(n, 1, "{:?}", q);
    }
    assert!(!r.commands.iter().any(|c| c.program.ends_with("/sh")
        && c.args
            .iter()
            .any(|a| a.contains("/proc/") || a.contains("detect-virt"))));
    // Only the referenced queries.
    let dir = trusted_root("f1-only-mem");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: f\n    type: file\n    when: facts.memory.total_bytes > 0\n    with:\n      path: /etc/f1-mem\n      content: x\n",
    );
    let r = plan(&recipe, fake("rocky9"));
    let ran: Vec<FactQuery> = r
        .commands
        .iter()
        .filter_map(|c| FactQuery::from_argv(&c.program, &c.args))
        .collect();
    assert_eq!(ran, vec![FactQuery::MemInfo]);
}

// ---------------------------------------------------------------------------
// §8.5 4-6 and Owner §6.4: a failed query makes its facts unavailable only;
// strict parsing; 64 KiB.
// ---------------------------------------------------------------------------

fn interpret_one(q: FactQuery, o: &Output) -> Vec<(FactName, FactStatus)> {
    sinter::facts::interpret(q, o)
}

fn causes(q: FactQuery, o: &Output) -> Vec<String> {
    interpret_one(q, o)
        .into_iter()
        .map(|(_, st)| match st {
            FactStatus::Unavailable(c) => c.to_string(),
            FactStatus::Ok(v) => panic!("{:?} gave a value {:?} for {:?}", q, v, o),
        })
        .collect()
}

#[test]
fn malformed_answers_are_unavailable_with_a_cause_never_a_guess() {
    let file = FactQuery::KernelOsRelease;
    let big = vec![b'a'; MAX_FACT_READ + 1];
    for (o, want) in [
        (out(127, b"", b"not found"), "not_installed"),
        (out(1, b"", b"head: cannot open"), "exit_status"),
        (out(0, b"5.14\n", b"warning"), "diagnostic"),
        (out(0, &big, b""), "too_large"),
        (out(0, b"\xff\xfe\n", b""), "not_utf8"),
        (out(0, b"", b""), "malformed"),
        (out(0, b"a\nb\n", b""), "malformed"),
        (out(0, b"no newline", b""), "malformed"),
        (out(0, b"tab\there\n", b""), "malformed"),
    ] {
        assert_eq!(causes(file, &o), vec![want.to_string()], "{:?}", o);
    }
    let truncated = Output {
        stdout_truncated: true,
        ..out(0, b"5.14\n", b"")
    };
    assert_eq!(causes(file, &truncated), vec!["too_large".to_string()]);
    let killed = Output {
        completion: Completion::Indeterminate {
            started: true,
            reason: "x".into(),
        },
        ..out(0, b"", b"")
    };
    assert_eq!(causes(file, &killed), vec!["command_failed".to_string()]);
    // Exactly 64 KiB is accepted (one line would be too long: meminfo).
    let mut exact = b"MemTotal: 1 kB\nSwapTotal: 2 kB\nSwapFree: 3 kB\n".to_vec();
    while exact.len() < MAX_FACT_READ - 1 {
        exact.extend_from_slice(b"X");
    }
    exact.push(b'\n');
    assert_eq!(exact.len(), MAX_FACT_READ);
    let st = interpret_one(FactQuery::MemInfo, &out(0, &exact, b""));
    assert_eq!(st[0].1, i(1024));
    let mut over = exact.clone();
    over.push(b'\n');
    assert_eq!(
        causes(FactQuery::MemInfo, &out(0, &over, b"")),
        vec!["too_large"; 3]
    );

    // meminfo: a missing key, a bad unit, a repeated key, an overflow.
    let mem = |t: &str| interpret_one(FactQuery::MemInfo, &out(0, t.as_bytes(), b""));
    let m = mem("MemTotal: 10 kB\nSwapTotal: 1 MB\nSwapFree: 1 kB\nSwapFree: 1 kB\n");
    assert_eq!(m[0].1, i(10240));
    assert_eq!(m[1].1, FactStatus::Unavailable("malformed"));
    assert_eq!(m[2].1, FactStatus::Unavailable("malformed"));
    let m = mem("MemTotal: 99999999999999999 kB\n");
    assert_eq!(m[0].1, FactStatus::Unavailable("malformed"));
    assert_eq!(m[1].1, FactStatus::Unavailable("missing"));
    let m = mem("MemTotal: -1 kB\nSwapTotal: 01 kB\nSwapFree: 1.5 kB\n");
    assert!(m
        .iter()
        .all(|(_, st)| *st == FactStatus::Unavailable("malformed")));

    // uptime, boot id, nproc.
    let up = |t: &str| {
        interpret_one(FactQuery::Uptime, &out(0, t.as_bytes(), b""))[0]
            .1
            .clone()
    };
    assert_eq!(up("12.99 40.00\n"), i(12));
    for bad in ["", "12\n", "x 1\n", "-1.0 2.0\n", "12.99\n", "1e3 2\n"] {
        assert!(matches!(up(bad), FactStatus::Unavailable(_)), "{:?}", bad);
    }
    let boot = |t: &str| {
        interpret_one(FactQuery::BootId, &out(0, t.as_bytes(), b""))[0]
            .1
            .clone()
    };
    assert_eq!(
        boot("0b8f3c1e-0000-4000-8000-000000000001\n"),
        s("0b8f3c1e-0000-4000-8000-000000000001")
    );
    for bad in [
        "0B8F3C1E-0000-4000-8000-000000000001\n",
        "0b8f3c1e000040008000000000000001\n",
        "0b8f3c1e-0000-4000-8000-00000000000\n",
        "0b8f3c1e-0000-4000-8000-000000000001",
        "zb8f3c1e-0000-4000-8000-000000000001\n",
    ] {
        assert_eq!(boot(bad), FactStatus::Unavailable("malformed"), "{:?}", bad);
    }
    let cpu = |t: &str| {
        interpret_one(FactQuery::CpuCount, &out(0, t.as_bytes(), b""))[0]
            .1
            .clone()
    };
    assert_eq!(cpu("8\n"), i(8));
    for bad in ["0\n", "-1\n", "08\n", "8 \n", "eight\n", "8"] {
        assert_eq!(cpu(bad), FactStatus::Unavailable("malformed"), "{:?}", bad);
    }
}

#[test]
fn detect_virt_and_firmware_accept_only_their_documented_forms() {
    let vm = |code: i32, t: &str, e: &str| {
        interpret_one(FactQuery::VirtVm, &out(code, t.as_bytes(), e.as_bytes()))[0]
            .1
            .clone()
    };
    assert_eq!(vm(0, "kvm\n", ""), s("kvm"));
    assert_eq!(vm(1, "none\n", ""), s("none"));
    assert_eq!(
        vm(0, "frobvisor\n", ""),
        FactStatus::Unavailable("unknown_value")
    );
    // A container name is not a VM type (and the reverse).
    assert_eq!(
        vm(0, "docker\n", ""),
        FactStatus::Unavailable("unknown_value")
    );
    assert_eq!(
        vm(0, "none\n", ""),
        FactStatus::Unavailable("unknown_value")
    );
    assert_eq!(vm(1, "kvm\n", ""), FactStatus::Unavailable("malformed"));
    assert_eq!(
        vm(127, "", "not found"),
        FactStatus::Unavailable("not_installed")
    );
    assert_eq!(vm(2, "", ""), FactStatus::Unavailable("exit_status"));
    assert_eq!(
        vm(0, "kvm\n", "warn"),
        FactStatus::Unavailable("diagnostic")
    );
    let ct = |code: i32, t: &str| {
        interpret_one(FactQuery::VirtContainer, &out(code, t.as_bytes(), b""))[0]
            .1
            .clone()
    };
    assert_eq!(ct(0, "podman\n"), s("podman"));
    assert_eq!(ct(0, "kvm\n"), FactStatus::Unavailable("unknown_value"));
    let fw = |code: i32, t: &str, e: &str| {
        interpret_one(FactQuery::Firmware, &out(code, t.as_bytes(), e.as_bytes()))[0]
            .1
            .clone()
    };
    assert_eq!(fw(0, STAT_EFI_DIR, ""), s("uefi"));
    assert_eq!(fw(1, "", STAT_EFI_NOENT), s("bios"));
    // A symbolic link is not followed and is not a firmware directory
    // (design §8.2), whatever it points to; nor is a regular file.
    assert_eq!(
        fw(0, STAT_EFI_LINK, ""),
        FactStatus::Unavailable("unknown_value")
    );
    assert_eq!(
        fw(
            0,
            &STAT_EFI_DIR.replacen("directory", "regular file", 1),
            ""
        ),
        FactStatus::Unavailable("unknown_value")
    );
    assert_eq!(fw(127, "", ""), FactStatus::Unavailable("not_installed"));
    // Only a clean "no such file" proves absence: another diagnostic, an
    // empty answer, a malformed record are unavailable, never BIOS.
    assert_eq!(
        fw(
            1,
            "",
            "stat: cannot statx '/sys/firmware/efi': Permission denied\n"
        ),
        FactStatus::Unavailable("diagnostic")
    );
    assert_eq!(fw(1, "", ""), FactStatus::Unavailable("diagnostic"));
    assert_eq!(fw(2, "", ""), FactStatus::Unavailable("diagnostic"));
    assert_eq!(fw(0, "", ""), FactStatus::Unavailable("malformed"));
    assert_eq!(
        fw(0, "directory\n", ""),
        FactStatus::Unavailable("malformed")
    );
}

/// A target without the tools (every preset answers 127): the connection
/// goes on, every new fact is unavailable, the required facts are there.
#[test]
fn missing_tools_make_new_facts_unavailable_without_stopping_the_connection() {
    for label in LABELS {
        // Every scripted target answers boot.id by default (approval
        // paths need it); this one has no source for it either.
        let r = plan(&all_facts_recipe(label), base_fake(label).without_boot_id());
        assert_eq!(r.status, AggregateStatus::Success, "{}", label);
        for n in FactName::ALL.into_iter().filter(|n| n.query().is_some()) {
            assert_eq!(
                status(&r, n),
                FactStatus::Unavailable("not_installed"),
                "{} {}",
                label,
                n.path()
            );
        }
        assert!(!r.facts.hostname.is_empty());
        // The resource that renders them is Unknown in plan.
        let f = find(&r, "f");
        assert!(f.unknown, "{:?}", f);
    }
}

/// A required fact longer than 64 KiB is a connection error (exit 3), as a
/// failed required read always was.
#[test]
fn a_required_fact_over_64_kib_is_a_connection_error() {
    let dir = trusted_root("f1-required-big");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: f\n    type: file\n    with:\n      path: /etc/x\n      content: x\n",
    );
    let mut f = base_fake("rocky9");
    f.os_release
        .push_str(&format!("PAD=\"{}\"\n", "a".repeat(MAX_FACT_READ)));
    let Err(e) = try_run_recipe_fake(&recipe, Mode::Plan, false, f) else {
        panic!("the run connected")
    };
    assert_eq!(e.kind.exit_code(), 3, "{}", e.message);
    assert!(e.message.contains("/etc/os-release"), "{}", e.message);
    // Exactly at the limit is accepted.
    let mut f = base_fake("rocky9");
    let pad = MAX_FACT_READ - f.os_release.len() - "PAD=\"\"\n".len();
    f.os_release
        .push_str(&format!("PAD=\"{}\"\n", "a".repeat(pad)));
    assert_eq!(f.os_release.len(), MAX_FACT_READ);
    try_run_recipe_fake(&recipe, Mode::Plan, false, f).unwrap();
    // A missing os-release is the connection error of before.
    let mut f = base_fake("rocky9");
    f.os_release = "PAD=1\n".into();
    let Err(e) = try_run_recipe_fake(&recipe, Mode::Plan, false, f) else {
        panic!("the run connected")
    };
    assert_eq!(e.kind.exit_code(), 3, "{}", e.message);
}

// ---------------------------------------------------------------------------
// §8.5 5: an unavailable fact is Unknown fact_unavailable: plan shows
// unknown, apply fails before the change, never false.
// ---------------------------------------------------------------------------

#[test]
fn an_unavailable_fact_is_unknown_in_plan_and_fails_apply_before_the_change() {
    for when in [
        "facts.virtualization.type == \"kvm\"",
        "facts.virtualization.type != \"kvm\"",
        "!(facts.cpu.count > 2)",
        "facts.cpu.count > 2 || false",
        "\"rhel\" in facts.os.id_like && facts.boot.firmware == \"uefi\"",
    ] {
        let dir = trusted_root("f1-unavail");
        let path = dir.join("out.conf");
        let recipe = write_recipe(
            &dir,
            "r.yaml",
            &format!(
                "version: 1\nresources:\n  - id: f\n    type: file\n    when: {:?}\n    with:\n      path: {}\n      content: x\n",
                when,
                path.display()
            ),
        );
        // Every query fails: not one of them may decide the condition.
        let p = plan(&recipe, base_fake("rocky9"));
        let f = find(&p, "f");
        assert!(f.unknown, "{}: {:?}", when, f);
        assert_eq!(f.change, Change::None, "{}", when);
        let why = f.reason.clone().unwrap_or_default();
        assert!(
            why.starts_with("condition is Unknown in plan (fact_unavailable: facts."),
            "{}: {}",
            when,
            why
        );
        // apply: failed before the change, nothing written, not skipped.
        let a = run_recipe_fake(&recipe, Mode::Apply, false, base_fake("rocky9"));
        let f = find(&a, "f");
        assert_eq!(f.execution, Execution::Failed, "{}: {:?}", when, f);
        assert!(
            f.reason
                .as_deref()
                .unwrap_or_default()
                .contains("when evaluated to Unknown in apply (fact_unavailable: facts."),
            "{:?}",
            f.reason
        );
        assert_eq!(mutation_command_count(&a), 0, "{}", when);
        assert!(!path.exists());
        assert_ne!(a.status, AggregateStatus::Success);
    }
}

/// The same recipe with the facts available decides normally.
#[test]
fn an_available_fact_decides_the_condition() {
    let dir = trusted_root("f1-avail");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: on\n    type: file\n    when: facts.virtualization.type == \"kvm\" && facts.cpu.count >= 2\n    with:\n      path: /etc/f1-on\n      content: x\n  - id: off\n    type: file\n    when: facts.boot.firmware == \"bios\"\n    with:\n      path: /etc/f1-off\n      content: x\n",
    );
    let r = plan(&recipe, fake("rocky9"));
    assert_eq!(find(&r, "on").change, Change::Changed);
    assert!(!find(&r, "on").unknown);
    assert_eq!(find(&r, "off").execution, Execution::NotRun);
    assert!(!find(&r, "off").unknown);
}

// ---------------------------------------------------------------------------
// §11.3: a change to what a fact describes makes it stale.
// ---------------------------------------------------------------------------

#[test]
fn a_hostname_change_makes_facts_hostname_stale_for_the_rest_of_the_run() {
    let dir = trusted_root("f4-stale");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: h\n    type: hostname\n    with: { name: web01 }\n  - id: f\n    type: file\n    depends_on: [h]\n    when: facts.hostname == \"web01\"\n    with:\n      path: /etc/f4-stale\n      content: x\n",
    );
    let fake = || {
        base_fake("rocky9")
            .as_root()
            .with_hostnamectl("rocky9.test", "rocky9.test")
    };
    let r = run_recipe_fake(&recipe, Mode::Plan, true, fake());
    assert_eq!(find(&r, "h").change, Change::Changed);
    let f = find(&r, "f");
    assert!(f.unknown, "{:?}", f);
    assert_eq!(
        f.reason.as_deref(),
        Some("condition is Unknown in plan (fact_stale: facts.hostname after h changed)")
    );
    assert_eq!(
        r.facts.stale.get(&FactName::Hostname).map(String::as_str),
        Some("h")
    );
    // The record shows it stale (no value); the snapshot keeps the collection.
    let doc = sinter::output::run_report_json(&r, "plan");
    let rec = doc["fact_records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "hostname")
        .unwrap()
        .clone();
    assert_eq!(rec["status"], "stale");
    assert_eq!(rec["by"], "h");
    assert!(rec.get("value").is_none());
    assert_eq!(r.fact_snapshot.host_identity().1, "rocky9.test");
    // Unchanged hostname: not stale.
    let same = base_fake("rocky9")
        .as_root()
        .with_hostnamectl("web01", "web01");
    let mut same = same;
    same.hostname = "web01".into();
    let r = run_recipe_fake(&recipe, Mode::Plan, true, same);
    assert_eq!(find(&r, "h").change, Change::None);
    assert_eq!(find(&r, "f").change, Change::Changed);
    assert!(r.facts.stale.is_empty());
}

// ---------------------------------------------------------------------------
// §11.5: the inputs_digest of a resource.
// ---------------------------------------------------------------------------

const KEY: &[u8] = b"f4-test-key-0123456789abcdef0123";

fn digest_of(r: &RunReport, id: &str) -> String {
    r.resource_inputs[id].keyed_digest(KEY)
}

#[test]
fn the_inputs_digest_follows_exactly_the_referenced_facts() {
    let dir = trusted_root("f4-digest");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: mem\n    type: file\n    when: facts.memory.total_bytes > 0\n    with:\n      path: /etc/f4-mem\n      content: \"{{ facts.kernel.release }}\\n\"\n  - id: none\n    type: file\n    with:\n      path: /etc/f4-none\n      content: x\n",
    );
    let a = plan(&recipe, fake("rocky9"));
    let b = plan(&recipe, fake("rocky9"));
    // The same state: the same digest (time and order of collection are not
    // part of it).
    assert_eq!(digest_of(&a, "mem"), digest_of(&b, "mem"));
    assert_eq!(digest_of(&a, "none"), digest_of(&b, "none"));
    let body = a.resource_inputs["mem"].body();
    assert_eq!(body["schema"], "sinter-resource-inputs/1");
    assert_eq!(body["probes"], serde_json::json!([]));
    let names: Vec<&str> = body["facts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["kernel.release", "memory.total_bytes"]);
    assert!(!body.to_string().contains("collected_at"));
    // A referenced fact changes: the digest changes.
    let changed_mem = |t: &str| {
        base_fake("rocky9").with_fact_answers(
            answers("rocky9")
                .into_iter()
                .map(|(q, o)| {
                    if q == FactQuery::MemInfo {
                        (q, out(0, t.as_bytes(), b""))
                    } else {
                        (q, o)
                    }
                })
                .collect::<Vec<_>>(),
        )
    };
    let c = plan(
        &recipe,
        changed_mem("MemTotal: 999 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"),
    );
    assert_ne!(digest_of(&a, "mem"), digest_of(&c, "mem"));
    // Available -> unavailable also changes it.
    let d = plan(&recipe, changed_mem("garbage\n"));
    assert_ne!(digest_of(&a, "mem"), digest_of(&d, "mem"));
    // An unreferenced fact changes (the swap values of the same query, the
    // uptime): the digest stays.
    let e = plan(
        &recipe,
        changed_mem(
            &fixture("rocky9", "meminfo")
                .replace("SwapFree:        2097148", "SwapFree:              1"),
        ),
    );
    assert_eq!(digest_of(&a, "mem"), digest_of(&e, "mem"));
    // Another key gives another digest of the same body.
    assert_ne!(
        a.resource_inputs["mem"].keyed_digest(KEY),
        a.resource_inputs["mem"].keyed_digest(b"another-key-another-key-another!")
    );
    // A resource that references no fact binds the empty body.
    assert!(a.resource_inputs["none"].is_empty());
}

/// The kernel release of a re-installed or replaced target differs: the
/// digest is the basis of detecting a changed host (Owner §6.4).
#[test]
fn a_different_target_gives_a_different_digest() {
    let dir = trusted_root("f4-host");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nresources:\n  - id: k\n    type: file\n    when: facts.kernel.release != \"\" && facts.os.id == \"rocky\"\n    with:\n      path: /etc/f4-k\n      content: x\n",
    );
    let a = plan(&recipe, fake("rocky9"));
    let b = plan(&recipe, fake("rocky10"));
    assert_ne!(digest_of(&a, "k"), digest_of(&b, "k"));
    let (boot_a, host_a) = a.fact_snapshot.host_identity();
    // boot.id is not referenced: not collected, so the snapshot cannot
    // prove the host (SR1 collects it on an approval path).
    assert_eq!(boot_a, None);
    assert_eq!(host_a, "rocky9.test");
    assert_eq!(a.fact_snapshot.probe_count(), 0);
    let all = plan(&all_facts_recipe("rocky9"), fake("rocky9"));
    assert_eq!(
        all.fact_snapshot.host_identity().0,
        Some("0b8f3c1e-0000-4000-8000-000000000001")
    );
}

// ---------------------------------------------------------------------------
// Owner §6.4: outputs, side effects.
// ---------------------------------------------------------------------------

#[test]
fn fact_records_in_the_documents_name_source_and_status_and_plan_mutates_nothing() {
    let r = plan(&all_facts_recipe("ubuntu2404"), fake("ubuntu2404"));
    assert_eq!(mutation_command_count(&r), 0);
    let doc = sinter::output::run_report_json(&r, "plan");
    let recs = doc["fact_records"].as_array().unwrap();
    assert_eq!(recs.len(), FactName::ALL.len());
    for rec in recs {
        assert!(
            rec["source"].as_str().is_some_and(|s| !s.is_empty()),
            "{}",
            rec
        );
        // The time is in the record, not in the document.
        assert!(rec.get("collected_at").is_none(), "{}", rec);
        assert_eq!(rec["generation"], 0);
        assert_eq!(rec["status"], "ok", "{}", rec);
    }
    let vt = recs.iter().find(|v| v["name"] == "uptime_seconds").unwrap();
    assert_eq!(vt["volatile"], true);
    // Unavailable: a cause code, never a value or the raw answer.
    let mut f = fake("ubuntu2404");
    f.facts.insert(
        FactQuery::KernelOsRelease,
        out(0, b"F1_RAW_ANSWER_CANARY\nsecond line\n", b""),
    );
    let r = plan(&all_facts_recipe("ubuntu2404"), f);
    let doc = sinter::output::run_report_json(&r, "plan");
    let text = doc.to_string();
    assert!(!text.contains("F1_RAW_ANSWER_CANARY"), "{}", text);
    let k = doc["fact_records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "kernel.release")
        .unwrap()
        .clone();
    assert_eq!(k["status"], "unavailable");
    assert_eq!(k["cause"], "malformed");
    assert!(k.get("value").is_none());
}

/// A sensitive resource that references a fact: the fact's value is not a
/// secret, but nothing of the resource leaks through the fact path either.
#[test]
fn a_sensitive_resource_reading_facts_leaks_nothing() {
    let dir = trusted_root("f4-sensitive");
    let recipe = write_recipe(
        &dir,
        "r.yaml",
        "version: 1\nvars:\n  pw:\n    value: F4_SECRET_CANARY_DO_NOT_PRINT\n    sensitive: true\nresources:\n  - id: s\n    type: file\n    sensitive: true\n    when: facts.memory.total_bytes > 0\n    with:\n      path: /etc/f4-secret\n      content: \"{{ vars.pw }}:{{ facts.cpu.count }}\\n\"\n",
    );
    for f in [fake("rocky9"), base_fake("rocky9")] {
        let r = plan(&recipe, f);
        let doc = sinter::output::run_report_json(&r, "plan").to_string();
        assert!(!doc.contains("F4_SECRET_CANARY"), "{}", doc);
        let body = r.resource_inputs["s"].body().to_string();
        assert!(!body.contains("F4_SECRET_CANARY"), "{}", body);
    }
}
