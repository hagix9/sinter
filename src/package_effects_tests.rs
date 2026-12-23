use super::*;

/// Modeled on `apt-get -s install chrony` on Ubuntu 24.04 (V0, P2C-F02):
/// chrony conflicts with systemd-timesyncd, which apt removes.
pub(crate) const CHRONY_SIM: &str = "\
NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
The following packages will be REMOVED:
  systemd-timesyncd
The following NEW packages will be installed:
  chrony
0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.
Remv systemd-timesyncd [255.4-1ubuntu8]
Inst chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
Conf chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
";

fn sim(text: &str) -> Knowledge {
    parse_apt_simulation("chrony", true, false, text.as_bytes(), b"")
}

fn set(k: &Knowledge) -> &EffectSet {
    match k {
        Knowledge::Determined { set, .. } => set,
        other => panic!("not determined: {other:?}"),
    }
}

#[test]
fn apt_simulation_names_the_conflict_removal_and_the_requested_install() {
    let k = sim(CHRONY_SIM);
    let s = set(&k);
    assert!(s.requested.is_some());
    assert_eq!(
        s.others,
        vec![PackageEffect {
            kind: EffectKind::Remove,
            name: "systemd-timesyncd".into(),
            arch: None,
            from: Some("255.4-1ubuntu8".into()),
            to: None,
        }]
    );
}

#[test]
fn apt_simulation_dependencies_and_upgrades() {
    let text = "\
Reading package lists...
2 upgraded, 2 newly installed, 0 to remove and 5 not upgraded.
Inst libfoo1 [1.0-1] (1.1-1 Ubuntu:24.04/noble-updates [amd64]) []
Inst libbar:i386 [2.0-1] (2.1-1 Ubuntu:24.04/noble-updates [i386])
Inst libdep (3.0-1 Ubuntu:24.04/noble [amd64])
Inst chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
Conf libdep (3.0-1 Ubuntu:24.04/noble [amd64])
Conf chrony (4.5-1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64])
";
    let k = sim(text);
    let s = set(&k);
    assert!(s.requested.is_some());
    assert_eq!(s.count(EffectKind::Install), 1);
    assert_eq!(s.count(EffectKind::Change), 2);
    let bar = s.others.iter().find(|e| e.name == "libbar").unwrap();
    assert_eq!(bar.arch.as_deref(), Some("i386"));
    assert_eq!(bar.from.as_deref(), Some("2.0-1"));
    assert_eq!(bar.to.as_deref(), Some("2.1-1"));
}

#[test]
fn apt3_summary_form_is_accepted() {
    let text = "\
Summary:
  Upgrading: 0, Installing: 1, Removing: 1, Not Upgrading: 0
Remv systemd-timesyncd [255.4-1ubuntu8]
Inst chrony (4.5-1ubuntu4.1 Ubuntu:26.04/resolute [amd64])
Conf chrony (4.5-1ubuntu4.1 Ubuntu:26.04/resolute [amd64])
";
    assert_eq!(set(&sim(text)).count(EffectKind::Remove), 1);
}

/// Measured on Ubuntu 26.04 (apt 3.2.2): the removal leaves another package
/// without its dependency until the install that follows, and APT appends
/// that package in a second bracket.
#[test]
fn apt_removal_with_a_list_of_broken_packages() {
    let text = "\
Summary:
  Upgrading: 0, Installing: 1, Removing: 1, Not Upgrading: 0
Remv chrony [4.8-2ubuntu1] [ubuntu-minimal:amd64 ]
Inst systemd-timesyncd (259.9-0ubuntu0.1 Ubuntu:26.04/resolute-updates [amd64])
Conf systemd-timesyncd (259.9-0ubuntu0.1 Ubuntu:26.04/resolute-updates [amd64])
";
    let parse = |t: &str| parse_apt_simulation("systemd-timesyncd", true, false, t.as_bytes(), b"");
    let k = parse(text);
    assert_eq!(
        set(&k).others,
        vec![PackageEffect {
            kind: EffectKind::Remove,
            name: "chrony".into(),
            arch: None,
            from: Some("4.8-2ubuntu1".into()),
            to: None,
        }]
    );
    // Other forms APT prints there: empty, and "a on b".
    for tail in ["[]", "[a:amd64 on b:amd64 c:i386 ]"] {
        let t = text.replace("[ubuntu-minimal:amd64 ]", tail);
        assert_eq!(set(&parse(&t)).count(EffectKind::Remove), 1, "{tail}");
    }
    // Anything else after the version is still not a complete answer.
    for tail in [
        "[ubuntu-minimal:amd64",
        "ubuntu-minimal",
        "[a] [b]",
        "[$(x)]",
    ] {
        let t = text.replace("[ubuntu-minimal:amd64 ]", tail);
        assert!(
            matches!(parse(&t), Knowledge::NotDetermined { .. }),
            "{tail}"
        );
    }
}

/// Never a guess: a count mismatch, a missing summary, a record that does
/// not parse, a failed or truncated run or an unknown diagnostic are not
/// determined (and never an empty set).
#[test]
fn apt_simulation_fails_closed() {
    let nd = |k: Knowledge| matches!(k, Knowledge::NotDetermined { .. });
    // count mismatch
    assert!(nd(sim(&CHRONY_SIM.replace("1 to remove", "0 to remove"))));
    // missing summary
    assert!(nd(sim(&CHRONY_SIM.replace(
        "0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\n",
        ""
    ))));
    // repeated summary
    assert!(nd(sim(&format!(
        "{CHRONY_SIM}0 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\n"
    ))));
    // unreadable record
    assert!(nd(sim(&CHRONY_SIM.replace(
        "Remv systemd-timesyncd [255.4-1ubuntu8]",
        "Remv systemd-timesyncd [255.4 1ubuntu8"
    ))));
    assert!(nd(sim(&format!("{CHRONY_SIM}Inst\n"))));
    // failure, truncation, unknown diagnostics
    assert!(nd(parse_apt_simulation(
        "chrony",
        false,
        false,
        CHRONY_SIM.as_bytes(),
        b""
    )));
    assert!(nd(parse_apt_simulation(
        "chrony",
        true,
        true,
        CHRONY_SIM.as_bytes(),
        b""
    )));
    assert!(nd(parse_apt_simulation(
        "chrony",
        true,
        false,
        CHRONY_SIM.as_bytes(),
        b"E: something\n"
    )));
    // An APT warning does not change the transaction.
    assert!(!nd(parse_apt_simulation(
        "chrony",
        true,
        false,
        CHRONY_SIM.as_bytes(),
        b"W: Target Packages is configured multiple times\n"
    )));
    // An empty answer is not "no side effects".
    assert!(nd(sim("")));
}

#[test]
fn dnf_table_rows_and_replaced_packages() {
    let rows = vec![
        DnfRow {
            section: "Installing:",
            name: "httpd",
            version: "2.4.62-1.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Installing dependencies:",
            name: "apr",
            version: "1.7.0-12.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Installing weak dependencies:",
            name: "mod_http2",
            version: "2.0.26-2.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Upgrading:",
            name: "openssl-libs",
            version: "1:3.2.2-6.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Cleanup:",
            name: "openssl-libs",
            version: "1:3.0.7-1.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Removing dependencies:",
            name: "old-tool",
            version: "1.0-1.el9".into(),
            arch: "noarch",
        },
    ];
    let replaced = vec![(
        "httpd-legacy".to_string(),
        "x86_64".to_string(),
        "2.2-1.el9".to_string(),
    )];
    let s = from_dnf_table("httpd", &rows, &replaced);
    assert!(s.requested.is_some());
    assert_eq!(s.count(EffectKind::Install), 2);
    assert_eq!(s.count(EffectKind::Change), 1);
    assert_eq!(s.count(EffectKind::Remove), 2);
}

#[test]
fn dnf_replacing_lines() {
    let t = "Installing:\n foo x86_64 1-1 baseos 1 k\n     replacing  bar.x86_64 0.9-1\n";
    assert_eq!(
        dnf_replaced(t).unwrap(),
        vec![("bar".into(), "x86_64".into(), "0.9-1".into())]
    );
    assert!(dnf_replaced("     replacing  bar 0.9-1\n").is_none());
}

fn apt_inv(lines: &[&str]) -> Inventory {
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    parse_inventory(PackageBackend::Apt, text.as_bytes()).unwrap()
}

#[test]
fn inventory_diff_finds_installs_removals_and_changes() {
    let before = apt_inv(&[
        "base-files\t13ubuntu10\tamd64\tinstall ok installed",
        "systemd-timesyncd\t255.4-1ubuntu8\tamd64\tinstall ok installed",
        "libfoo1\t1.0-1\tamd64\tinstall ok installed",
        "gone-already\t1\tamd64\tdeinstall ok config-files",
    ]);
    let after = apt_inv(&[
        "base-files\t13ubuntu10\tamd64\tinstall ok installed",
        "chrony\t4.5-1ubuntu4.1\tamd64\tinstall ok installed",
        "libfoo1\t1.1-1\tamd64\tinstall ok installed",
        "systemd-timesyncd\t255.4-1ubuntu8\tamd64\tdeinstall ok config-files",
        "gone-already\t1\tamd64\tdeinstall ok config-files",
    ]);
    let s = diff_inventories("chrony", &before, &after);
    assert!(s.requested.is_some());
    assert_eq!(s.count(EffectKind::Remove), 1);
    assert_eq!(s.count(EffectKind::Change), 1);
    assert_eq!(s.count(EffectKind::Install), 0);
    // An unchanged inventory has no effect and no requested install.
    let same = diff_inventories("chrony", &before, &before);
    assert_eq!(same, EffectSet::default());
}

#[test]
fn inventory_parse_fails_closed() {
    let bad =
        |b: PackageBackend, t: &str| assert!(parse_inventory(b, t.as_bytes()).is_none(), "{t}");
    bad(PackageBackend::Apt, "");
    bad(PackageBackend::Apt, "a\t1\tamd64\tinstall ok installed"); // no newline
    bad(
        PackageBackend::Apt,
        "a\t1\tamd64\tinstall ok half-configured\n",
    );
    bad(
        PackageBackend::Apt,
        "a:i386\t1\tamd64\tinstall ok installed\n",
    );
    bad(PackageBackend::Apt, "a\t1\tamd64\n");
    bad(PackageBackend::Dnf, "a\t0:1-1\n");
    bad(PackageBackend::Dnf, "a b\t0:1-1\tx86_64\n");
    // rpm's gpg-pubkey has no architecture; epoch 0 is dropped.
    let inv = parse_inventory(
        PackageBackend::Dnf,
        b"gpg-pubkey\t0:fd431d51-4ae0493b\t(none)\nbash\t0:5.1.8-9.el9\tx86_64\nopenssl-libs\t1:3.2.2-6.el9\tx86_64\n",
    )
    .unwrap();
    let after = parse_inventory(
        PackageBackend::Dnf,
        b"gpg-pubkey\t0:fd431d51-4ae0493b\t(none)\nbash\t0:5.1.8-9.el9\tx86_64\nopenssl-libs\t1:3.2.2-6.el9\tx86_64\nkernel-core\t0:5.14.0-1.el9\tx86_64\n",
    )
    .unwrap();
    let s = diff_inventories("nano", &inv, &after);
    assert_eq!(
        s.others,
        vec![PackageEffect {
            kind: EffectKind::Install,
            name: "kernel-core".into(),
            arch: Some("x86_64".into()),
            from: None,
            to: Some("5.14.0-1.el9".into()),
        }]
    );
    assert!(s.requested.is_none());
}

fn report(preview: Knowledge, actual: Option<Knowledge>, sensitive: bool) -> PackageSideEffects {
    PackageSideEffects {
        requested: "chrony".into(),
        sensitive,
        stage: if actual.is_some() {
            Stage::Apply
        } else {
            Stage::Plan
        },
        preview,
        actual,
    }
}

fn inv_knowledge(s: EffectSet) -> Knowledge {
    Knowledge::Determined {
        source: EffectSource::Inventory,
        set: s,
    }
}

#[test]
fn comparison_match_differs_unknown() {
    let preview = sim(CHRONY_SIM);
    let mut actual = set(&preview).clone();
    for e in &mut actual.others {
        e.arch = Some("amd64".into());
    }
    let r = report(preview.clone(), Some(inv_knowledge(actual.clone())), false);
    // apt names no architecture in a removal record: not fully compared.
    let arch_unknown = vec![NotCompared {
        kind: EffectKind::Remove,
        name: "systemd-timesyncd".into(),
        arch: Some("amd64".into()),
        fields: vec!["arch"],
    }];
    assert_eq!(
        r.comparison(),
        Some(Comparison::Partial {
            not_compared: arch_unknown.clone()
        })
    );

    let mut more = actual.clone();
    more.others.push(PackageEffect {
        kind: EffectKind::Install,
        name: "libextra".into(),
        arch: None,
        from: None,
        to: Some("1".into()),
    });
    let r = report(preview.clone(), Some(inv_knowledge(more)), false);
    match r.comparison().unwrap() {
        Comparison::Differs {
            only_in_preview,
            only_in_actual,
            not_compared,
        } => {
            assert!(only_in_preview.is_empty());
            assert_eq!(only_in_actual.len(), 1);
            assert_eq!(only_in_actual[0].name, "libextra");
            assert_eq!(not_compared, arch_unknown);
        }
        other => panic!("{other:?}"),
    }
    let r = report(
        preview.clone(),
        Some(Knowledge::NotDetermined {
            reason: REASON_MUTATION_UNFINISHED,
        }),
        false,
    );
    assert_eq!(r.comparison(), Some(Comparison::Unknown));
    // Plan has no comparison.
    assert_eq!(report(preview, None, false).comparison(), None);
}

/// Text and JSON say the same thing; a sensitive resource shows counts but
/// never a name or version.
#[test]
fn text_and_json_agree_and_redact() {
    let preview = sim(CHRONY_SIM);
    let mut actual = set(&preview).clone();
    actual.others[0].arch = Some("amd64".into());
    let r = report(preview.clone(), Some(inv_knowledge(actual)), false);
    let lines = r.text_lines();
    assert_eq!(
        lines,
        vec![
            "package side effects (predicted by apply right before the change, apt-get -s simulation): remove 1, install 0 other, change version 0",
            "  remove systemd-timesyncd 255.4-1ubuntu8",
            "package side effects (actual, installed-package list before and after): remove 1, install 0 other, change version 0",
            "  remove systemd-timesyncd 255.4-1ubuntu8 [amd64]",
            "package side effects: no difference found from the prediction made right before the change, but not everything could be compared",
            "  not compared: remove systemd-timesyncd [amd64]: architecture",
        ]
    );
    let j = r.to_json();
    assert_eq!(j["preview"]["counts"]["removals"], 1);
    assert_eq!(j["preview"]["removals"][0]["name"], "systemd-timesyncd");
    assert_eq!(j["actual"]["removals"][0]["from"], "255.4-1ubuntu8");
    assert_eq!(j["comparison"]["result"], "partial");

    let s = report(preview.clone(), None, true);
    let text = s.text_lines().join("\n");
    assert!(
        !text.contains("systemd-timesyncd") && !text.contains("255.4"),
        "{text}"
    );
    assert!(text.contains("remove [redacted]"), "{text}");
    let j = s.to_json().to_string();
    assert!(
        !j.contains("systemd-timesyncd") && !j.contains("chrony") && !j.contains("255.4"),
        "{j}"
    );
    assert!(j.contains("\"removals\":1"), "{j}");
}

/// v1.22.0 Phase 2-D: `dnf install glibc.i686` resolves to the top-level
/// row `glibc i686`, the requested package; a row of the same name for
/// another architecture is another package (a dependency install).
#[test]
fn dnf_arch_qualified_request_is_the_row_of_that_arch() {
    let rows = vec![
        DnfRow {
            section: "Installing:",
            name: "glibc",
            version: "2.34-100.el9".into(),
            arch: "i686",
        },
        DnfRow {
            section: "Installing dependencies:",
            name: "glibc",
            version: "2.34-100.el9".into(),
            arch: "x86_64",
        },
        DnfRow {
            section: "Installing dependencies:",
            name: "libgcc",
            version: "11.5.0-5.el9".into(),
            arch: "i686",
        },
    ];
    let s = from_dnf_table("glibc.i686", &rows, &[]);
    assert!(s.requested.is_some());
    let installs: Vec<(String, Option<String>)> = s
        .of_kind(EffectKind::Install)
        .into_iter()
        .map(|e| (e.name.clone(), e.arch.clone()))
        .collect();
    assert_eq!(
        installs,
        vec![
            ("glibc".to_string(), Some("x86_64".to_string())),
            ("libgcc".to_string(), Some("i686".to_string())),
        ]
    );
    // A top-level row of another architecture is not the requested package.
    let other = vec![DnfRow {
        section: "Installing:",
        name: "glibc",
        version: "2.34-100.el9".into(),
        arch: "x86_64",
    }];
    let s = from_dnf_table("glibc.i686", &other, &[]);
    assert!(s.requested.is_none());
    assert_eq!(s.count(EffectKind::Install), 1);
    // python3.11 stays a whole name.
    let py = vec![DnfRow {
        section: "Installing:",
        name: "python3.11",
        version: "3.11.7-1.el9".into(),
        arch: "x86_64",
    }];
    assert!(from_dnf_table("python3.11", &py, &[]).requested.is_some());
}

fn dnf_inv(lines: &[&str]) -> Inventory {
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    parse_inventory(PackageBackend::Dnf, text.as_bytes()).unwrap()
}

/// v1.22.0 Phase 2-D: the installed-package lists before and after
/// `dnf install glibc.i686`: the new `(glibc, i686)` entry is the requested
/// package; a new `(glibc, x86_64)` entry would be another package. APT
/// names are matched verbatim.
#[test]
fn inventory_diff_reads_an_arch_qualified_request_as_name_and_arch() {
    let before = dnf_inv(&["glibc\t0:2.34-100.el9\tx86_64"]);
    let after = dnf_inv(&[
        "glibc\t0:2.34-100.el9\tx86_64",
        "glibc\t0:2.34-100.el9\ti686",
        "libgcc\t0:11.5.0-5.el9\ti686",
    ]);
    let s = diff_inventories_for(PackageBackend::Dnf, "glibc.i686", &before, &after);
    assert!(s.requested.is_some());
    let installs: Vec<(String, Option<String>)> = s
        .of_kind(EffectKind::Install)
        .into_iter()
        .map(|e| (e.name.clone(), e.arch.clone()))
        .collect();
    assert_eq!(
        installs,
        vec![("libgcc".to_string(), Some("i686".to_string()))]
    );
    // Requested x86_64 while i686 appeared: the i686 entry is another package.
    let only_i686 = dnf_inv(&["glibc\t0:2.34-100.el9\ti686"]);
    let both = dnf_inv(&[
        "glibc\t0:2.34-100.el9\ti686",
        "glibc\t0:2.34-100.el9\tx86_64",
    ]);
    let s = diff_inventories_for(PackageBackend::Dnf, "glibc.x86_64", &only_i686, &both);
    assert!(s.requested.is_some() && s.others.is_empty());
    let s = diff_inventories_for(PackageBackend::Dnf, "glibc.i686", &only_i686, &both);
    assert!(s.requested.is_none());
    assert_eq!(s.count(EffectKind::Install), 1);
    // A plain DNF name and APT keep the verbatim rule.
    let s = diff_inventories_for(PackageBackend::Dnf, "glibc", &only_i686, &both);
    assert!(s.requested.is_some());
    assert_eq!(
        diff_inventories_for(PackageBackend::Dnf, "libgcc", &before, &after),
        diff_inventories("libgcc", &before, &after)
    );
    let apt_before = apt_inv(&["base-files\t13ubuntu10\tamd64\tinstall ok installed"]);
    let apt_after = apt_inv(&[
        "base-files\t13ubuntu10\tamd64\tinstall ok installed",
        "libfoo.i686\t1.0-1\tamd64\tinstall ok installed",
    ]);
    let s = diff_inventories_for(PackageBackend::Apt, "libfoo.i686", &apt_before, &apt_after);
    assert!(s.requested.is_some() && s.others.is_empty());
    let s = diff_inventories_for(PackageBackend::Apt, "libfoo", &apt_before, &apt_after);
    assert!(s.requested.is_none());
}

// ------------------------------------------- comparison (Phase 2-D-R1, P2D-F01)

fn fx(
    kind: EffectKind,
    name: &str,
    arch: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> PackageEffect {
    PackageEffect {
        kind,
        name: name.into(),
        arch: arch.map(String::from),
        from: from.map(String::from),
        to: to.map(String::from),
    }
}

fn install(name: &str, arch: Option<&str>, to: &str) -> PackageEffect {
    fx(EffectKind::Install, name, arch, None, Some(to))
}

fn remove(name: &str, arch: Option<&str>, from: &str) -> PackageEffect {
    fx(EffectKind::Remove, name, arch, Some(from), None)
}

fn change(name: &str, arch: Option<&str>, from: Option<&str>, to: &str) -> PackageEffect {
    fx(EffectKind::Change, name, arch, from, Some(to))
}

fn cmp(p: &[PackageEffect], a: &[PackageEffect]) -> Comparison {
    compare_sets(
        &EffectSet::of(None, p.to_vec()),
        &EffectSet::of(None, a.to_vec()),
    )
}

fn differs(c: &Comparison) -> bool {
    matches!(c, Comparison::Differs { .. })
}

#[test]
fn every_field_counts() {
    use EffectKind::*;
    let base = [
        install("a", Some("amd64"), "1"),
        remove("b", Some("amd64"), "1"),
        change("c", Some("amd64"), Some("1"), "2"),
    ];
    assert_eq!(cmp(&base, &base), Comparison::Match);
    assert_eq!(cmp(&[], &[]), Comparison::Match);
    for (i, other) in [
        (0, install("a", Some("amd64"), "2")),
        (0, install("a", Some("i386"), "1")),
        (0, install("a2", Some("amd64"), "1")),
        (0, remove("a", Some("amd64"), "1")),
        (1, remove("b", Some("amd64"), "2")),
        (1, remove("b", Some("all"), "1")),
        (2, change("c", Some("amd64"), Some("0"), "2")),
        (2, change("c", Some("amd64"), Some("1"), "3")),
        (2, change("c", Some("i386"), Some("1"), "2")),
    ] {
        let mut a = base.to_vec();
        a[i] = other.clone();
        for c in [cmp(&base, &a), cmp(&a, &base)] {
            assert!(differs(&c), "{other:?}: {c:?}");
        }
    }
    // Unknown on one side, or on both: never a match.
    for (i, other, fields) in [
        (0, fx(Install, "a", None, None, Some("1")), vec!["arch"]),
        (0, fx(Install, "a", Some("amd64"), None, None), vec!["to"]),
        (1, fx(Remove, "b", None, None, None), vec!["arch", "from"]),
        (2, change("c", None, None, "2"), vec!["arch", "from"]),
    ] {
        let mut a = base.to_vec();
        a[i] = other.clone();
        for c in [cmp(&base, &a), cmp(&a, &base), cmp(&a, &a)] {
            let Comparison::Partial { not_compared } = c else {
                panic!("{other:?}: {c:?}");
            };
            assert_eq!(not_compared.len(), 1);
            assert_eq!(not_compared[0].fields, fields);
        }
    }
}

#[test]
fn the_requested_package_is_compared_too() {
    let of = |r: Option<PackageEffect>| EffectSet::of(r, vec![]);
    let r = install("nano", Some("amd64"), "1");
    assert_eq!(
        compare_sets(&of(Some(r.clone())), &of(Some(r.clone()))),
        Comparison::Match
    );
    for other in [
        None,
        Some(install("nano", Some("amd64"), "2")),
        Some(install("nano", Some("i386"), "1")),
    ] {
        assert!(differs(&compare_sets(
            &of(Some(r.clone())),
            &of(other.clone())
        )));
    }
}

/// One side names no architecture and the name has several candidates.
#[test]
fn several_architectures_of_one_name_are_never_guessed() {
    // One removal predicted without an architecture, two done.
    let two = [
        remove("libfoo", Some("amd64"), "1"),
        remove("libfoo", Some("i386"), "1"),
    ];
    let Comparison::Differs {
        only_in_preview,
        only_in_actual,
        not_compared,
    } = cmp(&[remove("libfoo", None, "1")], &two)
    else {
        panic!();
    };
    assert!(only_in_preview.is_empty());
    assert_eq!(only_in_actual.len(), 1);
    // Which of the two it was is not known, so none is named.
    assert_eq!(not_compared[0].arch, None);
    assert_eq!(not_compared[0].fields, vec!["arch"]);
    // apt's own form: the foreign one is qualified, the other is not. The
    // known one is paired with its own entry first, in any order.
    for p in [
        vec![remove("libfoo", None, "1"), two[1].clone()],
        vec![two[1].clone(), remove("libfoo", None, "1")],
    ] {
        assert_eq!(
            cmp(&p, &two),
            Comparison::Partial {
                not_compared: vec![NotCompared {
                    kind: EffectKind::Remove,
                    name: "libfoo".into(),
                    arch: Some("amd64".into()),
                    fields: vec!["arch"],
                }]
            }
        );
    }
    // The pairing is a maximum one: the entry without any detail does not
    // take the only partner of the other.
    let p = [
        fx(EffectKind::Remove, "libfoo", None, None, None),
        remove("libfoo", None, "1"),
    ];
    let a = [
        remove("libfoo", Some("amd64"), "1"),
        remove("libfoo", Some("i386"), "2"),
    ];
    assert!(matches!(cmp(&p, &a), Comparison::Partial { .. }));
    assert!(matches!(cmp(&a, &p), Comparison::Partial { .. }));
}

/// apt upgrades `amd64` to `all`: the list shows a removal and an install.
#[test]
fn a_version_change_that_changes_the_architecture_is_partial() {
    let k = parse_apt_simulation(
        "nano",
        true,
        false,
        b"1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst foo [1.0-1] (2.0-1 Ubuntu:24.04/noble [all])\n",
        b"",
    );
    let before = apt_inv(&["foo\t1.0-1\tamd64\tinstall ok installed"]);
    let after = |v: &str| apt_inv(&[&format!("foo\t{v}\tall\tinstall ok installed")]);
    let actual = |v: &str| diff_inventories("nano", &before, &after(v));
    assert_eq!(
        compare_sets(set(&k), &actual("2.0-1")),
        Comparison::Partial {
            not_compared: vec![NotCompared {
                kind: EffectKind::Change,
                name: "foo".into(),
                arch: Some("all".into()),
                fields: vec!["arch"],
            }]
        }
    );
    assert!(differs(&compare_sets(set(&k), &actual("2.0-2"))));
}

/// A reinstall leaves no trace in the installed-package list.
#[test]
fn a_reinstall_is_not_compared() {
    let p = [change("foo", Some("x86_64"), Some("1-1"), "1-1")];
    assert_eq!(
        cmp(&p, &[]),
        Comparison::Partial {
            not_compared: vec![NotCompared {
                kind: EffectKind::Change,
                name: "foo".into(),
                arch: Some("x86_64".into()),
                fields: vec!["from", "to"],
            }]
        }
    );
    assert!(differs(&cmp(&p, &[remove("foo", Some("x86_64"), "1-1")])));
    // An upgrade that did not happen is a difference.
    assert!(differs(&cmp(
        &[change("foo", Some("x86_64"), None, "1-1")],
        &[]
    )));
}

/// Epoch 0 and no epoch are one rpm version; nothing that only looks alike
/// is equated, and an APT version is taken as printed.
#[test]
fn epoch_forms() {
    assert_eq!(rpm_evr("0:1.2-3"), "1.2-3");
    assert_eq!(rpm_evr("(none):1.2-3"), "1.2-3");
    for v in ["1.2-3", "1:1.2-3", "10:1.2-3", "00:1.2-3", "1.20-3"] {
        assert_eq!(rpm_evr(v), v);
    }
    let row = |version: &str| {
        from_dnf_table(
            "bash",
            &[DnfRow {
                section: "Installing:",
                name: "bash",
                version: version.into(),
                arch: "x86_64",
            }],
            &[],
        )
    };
    let actual = diff_inventories_for(
        PackageBackend::Dnf,
        "bash",
        &dnf_inv(&["setup\t0:1-1\tnoarch"]),
        &dnf_inv(&["setup\t0:1-1\tnoarch", "bash\t0:5.1.8-9.el9\tx86_64"]),
    );
    for v in ["5.1.8-9.el9", "0:5.1.8-9.el9"] {
        assert_eq!(compare_sets(&row(v), &actual), Comparison::Match, "{v}");
    }
    for v in ["1:5.1.8-9.el9", "5.1.8-9.el9_4", "5.1.08-9.el9"] {
        assert!(differs(&compare_sets(&row(v), &actual)), "{v}");
    }
}

/// dnf's `replacing` lines: another architecture of a changed package is a
/// removal of its own; for the changed one itself the line names the
/// version before.
#[test]
fn dnf_replaced_packages_are_read_by_architecture() {
    let rows = [DnfRow {
        section: "Upgrading:",
        name: "foo",
        version: "2-1".into(),
        arch: "x86_64",
    }];
    let rep = |arch: &str| ("foo".to_string(), arch.to_string(), "0:1-1".to_string());
    let s = from_dnf_table("bar", &rows, &[rep("i686"), rep("x86_64")]);
    assert_eq!(
        s.others,
        vec![
            remove("foo", Some("i686"), "1-1"),
            change("foo", Some("x86_64"), Some("1-1"), "2-1"),
        ]
    );
}

/// installonly packages: dnf removes the oldest kernel and installs a new
/// one; the list is told per version, as dnf's table is.
#[test]
fn installonly_versions_are_told_one_by_one() {
    let k = |v: &[&str]| {
        let l: Vec<String> = v
            .iter()
            .map(|v| format!("kernel-core\t0:{v}\tx86_64"))
            .collect();
        dnf_inv(&l.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let s = diff_inventories_for(
        PackageBackend::Dnf,
        "nano",
        &k(&["1-1", "2-1", "3-1"]),
        &k(&["2-1", "3-1", "4-1"]),
    );
    let table = from_dnf_table(
        "nano",
        &[
            DnfRow {
                section: "Installing dependencies:",
                name: "kernel-core",
                version: "4-1".into(),
                arch: "x86_64",
            },
            DnfRow {
                section: "Removing:",
                name: "kernel-core",
                version: "1-1".into(),
                arch: "x86_64",
            },
        ],
        &[],
    );
    assert_eq!(s, table);
    assert_eq!(compare_sets(&table, &s), Comparison::Match);
}
