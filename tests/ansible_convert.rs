//! `sinter convert ansible` (v1.22.0 track F, design
//! `docs/design/v1.22.0/ansible-convert.md`): golden corpus, determinism,
//! conservation (no unreported drop), loader validation of every output,
//! refusal of abnormal input, limits and the CLI contract.
//!
//! The corpus in `tests/fixtures/ansible/` is synthetic and written for these
//! tests. Nothing here contacts a host or runs Ansible.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sinter::convert::ansible::{
    convert, convert_with, Controller, Conversion, Status, MAX_INPUT_BYTES, MAX_ITEMS,
};

const FIXTURES: &[&str] = &[
    "01-converted",
    "02-partial",
    "03-unconverted",
    "04-constructs",
    "05-fail-closed",
    "06-empty",
    "07-become-user",
    "08-conflicts",
    "09-phase2b",
    "10-new-features",
];

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ansible")
}

fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// The playbook and the recipe both in the fixture directory, as the golden
/// recipes are (a `copy src` is then named `files/<src>` or `<src>`).
fn fixture_controller() -> Controller {
    let dir = std::fs::canonicalize(fixture_dir()).unwrap();
    Controller {
        playbook_dir: dir.clone(),
        recipe_dir: dir,
    }
}

fn run(stem: &str) -> Conversion {
    let input = std::fs::read(fixture_dir().join(format!("{}.yml", stem))).unwrap();
    let d = private_dir();
    convert_with(
        &format!("{}.yml", stem),
        &input,
        &format!("{}.recipe.yaml", stem),
        &format!("{}.report.json", stem),
        d.path(),
        Some(fixture_controller()),
    )
    .unwrap_or_else(|e| panic!("{}: {}", stem, e.message))
}

fn convert_bytes(input: &[u8]) -> Result<Conversion, sinter::error::SinterError> {
    let d = private_dir();
    convert(
        "in.yml",
        input,
        "out.yaml",
        "out.yaml.convert.json",
        d.path(),
    )
}

// ---------------------------------------------------------------------------
// Golden corpus: zero mis-conversions = exact equality with reviewed goldens
// ---------------------------------------------------------------------------

#[test]
fn golden_recipes_and_reports_match_exactly() {
    for stem in FIXTURES {
        let c = run(stem);
        let want_recipe =
            std::fs::read_to_string(fixture_dir().join(format!("{}.recipe.yaml", stem))).unwrap();
        let want_report =
            std::fs::read_to_string(fixture_dir().join(format!("{}.report.json", stem))).unwrap();
        assert_eq!(
            c.recipe, want_recipe,
            "{}: recipe differs from the golden file",
            stem
        );
        assert_eq!(
            c.report, want_report,
            "{}: report differs from the golden file",
            stem
        );
    }
}

/// The expected counts per fixture (converted, partial, unconverted).
#[test]
fn corpus_counts() {
    let want: &[(&str, usize, usize, usize)] = &[
        ("01-converted", 21, 0, 0),
        ("02-partial", 0, 11, 1),
        ("03-unconverted", 2, 1, 28),
        ("04-constructs", 1, 0, 33),
        ("05-fail-closed", 0, 0, 2),
        ("06-empty", 0, 0, 0),
        ("07-become-user", 0, 0, 3),
        ("08-conflicts", 0, 1, 4),
        ("09-phase2b", 19, 10, 21),
        ("10-new-features", 17, 0, 24),
    ];
    for (stem, c, p, u) in want {
        let r = run(stem);
        assert_eq!(
            (r.counts.converted, r.counts.partial, r.counts.unconverted),
            (*c, *p, *u),
            "{}",
            stem
        );
        assert_eq!(r.complete, *p == 0 && *u == 0, "{}", stem);
    }
}

/// Every supported module converts on its happy path (fixture 01, plus
/// sysctl which is always partial by design, fixture 02).
#[test]
fn every_supported_module_has_a_happy_path() {
    let c = run("01-converted");
    let mut modules: Vec<String> = c
        .items
        .iter()
        .filter(|i| i.status == Status::Converted)
        .filter_map(|i| i.module.clone())
        .map(|m| {
            m.trim_start_matches("ansible.builtin.")
                .trim_start_matches("community.general.")
                .to_string()
        })
        .collect();
    modules.sort();
    modules.dedup();
    for m in [
        "package",
        "apt",
        "dnf",
        "yum",
        "copy",
        "file",
        "service",
        "systemd",
        "systemd_service",
        "user",
        "group",
        "ini_file",
    ] {
        assert!(
            modules.contains(&m.to_string()),
            "{} has no converted task",
            m
        );
    }
    let types = [
        "package",
        "file",
        "directory",
        "link",
        "service",
        "user",
        "group",
        "ini_file",
    ];
    for t in types {
        assert!(
            c.recipe.contains(&format!("    type: {}\n", t)),
            "no {} resource",
            t
        );
    }
    assert_eq!(c.recipe.matches("action: restart").count(), 1);
    assert_eq!(c.recipe.matches("action: reload").count(), 1);
    let p = run("02-partial");
    assert!(p.recipe.contains("    type: sysctl\n"));
    assert!(p.items.iter().any(
        |i| i.module.as_deref() == Some("ansible.posix.sysctl") && i.status == Status::Partial
    ));
}

// ---------------------------------------------------------------------------
// Output passes Sinter's own validation
// ---------------------------------------------------------------------------

#[test]
fn every_generated_recipe_loads_with_the_recipe_loader() {
    for stem in FIXTURES {
        let c = run(stem);
        let d = private_dir();
        let p = d.path().join("r.yaml");
        std::fs::write(&p, &c.recipe).unwrap();
        let src = sinter::bundle::load_source(&p)
            .unwrap_or_else(|e| panic!("{}: does not load: {}", stem, e.message));
        let ids: Vec<String> = src.units()[0]
            .model
            .resources
            .iter()
            .map(|r| r.id.clone())
            .collect();
        let want: Vec<String> = c
            .items
            .iter()
            .filter(|i| i.kind != "handler")
            .flat_map(|i| i.ids.clone())
            .collect();
        assert_eq!(ids, want, "{}", stem);
    }
}

#[test]
fn validate_cli_accepts_every_golden_recipe() {
    for stem in FIXTURES {
        let p = fixture_dir().join(format!("{}.recipe.yaml", stem));
        let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(["validate"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}: {}",
            stem,
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

#[test]
fn conversion_is_deterministic() {
    for stem in FIXTURES {
        let a = run(stem);
        let b = run(stem);
        assert_eq!(a.recipe.as_bytes(), b.recipe.as_bytes(), "{}", stem);
        assert_eq!(a.report.as_bytes(), b.report.as_bytes(), "{}", stem);
    }
}

// ---------------------------------------------------------------------------
// Conservation: every item of the input is accounted for exactly once
// ---------------------------------------------------------------------------

/// An independent minimal tree over the raw saphyr events (not the
/// converter's reader), used only to count the input's items.
#[derive(Debug)]
enum T {
    S(usize),
    L(Vec<T>, usize),
    M(Vec<(String, T)>, usize),
}

fn tree(src: &str) -> T {
    use saphyr_parser::{Event, Parser};
    let mut evs = Vec::new();
    let mut p = Parser::new_from_str(src);
    while let Some(r) = p.next_event() {
        let (e, span) = r.unwrap();
        evs.push((e, span.start.line()));
    }
    fn node(evs: &[(saphyr_parser::Event, usize)], i: &mut usize) -> T {
        let (e, line) = evs[*i].clone();
        *i += 1;
        match e {
            Event::Scalar(..) => T::S(line),
            Event::SequenceStart(..) => {
                let mut v = Vec::new();
                while !matches!(evs[*i].0, Event::SequenceEnd) {
                    v.push(node(evs, i));
                }
                *i += 1;
                T::L(v, line)
            }
            Event::MappingStart(..) => {
                let mut v = Vec::new();
                while !matches!(evs[*i].0, Event::MappingEnd) {
                    let k = match &evs[*i].0 {
                        Event::Scalar(s, ..) => s.to_string(),
                        _ => panic!("complex key"),
                    };
                    *i += 1;
                    v.push((k, node(evs, i)));
                }
                *i += 1;
                T::M(v, line)
            }
            other => panic!("unexpected {:?}", other),
        }
    }
    let mut i = 0;
    while !matches!(evs[i].0, Event::DocumentStart(_)) {
        i += 1;
    }
    i += 1;
    node(&evs, &mut i)
}

fn key<'a>(m: &'a [(String, T)], k: &str) -> Option<&'a T> {
    m.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn count_list(t: Option<&T>, lines: &mut Vec<usize>) {
    if let Some(T::L(items, _)) = t {
        for it in items {
            if let T::M(m, line) = it {
                lines.push(*line);
                if key(m, "block").is_some() {
                    for k in ["block", "rescue", "always"] {
                        count_list(key(m, k), lines);
                    }
                }
            }
        }
    }
}

fn input_item_lines(src: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    if let T::L(plays, _) = tree(src) {
        for p in &plays {
            if let T::M(m, line) = p {
                if key(m, "hosts").is_none() {
                    lines.push(*line); // import_playbook
                    continue;
                }
                if let Some(T::L(roles, _)) = key(m, "roles") {
                    for r in roles {
                        lines.push(match r {
                            T::S(l) | T::L(_, l) | T::M(_, l) => *l,
                        });
                    }
                }
                for s in ["pre_tasks", "tasks", "post_tasks", "handlers"] {
                    count_list(key(m, s), &mut lines);
                }
            }
        }
    }
    lines.sort();
    lines
}

#[test]
fn conservation_no_unreported_drops() {
    let mut total = 0;
    for stem in FIXTURES {
        let src = std::fs::read_to_string(fixture_dir().join(format!("{}.yml", stem))).unwrap();
        let want = input_item_lines(&src);
        let c = run(stem);
        let mut got: Vec<usize> = c.items.iter().map(|i| i.line).collect();
        got.sort();
        assert_eq!(
            got, want,
            "{}: items in the report differ from the items of the input",
            stem
        );
        total += want.len();
        // Indices are 1..=n and each item is named in the recipe.
        for (n, it) in c.items.iter().enumerate() {
            assert_eq!(it.index, n + 1);
            let marker = format!("[{}] {}.yml:{} ", it.index, stem, it.line);
            assert_eq!(c.recipe.matches(&marker).count(), 1, "{}: {}", stem, marker);
            let comment = c.recipe.lines().find(|l| l.contains(&marker)).unwrap();
            let shown = match it.status {
                Status::Converted => " CONVERTED",
                Status::Partial => " PARTIAL: ",
                Status::Unconverted => " UNCONVERTED: ",
            };
            assert!(comment.contains(shown), "{}: {}", stem, comment);
            match it.status {
                Status::Unconverted => {
                    assert!(it.ids.is_empty(), "{}: unconverted item with ids", stem);
                    assert!(
                        it.reasons.iter().any(|r| r.unconverted),
                        "{}: no reason",
                        stem
                    );
                }
                Status::Partial => {
                    assert!(!it.ids.is_empty());
                    assert!(!it.reasons.is_empty() && it.reasons.iter().all(|r| !r.unconverted));
                }
                Status::Converted => {
                    assert!(!it.ids.is_empty());
                    assert!(it.reasons.is_empty());
                }
            }
            for id in &it.ids {
                assert_eq!(
                    c.recipe.matches(&format!("- id: \"{}\"\n", id)).count(),
                    1,
                    "{}: id {} not exactly once",
                    stem,
                    id
                );
            }
        }
        // No resource or handler in the recipe that no item accounts for.
        let ids_in_recipe = c.recipe.matches("  - id: ").count();
        let ids_in_items: usize = c.items.iter().map(|i| i.ids.len()).sum();
        assert_eq!(ids_in_recipe, ids_in_items, "{}", stem);
        // The report lists the same items.
        let j: serde_json::Value = serde_json::from_str(&c.report).unwrap();
        assert_eq!(j["items"].as_array().unwrap().len(), c.items.len());
        assert_eq!(
            j["summary"]["items"].as_u64().unwrap() as usize,
            c.items.len()
        );
    }
    assert!(total >= 100, "corpus too small: {}", total);
}

#[test]
fn partial_is_never_presented_as_complete() {
    for stem in FIXTURES {
        let c = run(stem);
        let j: serde_json::Value = serde_json::from_str(&c.report).unwrap();
        let incomplete = c.counts.partial + c.counts.unconverted > 0;
        assert_eq!(j["complete"].as_bool().unwrap(), !incomplete, "{}", stem);
        if incomplete {
            assert!(c.recipe.contains("# Result: INCOMPLETE:"), "{}", stem);
            assert!(!c.recipe.contains("COMPLETE: all"), "{}", stem);
        } else {
            assert!(c.recipe.contains("# Result: COMPLETE: all"), "{}", stem);
        }
    }
}

// ---------------------------------------------------------------------------
// Safety properties
// ---------------------------------------------------------------------------

#[test]
fn never_a_command_resource_and_no_secret_values() {
    for stem in FIXTURES {
        let c = run(stem);
        assert!(!c.recipe.contains("type: command"), "{}", stem);
        assert!(!c.recipe.contains("type: template"), "{}", stem);
        for secret in [
            "notarealhash",
            "$6$synthetic",
            "ANSIBLE_VAULT",
            "3533643930303031",
            // Content of controller files (09): never copied, only named.
            "66616b6566616b65",
            "Synthetic message of the day",
            "setting = synthetic",
        ] {
            assert!(!c.recipe.contains(secret), "{}: {} in recipe", stem, secret);
            assert!(!c.report.contains(secret), "{}: {} in report", stem, secret);
        }
        // No Jinja2 reaches the recipe outside comments.
        for l in c
            .recipe
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
        {
            assert!(!l.contains("{{") && !l.contains("{%"), "{}: {}", stem, l);
        }
    }
}

#[test]
fn specific_semantic_decisions() {
    let st = |stem: &str, name: &str| -> (Status, Vec<&'static str>) {
        let c = run(stem);
        let it = c
            .items
            .iter()
            .find(|i| i.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("{}: no item {}", stem, name));
        (it.status, it.reasons.iter().map(|r| r.code).collect())
    };
    // Different semantics are never converted.
    assert_eq!(
        st("03-unconverted", "Latest package").1,
        vec!["state_latest"]
    );
    assert_eq!(
        st("03-unconverted", "Version pinned package").1,
        vec!["package_name_spec"]
    );
    assert_eq!(
        st("03-unconverted", "Restart in a task").1,
        vec!["state_not_declarative"]
    );
    // Since Phase 2-B: file absent is a file resource with state absent
    // (Sinter refuses a non-regular file instead of removing it).
    assert_eq!(
        st("03-unconverted", "Remove a path of unknown kind"),
        (Status::Converted, vec![])
    );
    assert_eq!(
        st("03-unconverted", "File without state").1,
        vec!["file_metadata_only"]
    );
    assert_eq!(
        st("03-unconverted", "Decimal mode").1,
        vec!["unsupported_value"]
    );
    assert_eq!(
        st("03-unconverted", "Create only if missing").1,
        vec!["copy_force_no"]
    );
    // Removed, then declared again by the next task: neither is converted.
    assert_eq!(
        st("03-unconverted", "Remove a sysctl key"),
        (
            Status::Unconverted,
            vec!["sysctl_absent_file_differs", "duplicate_target"]
        )
    );
    assert_eq!(
        st("03-unconverted", "User name Sinter refuses").1,
        vec!["sinter_validation_failed"]
    );
    assert_eq!(
        st("04-constructs", "Conditional").1,
        vec!["conditional_not_converted"]
    );
    assert_eq!(st("04-constructs", "Vault value").1, vec!["yaml_tag"]);
    assert_eq!(
        st("04-constructs", "Never runs by default").1,
        vec!["tag_never"]
    );
    assert_eq!(
        st("04-constructs", "Second play task").1,
        vec!["additional_play"]
    );
    assert_eq!(
        st(
            "05-fail-closed",
            "Would be converted without the play environment"
        )
        .1,
        vec!["play_keyword_unsupported"]
    );
    // Partial: an effect is missing, the resource is emitted.
    assert_eq!(
        st("02-partial", "Operator with exact groups"),
        (Status::Partial, vec!["groups_exact_membership"])
    );
    assert_eq!(
        st("02-partial", "Account with a password hash"),
        (Status::Partial, vec!["password_not_embedded"])
    );
    assert_eq!(
        st("02-partial", "Notify a handler that is not converted"),
        (Status::Partial, vec!["notify_dropped"])
    );
    // Both tasks on one object are unconverted (never the earlier state alone).
    assert_eq!(st("08-conflicts", "Installed").0, Status::Unconverted);
    assert_eq!(st("08-conflicts", "Removed again").0, Status::Unconverted);
    // Mode: "644" (string) is octal, 0755 (YAML 1.1 octal) too.
    let c = run("01-converted");
    assert!(c.recipe.contains("path: \"/etc/motd\"") && c.recipe.contains("mode: \"0644\""));
    assert!(c
        .recipe
        .contains("path: \"/etc/appsvc\"\n      mode: \"0755\""));
    // no_log became sensitive; the account dependency follows the task order.
    assert!(c.recipe.contains("sensitive: true"));
    assert!(c
        .recipe
        .contains("depends_on: [\"user-appsvc\", \"group-appsvc\"]"));
}

// ---------------------------------------------------------------------------
// Phase 2-B mappings (design §5.2, §5.3, §5.7, §5.8, §5.11-§5.18)
// ---------------------------------------------------------------------------

#[test]
fn phase2b_mapping_decisions() {
    let c = run("09-phase2b");
    let st = |name: &str| -> (Status, Vec<&'static str>) {
        let it = c
            .items
            .iter()
            .find(|i| i.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no item {}", name));
        (it.status, it.reasons.iter().map(|r| r.code).collect())
    };
    use Status::{Converted as C, Partial as P, Unconverted as U};
    let want: &[(&str, Status, &[&str])] = &[
        ("Message of the day from files/", C, &[]),
        ("Plain file beside the playbook", C, &[]),
        ("Explicit files/ prefix", C, &[]),
        ("Sudoers drop-in checked by visudo", C, &[]),
        ("Missing controller file", U, &["copy_src_not_found"]),
        ("Directory contents", U, &["copy_src_directory"]),
        ("Whole directory", U, &["copy_src_directory"]),
        ("Vault encrypted file", U, &["copy_src_vault"]),
        (
            "Validator found through PATH",
            U,
            &["validate_program_not_absolute"],
        ),
        ("Validator with quotes", U, &["validate_syntax"]),
        (
            "Placeholder inside an argument",
            U,
            &["validate_placeholder"],
        ),
        ("Stamp file without timestamps", C, &[]),
        (
            "Touch a file",
            P,
            &[
                "touch_timestamps_not_updated",
                "touch_timestamps_not_updated",
            ],
        ),
        ("Remove an old file", C, &[]),
        ("Metadata of an existing file", U, &["file_metadata_only"]),
        ("Line in a file that may be created", C, &[]),
        ("Remove an exact line", C, &[]),
        ("SELinux mode", C, &[]),
        ("No root login", C, &[]),
        (
            "Key with spaces around the separator",
            P,
            &["backup_not_converted"],
        ),
        (
            "Regexp without blanks before the separator",
            U,
            &["lineinfile_regexp_unsupported"],
        ),
        (
            "Insert after a comment",
            U,
            &["insert_position_not_supported"],
        ),
        (
            "Back references",
            U,
            &["lineinfile_backrefs", "lineinfile_regexp_unsupported"],
        ),
        ("Remove a key", C, &[]),
        ("Hosts block", P, &["block_marker_differs"]),
        ("Block with Sinter's marker form", C, &[]),
        ("Remove an Ansible block", U, &["block_marker_differs"]),
        ("Global option without a section", C, &[]),
        ("Global option with a null section", C, &[]),
        ("Remove a sysctl key", P, &["sysctl_absent_file_differs"]),
        (
            "Sysctl in its own file without reload",
            P,
            &["sysctl_persistent_file_differs"],
        ),
        ("Host name", P, &["hostname_static_only"]),
        ("Time zone", C, &[]),
        ("Time zone and RTC", U, &["unsupported_argument"]),
        ("Load a module now", C, &[]),
        (
            "Load a module now and at boot",
            P,
            &["kernel_module_file_differs"],
        ),
        ("Unload a module", U, &["kernel_module_unload"]),
        ("Module with parameters", U, &["kernel_module_params"]),
        ("Blacklist a module", P, &["blacklist_file_differs"]),
        ("Example repository", P, &["repo_section_not_replaced"]),
        (
            "Unsigned repository",
            U,
            &[
                "package_trust_allowance_required",
                "repo_section_not_replaced",
            ],
        ),
        ("Remove a repository", C, &[]),
        (
            "Repository without a description",
            U,
            &["missing_argument", "repo_section_not_replaced"],
        ),
        ("Node.js stream", P, &["module_profile_not_installed"]),
        ("Module profile", U, &["module_spec_unsupported"]),
        ("Package whose name has a digit after a dash", C, &[]),
        ("Cron job in cron.d", U, &["cron_entry_not_exact"]),
        ("Same key again", U, &["duplicate_target"]),
        ("Same key a second time", U, &["duplicate_target"]),
    ];
    for (name, status, codes) in want {
        assert_eq!(st(name), (*status, codes.to_vec()), "{}", name);
    }
    // Every new resource type appears.
    for t in [
        "file_merge",
        "hostname",
        "timezone",
        "kernel_module",
        "dnf_repository",
        "dnf_module",
    ] {
        assert!(
            c.recipe.contains(&format!("    type: {}\n", t)),
            "no {} resource",
            t
        );
    }
    // The exact forms that carry the meaning.
    for want in [
        "      source: \"files/motd.txt\"\n",
        "      source: \"09-plain.conf\"\n",
        "      validate: { program: \"/usr/sbin/visudo\", args: [\"-cf\"] }\n",
        "      merge: \"key_value\"\n      key: \"SELINUX\"\n      value: \"enforcing\"\n      separator: \"=\"\n      create: false\n",
        "      key: \"PermitRootLogin\"\n      value: \"no\"\n      separator: \" \"\n",
        "      key: \"legacy_mode\"\n      separator: \"=\"\n      state: \"absent\"\n",
        "      key: \"verbose\"\n      value: \"true\"\n      separator: \" = \"\n      create: true\n",
        "      key: \"retries\"\n      value: \"3\"\n      separator: \"=\"\n",
        "      marker: \"app-tuning\"\n      content: \"threads = 8\\n\"\n      create: true\n",
        "      name: \"dummy\"\n      runtime: true\n      persist: false\n",
        "      name: \"pcspkr\"\n      state: \"blacklisted\"\n",
        "      name: \"retired\"\n      state: \"absent\"\n      file: \"/etc/yum.repos.d/retired-repos.repo\"\n",
        "      excludepkgs: [\"example-debug\", \"example-test\"]\n",
        "      name: \"nodejs\"\n      stream: \"20\"\n      state: \"enabled\"\n",
        "      path: \"/var/lib/app/stamp\"\n      mode: \"0644\"\n",
        "      path: \"/etc/app/old.conf\"\n      state: \"absent\"\n",
        "    notify: [\"handler-restart-sshd\"]\n",
    ] {
        assert!(c.recipe.contains(want), "missing in the recipe: {}", want);
    }
    // gpgcheck: false never reaches a recipe.
    assert!(!c.recipe.contains("gpgcheck: false"));
}

/// Design §5.18 (Phase 2-B follow-up): install_weak_deps,
/// install_recommends, masked, comment, seboolean and the package-trust rule.
#[test]
fn new_feature_mapping_decisions() {
    let c = run("10-new-features");
    let st = |name: &str| -> (Status, Vec<&'static str>, Vec<&'static str>) {
        let it = c
            .items
            .iter()
            .find(|i| i.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no item {}", name));
        (
            it.status,
            it.reasons.iter().map(|r| r.code).collect(),
            it.notes.clone(),
        )
    };
    use Status::{Converted as C, Unconverted as U};
    let want: &[(&str, Status, &[&str])] = &[
        ("Without weak dependencies", C, &[]),
        ("With weak dependencies (yum)", C, &[]),
        ("Weak dependencies on removal", C, &[]),
        ("Weak dependencies as text", U, &["unsupported_value"]),
        (
            "Weak dependencies with a module stream",
            U,
            &["unsupported_argument"],
        ),
        ("Without recommended packages", C, &[]),
        ("Recommends on removal", C, &[]),
        ("Recommends on a dnf task", U, &["unsupported_argument"]),
        (
            "Weak dependencies on an apt task",
            U,
            &["unsupported_argument"],
        ),
        (
            "Weak dependencies through the package module",
            U,
            &["unsupported_argument"],
        ),
        ("Mask the debug shell", C, &[]),
        ("Stop, disable and mask cups", C, &[]),
        ("Unmask and start postfix", C, &[]),
        ("Mask and start", U, &["masked_conflict"]),
        ("Mask and enable", U, &["masked_conflict"]),
        ("Mask the SSH server", U, &["masked_ssh_unit"]),
        ("Mask an SSH socket template", U, &["masked_ssh_unit"]),
        ("Unmask the SSH server", C, &[]),
        ("Mask a unit with a bad name", U, &["masked_unit_name"]),
        (
            "Masked through the service module",
            U,
            &["unsupported_argument", "nothing_to_declare"],
        ),
        ("Mask as text", U, &["unsupported_value"]),
        ("Account with a comment", C, &[]),
        ("Account with an empty comment", C, &[]),
        ("Comment with a colon", U, &["comment_not_representable"]),
        (
            "Comment with non-ASCII text",
            U,
            &["comment_not_representable"],
        ),
        (
            "Comment that is too long",
            U,
            &["comment_not_representable"],
        ),
        ("Numeric comment", U, &["unsupported_value"]),
        ("Let httpd connect out", C, &[]),
        ("Runtime only boolean", C, &[]),
        ("Boolean given as yes", C, &[]),
        ("Boolean without a state", U, &["missing_argument"]),
        ("Boolean with a bad name", U, &["unsupported_value"]),
        (
            "Boolean ignoring the SELinux state",
            U,
            &["unsupported_value"],
        ),
        ("Keep the DNF cache", C, &[]),
        ("Signature checking on", C, &[]),
        (
            "Signature checking off",
            U,
            &["package_trust_allowance_required"],
        ),
        (
            "TLS verification off for a repository",
            U,
            &["package_trust_allowance_required"],
        ),
        (
            "Remove repository signature checking",
            U,
            &["package_trust_allowance_required"],
        ),
        (
            "Signature checking in a line",
            U,
            &["package_trust_allowance_required"],
        ),
        (
            "APT configuration through ini_file",
            U,
            &["package_trust_allowance_required"],
        ),
        ("An unrelated INI file", C, &[]),
    ];
    assert_eq!(c.items.len(), want.len());
    for (name, status, codes) in want {
        let (s, r, _) = st(name);
        assert_eq!((s, r.as_slice()), (*status, *codes), "{}", name);
    }
    // Notes that carry the remaining difference.
    for (name, note) in [
        (
            "Without weak dependencies",
            "package_install_option_backend",
        ),
        (
            "Without recommended packages",
            "package_install_option_backend",
        ),
        (
            "Weak dependencies on removal",
            "package_install_option_on_removal",
        ),
        ("Recommends on removal", "package_install_option_on_removal"),
        ("Mask the debug shell", "service_mask_link_only"),
        (
            "Let httpd connect out",
            "selinux_boolean_local_customization",
        ),
        ("Runtime only boolean", "selinux_boolean_runtime_only"),
        ("Keep the DNF cache", "package_trust_rule"),
        ("Signature checking on", "package_trust_rule"),
    ] {
        assert!(st(name).2.contains(&note), "{}: no note {}", name, note);
    }
    assert!(!st("An unrelated INI file")
        .2
        .contains(&"package_trust_rule"));
    // The exact forms that carry the meaning.
    for want in [
        "      name: \"httpd\"\n      state: \"present\"\n      install_weak_deps: false\n",
        "      name: \"tmux\"\n      state: \"present\"\n      install_weak_deps: true\n",
        "      name: \"cockpit\"\n      state: \"absent\"\n  #",
        "      name: \"nginx\"\n      state: \"present\"\n      install_recommends: false\n",
        "      name: \"apache2\"\n      state: \"absent\"\n  #",
        "      name: \"debug-shell\"\n      masked: true\n",
        "      state: \"stopped\"\n      enabled: false\n      masked: true\n",
        "      name: \"ssh.service\"\n      masked: false\n",
        "      comment: \"Deploy user,Ops,,\"\n",
        "      comment: \"\"\n",
        "      name: \"httpd_can_network_connect\"\n      value: true\n      persist: true\n",
        "      name: \"httpd_use_nfs\"\n      value: false\n      persist: false\n",
        "      path: \"/etc/dnf/dnf.conf\"\n",
    ] {
        assert!(c.recipe.contains(want), "missing in the recipe: {}", want);
    }
    // Never one option for the other, never an allowance, never a weak
    // trust value outside the unrelated file, never an SSH mask.
    let body: Vec<&str> = c
        .recipe
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let body = body.join("\n");
    assert!(!body.contains("accept_risk"));
    assert!(!body.contains("sslverify"));
    assert!(!body.contains("repo_gpgcheck"));
    assert!(!body.contains("localpkg_gpgcheck"));
    assert!(!body.contains("Acquire::"));
    assert!(!body.contains("\"sshd"));
    assert_eq!(body.matches("install_weak_deps").count(), 3);
    assert_eq!(body.matches("install_recommends").count(), 1);
}

/// The converter never declares `accept_risk`, whatever writer and trust
/// file: a weakening change is unconverted with the reason, an unrelated
/// change on the same file is converted with the note.
#[test]
fn package_trust_writers_are_never_given_an_allowance() {
    let cases: &[(&str, Status, Option<&str>)] = &[
        (
            "      copy:\n        dest: /etc/yum.repos.d/x.repo\n        content: \"[x]\\nbaseurl=https://mirror.example/\\ngpgcheck=0\\n\"\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      copy:\n        dest: /etc/yum.repos.d/x.repo\n        mode: \"0644\"\n        content: \"[x]\\nbaseurl=https://mirror.example/\\ngpgcheck=1\\n\"\n",
            Status::Converted,
            None,
        ),
        (
            "      copy:\n        dest: /etc/apt/sources.list.d/x.list\n        mode: \"0644\"\n        content: \"deb [trusted=yes] https://mirror.example/ubuntu noble main\\n\"\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      copy:\n        dest: /etc/rpm/macros.verify\n        mode: \"0644\"\n        content: \"%_pkgverify_level none\\n\"\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      blockinfile:\n        path: /etc/dnf/dnf.conf\n        block: \"sslverify=off\"\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      lineinfile:\n        path: /etc/yum.conf\n        line: gpgcheck=1\n        state: absent\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      lineinfile:\n        path: /etc/yum.conf\n        line: keepcache=1\n        create: false\n",
            Status::Converted,
            None,
        ),
        (
            "      ini_file:\n        path: /etc/dnf/dnf.conf\n        section: main\n        option: gpgcheck\n        value: \"no\"\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        // OD-P2B-5: yum_repository uses the same reason code.
        (
            "      yum_repository:\n        name: x\n        description: x\n        baseurl: https://mirror.example/\n        gpgcheck: false\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
        (
            "      yum_repository:\n        name: x\n        description: x\n        baseurl: https://mirror.example/\n        gpgcheck: true\n        repo_gpgcheck: no\n",
            Status::Unconverted,
            Some("package_trust_allowance_required"),
        ),
    ];
    for (task, want, code) in cases {
        let (s, r, recipe) = one_task(task);
        assert_eq!(s, *want, "{}: {:?}", task, r);
        match code {
            Some(c) => assert!(r.contains(c), "{}: {:?}", task, r),
            None => assert!(r.is_empty(), "{}: {:?}", task, r),
        }
        // Only the reason text (a comment) may name it.
        assert!(
            recipe
                .lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .all(|l| !l.contains("accept_risk")),
            "{}",
            task
        );
    }
}

/// Owner decision OD-P2B-5: `yum_repository` `gpgcheck: false` /
/// `repo_gpgcheck: false` carry `package_trust_allowance_required` (the
/// former `gpgcheck_disabled` is gone), with the key, what Sinter's rule says
/// the setting does and the allowance it needs; never an allowance itself.
#[test]
fn yum_repository_trust_keys_use_the_package_trust_reason() {
    for (key, what) in [
        ("gpgcheck", "would switch package signature checking off"),
        (
            "repo_gpgcheck",
            "would switch repository metadata signature checking off",
        ),
    ] {
        let input = format!(
            "- hosts: all\n  tasks:\n    - name: t\n      yum_repository:\n        name: x\n        description: x\n        baseurl: https://mirror.example/\n        {}: false\n",
            key
        );
        let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
        let it = &c.items[0];
        assert_eq!(it.status, Status::Unconverted, "{}", key);
        let r = it
            .reasons
            .iter()
            .find(|r| r.code == "package_trust_allowance_required")
            .unwrap_or_else(|| panic!("{}: {:?}", key, it.reasons));
        assert!(r.unconverted);
        let d = r.detail.as_deref().unwrap();
        assert!(
            d.starts_with(&format!("{} set to false {}. ", key, what)),
            "{}",
            d
        );
        assert!(
            d.contains("accept_risk: [package-trust]")
                && d.contains("--accept-risk package-trust")
                && d.contains("the converter never declares an allowance"),
            "{}",
            d
        );
        assert!(!c.report.contains("gpgcheck_disabled"));
        assert!(c
            .recipe
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .all(|l| !l.contains("accept_risk") && !l.contains("gpgcheck: false")));
    }
    // No golden report carries the old code any more.
    for stem in FIXTURES {
        let report =
            std::fs::read_to_string(fixture_dir().join(format!("{}.report.json", stem))).unwrap();
        assert!(!report.contains("gpgcheck_disabled"), "{}", stem);
    }
}

/// Owner decision OD-P2B-3: a `blockinfile` with a marker other than
/// Sinter's form stays partial, and the reason states that Sinter adds its
/// own block while the block Ansible wrote is left, unmanaged and not
/// removed, for the administrator to remove or migrate.
#[test]
fn blockinfile_with_ansible_marker_states_the_block_left_behind() {
    for (marker, theirs, block_name) in [
        (
            "",
            "with Ansible's default marker lines (# BEGIN/END ANSIBLE MANAGED BLOCK)",
            "ANSIBLE-MANAGED-BLOCK",
        ),
        (
            "        marker: \"; {mark} app settings\"\n",
            "with the task's marker lines",
            "app-settings",
        ),
    ] {
        let input = format!(
            "- hosts: all\n  tasks:\n    - name: t\n      blockinfile:\n        path: /etc/app.conf\n        block: \"a = 1\"\n{}",
            marker
        );
        let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
        let it = &c.items[0];
        assert_eq!(it.status, Status::Partial, "{:?}", it.reasons);
        assert_eq!(it.reasons.len(), 1, "{:?}", it.reasons);
        let r = &it.reasons[0];
        assert_eq!(r.code, "block_marker_differs");
        assert!(!r.unconverted);
        let d = r.detail.as_deref().unwrap();
        for want in [
            "Sinter adds its own marked block (BEGIN/END SINTER MANAGED BLOCK lines with the resource's marker name)",
            &format!("a block Ansible already wrote {} is left in the file", theirs) as &str,
            "Sinter neither manages nor removes it",
            "the administrator must remove it, or migrate it to Sinter's marker lines, before the first apply",
        ] {
            assert!(d.contains(want), "{:?} not in {:?}", want, d);
        }
        // The block name made from the marker is in the resource only, never
        // in the report (no argument value in the report).
        assert!(!d.contains(block_name), "{}", d);
        assert!(
            c.recipe
                .contains(&format!("      marker: \"{}\"\n", block_name)),
            "{}",
            c.recipe
        );
    }
}

/// Owner decision OD-P2B-4: an install by `dnf`/`yum` without
/// `install_weak_deps` gets no field (the host's dnf.conf decides) and the
/// note `package_weak_deps_host_default`; nothing else gets the note.
#[test]
fn omitted_install_weak_deps_is_noted_not_emitted() {
    let cases: &[(&str, bool)] = &[
        ("      dnf: {name: chrony, state: present}\n", true),
        ("      ansible.builtin.yum: {name: chrony}\n", true),
        ("      dnf: {name: chrony, state: absent}\n", false),
        (
            "      dnf: {name: chrony, state: present, install_weak_deps: true}\n",
            false,
        ),
        (
            "      dnf: {name: chrony, state: present, install_weak_deps: false}\n",
            false,
        ),
        // Given but not a boolean: unsupported_value, not an omission.
        (
            "      dnf: {name: chrony, state: present, install_weak_deps: maybe}\n",
            false,
        ),
        ("      apt: {name: chrony, state: present}\n", false),
        ("      package: {name: chrony, state: present}\n", false),
    ];
    for (task, noted) in cases {
        let input = format!("- hosts: all\n  tasks:\n    - name: t\n{}", task);
        let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
        let it = &c.items[0];
        assert_eq!(
            it.notes.contains(&"package_weak_deps_host_default"),
            *noted,
            "{}: {:?}",
            task,
            it.notes
        );
        if *noted {
            assert_eq!(it.status, Status::Converted, "{}", task);
            assert!(!c.recipe.contains("install_weak_deps"), "{}", task);
        }
    }
    let t = sinter::convert::ansible::note_text("package_weak_deps_host_default");
    for want in [
        "Ansible's dnf module then passes install_weak_deps=True",
        "the host's DNF configuration (dnf.conf)",
        "differs only on a host whose dnf.conf sets install_weak_deps=False",
        "add install_weak_deps: true to the resource",
    ] {
        assert!(t.contains(want), "{:?} not in {:?}", want, t);
    }
}

/// Owner decision OD-R1-3: an install by the generic `package` module (backend
/// unknown) gets the conditional note `package_weak_deps_backend_unknown`;
/// `dnf`/`yum` keep `package_weak_deps_host_default`, `apt` and removals get
/// neither, and the note never states which package manager the target uses.
#[test]
fn package_module_install_gets_the_conditional_weak_deps_note() {
    let cases: &[(&str, bool)] = &[
        ("      package: {name: chrony, state: present}\n", true),
        (
            "      ansible.builtin.package: {name: [curl, tree], state: present}\n",
            true,
        ),
        ("      package: {name: chrony, state: absent}\n", false),
        // Given on package: unsupported_argument, not an omission.
        (
            "      package: {name: git, state: present, install_weak_deps: false}\n",
            false,
        ),
        (
            "      package: {name: git, state: present, install_recommends: false}\n",
            false,
        ),
        ("      dnf: {name: chrony, state: present}\n", false),
        ("      apt: {name: chrony, state: present}\n", false),
    ];
    for (task, noted) in cases {
        let input = format!("- hosts: all\n  tasks:\n    - name: t\n{}", task);
        let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
        let it = &c.items[0];
        assert_eq!(
            it.notes.contains(&"package_weak_deps_backend_unknown"),
            *noted,
            "{}: {:?}",
            task,
            it.notes
        );
        if *noted {
            assert_eq!(it.status, Status::Converted, "{}", task);
            assert!(
                !it.notes.contains(&"package_weak_deps_host_default"),
                "{}",
                task
            );
            assert!(!c.recipe.contains("install_weak_deps"), "{}", task);
            assert_eq!(
                it.notes
                    .iter()
                    .filter(|n| **n == "package_weak_deps_backend_unknown")
                    .count(),
                1,
                "{}",
                task
            );
        }
    }
    let t = sinter::convert::ansible::note_text("package_weak_deps_backend_unknown");
    for want in [
        "does not name its backend",
        "If Ansible selects dnf on the target",
        "on an APT host this does not apply",
        "can differ only on a DNF host whose dnf.conf sets install_weak_deps=False",
    ] {
        assert!(t.contains(want), "{:?} not in {:?}", want, t);
    }
}

fn one_task(task: &str) -> (Status, Vec<&'static str>, String) {
    let input = format!("- hosts: all\n  tasks:\n    - name: t\n{}", task);
    let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
    let it = &c.items[0];
    (
        it.status,
        it.reasons.iter().map(|r| r.code).collect(),
        c.recipe,
    )
}

#[test]
fn package_names_with_a_digit_after_a_dash() {
    for (spec, ok) in [
        ("java-17-openjdk", true),
        ("java-1.8.0-openjdk-headless", true),
        ("python3.11-pip", true),
        ("nginx-1.20.1", false),
        ("foo-1.2-3.el9", false),
        ("xorg-x11-fonts-75dpi", false),
        ("kernel.x86_64", false),
    ] {
        for (module, state) in [
            ("dnf", "present"),
            ("yum", "absent"),
            ("package", "present"),
        ] {
            let (status, codes, _) = one_task(&format!(
                "      {}: {{name: \"{}\", state: {}}}\n",
                module, spec, state
            ));
            if ok {
                assert_eq!(status, Status::Converted, "{} {} {}", module, spec, state);
            } else {
                assert_eq!(codes, vec!["package_name_spec"], "{} {}", module, spec);
            }
        }
        // apt names are always exact.
        let (status, _, _) = one_task(&format!("      apt: {{name: \"{}\"}}\n", spec));
        assert_eq!(status, Status::Converted, "apt {}", spec);
    }
}

#[test]
fn copy_src_needs_the_controller_directories() {
    // The library entry without directories never looks a file up.
    let (status, codes, _) = one_task("      copy: {src: motd.txt, dest: /etc/motd}\n");
    assert_eq!(
        (status, codes),
        (Status::Unconverted, vec!["copy_src_not_resolved"])
    );
    // Unsafe forms are refused before any lookup.
    for src in ["../motd.txt", "a/./b", "a//b", "~/x", "{a}"] {
        let (status, codes, _) =
            one_task(&format!("      copy: {{src: \"{}\", dest: /etc/x}}\n", src));
        assert_eq!(status, Status::Unconverted, "{}", src);
        assert!(
            codes == vec!["copy_src_path"] || codes == vec!["jinja_template"],
            "{}: {:?}",
            src,
            codes
        );
    }
    // content and src together: Ansible refuses them.
    let (_, codes, _) = one_task("      copy: {src: a, content: b, dest: /etc/x}\n");
    assert_eq!(codes, vec!["unsupported_argument"]);
}

#[test]
fn copy_src_lookup_follows_ansible_order_and_refuses_links() {
    let d = private_dir();
    let pb = d.path().join("pb");
    let out = d.path().join("out");
    std::fs::create_dir_all(pb.join("files")).unwrap();
    std::fs::create_dir(&out).unwrap();
    std::fs::write(pb.join("files/both.conf"), "from files\n").unwrap();
    std::fs::write(pb.join("both.conf"), "from playbook dir\n").unwrap();
    std::fs::write(pb.join("target.conf"), "t\n").unwrap();
    std::os::unix::fs::symlink(pb.join("target.conf"), pb.join("files/link.conf")).unwrap();
    std::fs::write(pb.join("abs.conf"), "a\n").unwrap();
    let abs = std::fs::canonicalize(pb.join("abs.conf")).unwrap();
    let ctl = Controller {
        playbook_dir: std::fs::canonicalize(&pb).unwrap(),
        recipe_dir: std::fs::canonicalize(&out).unwrap(),
    };
    let input = format!(
        "- hosts: all\n  tasks:\n    - copy: {{src: both.conf, dest: /etc/both}}\n    - copy: {{src: link.conf, dest: /etc/link}}\n    - copy: {{src: \"{}\", dest: /etc/abs}}\n",
        abs.display()
    );
    let chk = private_dir();
    let c = convert_with(
        "pb.yml",
        input.as_bytes(),
        "r.yaml",
        "r.json",
        chk.path(),
        Some(ctl),
    )
    .unwrap();
    let codes: Vec<Vec<&str>> = c
        .items
        .iter()
        .map(|i| i.reasons.iter().map(|r| r.code).collect())
        .collect();
    assert_eq!(codes, vec![vec![], vec!["copy_src_symlink"], vec![]]);
    // files/ wins over the playbook directory, relative to the recipe.
    assert!(
        c.recipe.contains("source: \"../pb/files/both.conf\"\n"),
        "{}",
        c.recipe
    );
    assert!(c
        .recipe
        .contains(&format!("source: \"{}\"\n", abs.display())));
    assert!(!c.recipe.contains("from files") && !c.report.contains("from files"));
    // The generated recipe names the right file from where it is written.
    let p = out.join("r.yaml");
    std::fs::write(&p, &c.recipe).unwrap();
    sinter::bundle::load_source(&p).unwrap();
}

#[test]
fn cli_copy_src_is_named_relative_to_the_recipe() {
    let d = private_dir();
    let pb = d.path().join("pb");
    std::fs::create_dir_all(pb.join("files")).unwrap();
    std::fs::write(pb.join("files/motd.txt"), "hello\n").unwrap();
    std::fs::write(
        pb.join("site.yml"),
        "- hosts: all\n  tasks:\n    - copy: {src: motd.txt, dest: /etc/motd, mode: \"0644\"}\n",
    )
    .unwrap();
    let out = d.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (code, o, e) = sinter(
        d.path(),
        &["convert", "ansible", "pb/site.yml", "-o", "out/r.yaml"],
    );
    assert_eq!(code, 0, "{}{}", o, e);
    let r = std::fs::read_to_string(out.join("r.yaml")).unwrap();
    assert!(
        r.contains("      source: \"../pb/files/motd.txt\"\n"),
        "{}",
        r
    );
    assert!(!r.contains("hello"));
    let (code, _, e) = sinter(d.path(), &["validate", "out/r.yaml"]);
    assert_eq!(code, 0, "{}", e);
}

#[test]
fn file_merge_mappings_refuse_what_they_cannot_express() {
    let cases: &[(&str, &[&str])] = &[
        // A bare ^KEY also matches longer keys; ^KEY= misses `KEY = v`.
        (
            "      lineinfile: {path: /etc/a, regexp: '^port', line: port 1}\n",
            &["lineinfile_regexp_unsupported"],
        ),
        (
            "      lineinfile: {path: /etc/a, regexp: '^#?port\\s', line: port 1}\n",
            &["lineinfile_regexp_unsupported"],
        ),
        // The line must be KEY, the regexp's separator and a value.
        (
            "      lineinfile: {path: /etc/a, regexp: '^port\\s*=', line: port 1}\n",
            &["lineinfile_line_not_key_value"],
        ),
        (
            "      lineinfile: {path: /etc/a, regexp: '^port\\s*=', line: 'port= 1'}\n",
            &["lineinfile_line_not_key_value"],
        ),
        (
            "      lineinfile: {path: /etc/a, search_string: x, line: y}\n",
            &["lineinfile_search_string"],
        ),
        (
            "      lineinfile: {path: /etc/a, line: y, insertbefore: BOF}\n",
            &["insert_position_not_supported"],
        ),
        (
            "      lineinfile: {path: /etc/a, line: '   '}\n",
            &["unsupported_value"],
        ),
        (
            "      lineinfile: {path: /etc/a, state: present}\n",
            &["missing_argument"],
        ),
        (
            "      lineinfile: {path: /etc/a, line: y, others: x}\n",
            &["unsupported_argument"],
        ),
        (
            "      blockinfile: {path: /etc/a, block: x, marker_begin: START}\n",
            &["block_marker_differs", "block_marker_differs"],
        ),
        (
            "      blockinfile: {path: /etc/a, block: \"a\\x0bb\"}\n",
            &["unsupported_value", "block_marker_differs"],
        ),
        (
            "      blockinfile: {path: /etc/a, block: x, marker: no placeholder}\n",
            &["unsupported_value", "block_marker_differs"],
        ),
        // An empty block removes the block in Ansible.
        (
            "      blockinfile: {path: /etc/a, block: ''}\n",
            &["block_marker_differs"],
        ),
        (
            "      ini_file: {path: /etc/a.ini, option: a}\n",
            &["missing_argument"],
        ),
        (
            "      ini_file: {path: /etc/a.ini, option: a, value: b, state: absent}\n",
            &["ini_absent_with_value"],
        ),
        (
            "      file: {path: /etc/a, state: touch, modification_time: '202001011200.00'}\n",
            &["touch_timestamps_not_updated", "unsupported_value"],
        ),
        (
            "      file: {path: /etc/a, state: absent, mode: '0644'}\n",
            &["unsupported_argument"],
        ),
        (
            "      sysctl: {name: vm.x, state: absent, value: 1}\n",
            &["unsupported_argument"],
        ),
    ];
    for (task, codes) in cases {
        let (status, got, _) = one_task(task);
        assert_eq!(status, Status::Unconverted, "{}", task);
        assert_eq!(&got, codes, "{}", task);
    }
    // The same key declared by lineinfile and by a sectionless ini_file is
    // one object: neither is converted.
    let input = "- hosts: all\n  tasks:\n    - lineinfile: {path: /etc/a.conf, regexp: '^k\\s*=', line: k=1}\n    - ini_file: {path: /etc/a.conf, option: k, value: '2', no_extra_spaces: true}\n";
    let c = convert_bytes(input.as_bytes()).unwrap();
    assert!(c.items.iter().all(|i| i.status == Status::Unconverted));
    // A validate with an absolute program on lineinfile/blockinfile.
    let (status, _, recipe) = one_task(
        "      blockinfile: {path: /etc/a, block: x, marker: '; {mark} SINTER MANAGED BLOCK m1', validate: /usr/bin/check %s}\n",
    );
    assert_eq!(status, Status::Converted);
    assert!(
        recipe.contains("      comment_prefix: \";\"\n"),
        "{}",
        recipe
    );
    assert!(
        recipe.contains("      validate: { program: \"/usr/bin/check\" }\n"),
        "{}",
        recipe
    );
}

// ---------------------------------------------------------------------------
// Abnormal input is refused (exit 2 class), nothing produced
// ---------------------------------------------------------------------------

#[test]
fn abnormal_input_is_refused() {
    let cases: &[(&str, &[u8])] = &[
        (
            "anchor",
            b"- hosts: all\n  tasks:\n    - &t {name: x, apt: {name: a}}\n    - *t\n",
        ),
        ("alias only", b"- hosts: all\n  vars: {a: &x 1, b: *x}\n"),
        (
            "merge key",
            b"- hosts: all\n  tasks:\n    - {<<: {name: x}, apt: {name: a}}\n",
        ),
        ("duplicate key", b"- hosts: all\n  hosts: web\n"),
        (
            "duplicate task key",
            b"- hosts: all\n  tasks:\n    - apt: {name: a}\n      apt: {name: b}\n",
        ),
        ("two documents", b"--- \n- hosts: a\n---\n- hosts: b\n"),
        ("not a list", b"hosts: all\ntasks: []\n"),
        ("empty list", b"[]\n"),
        ("task list (role)", b"- name: x\n  apt: {name: a}\n"),
        (
            "task not a map",
            b"- hosts: all\n  tasks:\n    - just a string\n",
        ),
        ("tasks not a list", b"- hosts: all\n  tasks: {a: 1}\n"),
        ("invalid utf-8", b"- hosts: all\n  name: \xff\xfe\n"),
        ("nul", b"- hosts: all\n  name: a\x00b\n"),
        ("syntax", b"- hosts: [all\n"),
        ("empty", b""),
    ];
    for (what, input) in cases {
        match convert_bytes(input) {
            Ok(_) => panic!("{}: accepted", what),
            Err(e) => assert_eq!(e.kind.exit_code(), 2, "{}: {}", what, e.message),
        }
    }
}

#[test]
fn limits_are_enforced() {
    // Size.
    let mut big = b"- hosts: all\n  tasks: []\n#".to_vec();
    big.resize(MAX_INPUT_BYTES + 1, b'x');
    let e = convert_bytes(&big).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("larger than"));
    // Depth.
    let deep = format!(
        "- hosts: all\n  vars: {{a: {}1{}}}\n",
        "[".repeat(40),
        "]".repeat(40)
    );
    let e = convert_bytes(deep.as_bytes()).unwrap_err();
    assert!(e.message.contains("deeper"), "{}", e.message);
    // Items.
    let mut many = String::from("- hosts: all\n  tasks:\n");
    for _ in 0..=MAX_ITEMS {
        many.push_str("    - debug: {msg: x}\n");
    }
    let e = convert_bytes(many.as_bytes()).unwrap_err();
    assert_eq!(e.kind.exit_code(), 2);
    assert!(e.message.contains("more than"), "{}", e.message);
    // Exactly at the item limit is accepted.
    let mut at = String::from("- hosts: all\n  tasks:\n");
    for _ in 0..MAX_ITEMS {
        at.push_str("    - debug: {msg: x}\n");
    }
    let c = convert_bytes(at.as_bytes()).unwrap();
    assert_eq!(c.counts.items, MAX_ITEMS);
    assert_eq!(c.counts.unconverted, MAX_ITEMS);
    // A scalar over the limit.
    let long = format!("- hosts: all\n  name: {}\n", "x".repeat(256 * 1024 + 1));
    let e = convert_bytes(long.as_bytes()).unwrap_err();
    assert!(e.message.contains("longer than"), "{}", e.message);
}

// ---------------------------------------------------------------------------
// CLI contract
// ---------------------------------------------------------------------------

fn sinter(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn copy_fixture(dir: &Path, stem: &str) {
    std::fs::copy(
        fixture_dir().join(format!("{}.yml", stem)),
        dir.join(format!("{}.yml", stem)),
    )
    .unwrap();
}

#[test]
fn cli_complete_conversion_exits_0_and_matches_the_library() {
    let d = private_dir();
    copy_fixture(d.path(), "01-converted");
    let (code, out, err) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "01-converted.yml",
            "-o",
            "01-converted.recipe.yaml",
            "--report",
            "01-converted.report.json",
        ],
    );
    assert_eq!(code, 0, "{}{}", out, err);
    assert!(err.is_empty(), "{}", err);
    let r = std::fs::read_to_string(d.path().join("01-converted.recipe.yaml")).unwrap();
    let j = std::fs::read_to_string(d.path().join("01-converted.report.json")).unwrap();
    assert_eq!(
        r,
        std::fs::read_to_string(fixture_dir().join("01-converted.recipe.yaml")).unwrap()
    );
    assert_eq!(
        j,
        std::fs::read_to_string(fixture_dir().join("01-converted.report.json")).unwrap()
    );
    for f in ["01-converted.recipe.yaml", "01-converted.report.json"] {
        let m = std::fs::metadata(d.path().join(f)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600, "{}", f);
    }
    // No check directory is left behind.
    let left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".sinter-convert-")
        })
        .collect();
    assert!(left.is_empty());
    let (code, _, _) = sinter(d.path(), &["validate", "01-converted.recipe.yaml"]);
    assert_eq!(code, 0);
}

#[test]
fn cli_incomplete_conversion_exits_4_with_default_report_name() {
    let d = private_dir();
    copy_fixture(d.path(), "02-partial");
    let (code, out, err) = sinter(
        d.path(),
        &["convert", "ansible", "02-partial.yml", "--output", "r.yaml"],
    );
    assert_eq!(code, 4, "{}{}", out, err);
    assert!(
        err.starts_with("INCOMPLETE CONVERSION: 12 of 12 items"),
        "{}",
        err
    );
    assert!(out.contains("partial 02-partial.yml:"));
    assert!(d.path().join("r.yaml").exists());
    assert!(d.path().join("r.yaml.convert.json").exists());
    let j: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(d.path().join("r.yaml.convert.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(j["complete"], serde_json::json!(false));
    assert_eq!(j["recipe"], serde_json::json!("r.yaml"));
}

#[test]
fn cli_never_overwrites_and_refuses_bad_input() {
    let d = private_dir();
    copy_fixture(d.path(), "01-converted");
    std::fs::write(d.path().join("taken.yaml"), "keep me\n").unwrap();
    let (code, _, err) = sinter(
        d.path(),
        &["convert", "ansible", "01-converted.yml", "-o", "taken.yaml"],
    );
    assert_eq!(code, 2, "{}", err);
    assert!(err.contains("already exists"), "{}", err);
    assert_eq!(
        std::fs::read_to_string(d.path().join("taken.yaml")).unwrap(),
        "keep me\n"
    );
    assert!(!d.path().join("taken.yaml.convert.json").exists());
    // An existing report path is refused too, before anything is written.
    std::fs::write(d.path().join("rep.json"), "x").unwrap();
    let (code, _, _) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "01-converted.yml",
            "-o",
            "new.yaml",
            "--report",
            "rep.json",
        ],
    );
    assert_eq!(code, 2);
    assert!(!d.path().join("new.yaml").exists());
    // Same path for both.
    let (code, _, _) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "01-converted.yml",
            "-o",
            "same.yaml",
            "--report",
            "same.yaml",
        ],
    );
    assert_eq!(code, 2);
    // Missing input, a symbolic link, a directory.
    let (code, _, _) = sinter(
        d.path(),
        &["convert", "ansible", "missing.yml", "-o", "m.yaml"],
    );
    assert_eq!(code, 2);
    std::os::unix::fs::symlink(d.path().join("01-converted.yml"), d.path().join("link.yml"))
        .unwrap();
    let (code, _, err) = sinter(
        d.path(),
        &["convert", "ansible", "link.yml", "-o", "l.yaml"],
    );
    assert_eq!(code, 2, "{}", err);
    std::fs::create_dir(d.path().join("adir")).unwrap();
    let (code, _, _) = sinter(d.path(), &["convert", "ansible", "adir", "-o", "a.yaml"]);
    assert_eq!(code, 2);
    // Invalid input writes nothing.
    std::fs::write(d.path().join("bad.yml"), "- hosts: all\n  hosts: again\n").unwrap();
    let (code, _, err) = sinter(d.path(), &["convert", "ansible", "bad.yml", "-o", "b.yaml"]);
    assert_eq!(code, 2, "{}", err);
    assert!(!d.path().join("b.yaml").exists() && !d.path().join("b.yaml.convert.json").exists());
    // A group-writable output directory is refused.
    let open = d.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let (code, _, err) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "01-converted.yml",
            "-o",
            "open/x.yaml",
        ],
    );
    assert_eq!(code, 2, "{}", err);
    // A dot file name is refused.
    let (code, _, _) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "01-converted.yml",
            "-o",
            ".hidden.yaml",
        ],
    );
    assert_eq!(code, 2);
}

#[test]
fn cli_help_lists_convert() {
    let d = private_dir();
    let (code, out, _) = sinter(d.path(), &["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("convert"));
    let (code, out, _) = sinter(d.path(), &["convert", "ansible", "--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("--output") && out.contains("--report"));
    assert!(out.contains("nothing becomes a `command`") || out.contains("command"));
}
