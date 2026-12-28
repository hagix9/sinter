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
    "11-literals",
    "12-templates-keys",
    "13-web",
    "14-chrony",
    "15-users",
    "16-sysctl",
    "17-task-forms",
    "18-task-forms-refused",
    "19-expiry-selinux-download",
    "20-password-age",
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
        // The removal of a package moved from 01 to 02 in v1.25.0: a package
        // that others depend on stays. Two in 10 became partial for it.
        ("01-converted", 21, 0, 0),
        ("02-partial", 0, 12, 1),
        // One removal each in 03 and 09 became partial in v1.25.0 (IA-02).
        ("03-unconverted", 3, 2, 26),
        ("04-constructs", 5, 0, 29),
        ("05-fail-closed", 0, 0, 2),
        ("06-empty", 0, 0, 0),
        ("07-become-user", 0, 0, 3),
        ("08-conflicts", 0, 1, 4),
        ("09-phase2b", 18, 12, 20),
        ("10-new-features", 15, 2, 24),
        ("11-literals", 7, 1, 15),
        ("12-templates-keys", 8, 1, 11),
        // The four samples measured for v1.24.0: 18 converted, 3 partial,
        // 1 unconverted. A new file gets the SELinux type of the policy since
        // v1.25.0, as with Ansible, so a page below /srv/www is no exception.
        ("13-web", 7, 0, 1),
        ("14-chrony", 5, 0, 0),
        ("15-users", 2, 2, 0),
        ("16-sysctl", 4, 1, 0),
        ("17-task-forms", 14, 2, 0),
        ("18-task-forms-refused", 0, 0, 30),
        ("19-expiry-selinux-download", 7, 6, 16),
        ("20-password-age", 3, 0, 5),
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
            // A block has no resource of its own, nor has a restorecon command
            // that became relabel: true of the rule before it.
            let none = it.kind == "block" || it.notes.contains(&"selinux_relabel_in_rule");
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
                    assert_eq!(it.ids.is_empty(), none);
                    assert!(!it.reasons.is_empty() && it.reasons.iter().all(|r| !r.unconverted));
                }
                Status::Converted => {
                    // A plain block is converted through the tasks in it.
                    assert_eq!(it.ids.is_empty(), none);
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
            // Text of templates that are not taken into the recipe (12).
            "synthetic-value-in-template",
            "static-template-text",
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
    // file absent is a file resource with state absent. Since v1.25.0 it is
    // partial: Sinter refuses a directory or a link, which Ansible removes
    // (audit finding IA-02: it was counted as converted).
    assert_eq!(
        st("03-unconverted", "Remove a path of unknown kind"),
        (Status::Partial, vec!["removes_regular_file_only"])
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
        st("04-constructs", "Conditional"),
        (Status::Converted, vec![])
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
        ("Remove an old file", P, &["removes_regular_file_only"]),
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
            P,
            &["lineinfile_key_match_wider"],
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
        (
            "Weak dependencies on removal",
            Status::Partial,
            &["package_dependents_not_removed"],
        ),
        ("Weak dependencies as text", U, &["unsupported_value"]),
        (
            "Weak dependencies with a module stream",
            U,
            &["unsupported_argument"],
        ),
        ("Without recommended packages", C, &[]),
        (
            "Recommends on removal",
            Status::Partial,
            &["package_dependents_not_removed"],
        ),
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

/// The only item of a play with these play keywords and this task: status,
/// `code (detail)` of each reason, note codes and the recipe.
fn play_task(play: &str, task: &str) -> (Status, Vec<String>, Vec<&'static str>, String) {
    let input = format!(
        "- hosts: all\n{}  tasks:\n    - name: probe\n{}",
        play, task
    );
    let c = convert_bytes(input.as_bytes()).unwrap_or_else(|e| panic!("{}", e.message));
    let it = c
        .items
        .iter()
        .find(|i| i.name.as_deref() == Some("probe"))
        .unwrap();
    (
        it.status,
        it.reasons
            .iter()
            .map(|r| format!("{} ({})", r.code, r.detail.as_deref().unwrap_or("")))
            .collect(),
        it.notes.clone(),
        c.recipe,
    )
}

const PROBE: &str = "      file: { path: \"{{ d }}\", state: directory, mode: \"0755\" }\n";

#[test]
fn play_variables_are_resolved_only_when_nothing_can_override_them() {
    let vars = "  vars: { d: /srv/d }\n";
    let (st, _, notes, recipe) = play_task(vars, PROBE);
    assert_eq!(st, Status::Converted);
    assert!(notes.contains(&"play_vars_resolved"));
    assert!(recipe.contains("path: \"/srv/d\""));
    // Whatever can set the variable with a higher precedence.
    for (play, extra) in [
        ("  vars_files: [x.yml]\n", ""),
        ("  roles: [common]\n", ""),
        ("", "    - set_fact: { d: /srv/other }\n"),
        ("", "    - ansible.builtin.include_vars: x.yml\n"),
        ("", "    - include_tasks: x.yml\n"),
        ("", "    - import_role: { name: x }\n"),
        ("", "    - action: set_fact d=/srv/other\n"),
        ("", "    - command: /bin/true\n      register: d\n"),
        ("", "    - block:\n        - set_fact: { d: /srv/other }\n"),
        ("  handlers:\n    - set_fact: { d: /srv/other }\n", ""),
    ] {
        let (st, why, _, recipe) =
            play_task(&format!("{}{}", vars, play), &format!("{}{}", PROBE, extra));
        assert_eq!(st, Status::Unconverted, "{}{}", play, extra);
        assert!(
            why[0].starts_with("jinja_template ({{ d }}"),
            "{:?} for {}{}",
            why,
            play,
            extra
        );
        assert!(!recipe.contains("type: directory"));
    }
    // A playbook imported before the play can set facts; one after it cannot.
    let play = format!("- hosts: all\n{}  tasks:\n    -{}", vars, &PROBE[5..]);
    let c = convert_bytes(format!("- import_playbook: a.yml\n{}", play).as_bytes()).unwrap();
    assert_eq!(c.items[1].status, Status::Unconverted);
    let c = convert_bytes(format!("{}- import_playbook: a.yml\n", play).as_bytes()).unwrap();
    assert_eq!(c.items[0].status, Status::Converted);
    // The loop variable hides a play variable of the same name.
    let (st, _, _, recipe) = play_task(
        vars,
        &format!(
            "{}      loop: [/srv/l]\n      loop_control: {{ loop_var: d }}\n",
            PROBE
        ),
    );
    assert_eq!(st, Status::Converted);
    assert!(recipe.contains("path: \"/srv/l\"") && !recipe.contains("path: \"/srv/d\""));
}

#[test]
fn references_that_need_jinja2_are_not_resolved() {
    let vars = "  vars: { d: /srv/d, m: { items: /srv/i, k: /srv/k }, a: \"{{ b }}\", b: \"{{ a }}\", v: !vault x }\n";
    // A tagged variable stops the whole play (as before).
    assert_eq!(play_task(vars, PROBE).1[0], "yaml_tag (vars)");
    let vars = vars.replace(", v: !vault x", "");
    let path = |e: &str| {
        play_task(
            &vars,
            &format!("      file: {{ path: \"{}\", state: directory }}\n", e),
        )
    };
    for ok in ["{{ m.k }}", "{{m['k']}}", "{{ m['items'] }}/x", "{{ d }}/x"] {
        assert_eq!(path(ok).0, Status::Converted, "{}", ok);
    }
    for bad in [
        "{{ m.items }}", // a method of a Python dict
        "{{ m.none }}",
        "{{ m }}",
        "/srv{{ m }}",
        "{{ a }}", // a cycle
        "{{ d | default('/x') }}",
        "{{ d + '/x' }}",
        "{{ lookup('env', 'HOME') }}",
        "{{- d }}",
        "{{ d }",
        "{# c #}{{ d }}",
        "{{ inventory_hostname }}",
        "{{ item }}",
    ] {
        let (st, why, _, recipe) = path(bad);
        assert_eq!(st, Status::Unconverted, "{}", bad);
        assert_eq!(why.len(), 1, "{:?}", why);
        assert!(!recipe.contains("type: directory"), "{}", bad);
    }
}

#[test]
fn loops_are_written_out_or_reported_as_a_whole() {
    let codes = |t: &str| {
        let (st, why, notes, recipe) = play_task("", t);
        (st, why, notes, recipe.matches("  - id: ").count())
    };
    let (st, _, notes, n) = codes(
        "      file: { path: \"/srv/{{ item }}\", state: directory }\n      loop: [a, b, 3]\n",
    );
    assert_eq!((st, n), (Status::Converted, 3));
    assert!(notes.contains(&"loop_expanded"));
    // One bad iteration: no resource at all, and the report says which.
    let (st, why, _, n) = codes(
        "      file: { path: \"{{ item }}\", state: directory }\n      loop: [/srv/a, b, c]\n",
    );
    assert_eq!((st, n), (Status::Unconverted, 0));
    assert_eq!(why, vec!["unsupported_value (path; loop item 2)"]);
    // with_items flattens one level, loop does not.
    let f = "      file: { path: \"{{ item }}\", state: directory }\n";
    assert_eq!(
        codes(&format!("{}      with_items: [/a, [/b, /c]]\n", f)).3,
        3
    );
    assert_eq!(codes(&format!("{}      loop: [/a, [/b, /c]]\n", f)).3, 0);
    for l in [
        "until: x",
        "loop: \"{{ query('x') }}\"",
        "with_sequence: count=3",
        "loop: abc",
        "loop: [/a]\n      with_items: [/b]",
        "loop: [/a]\n      loop_control: { pause: 3 }",
        "loop: [/a]\n      loop_control: { extended: true }",
    ] {
        let (st, why, _, n) = codes(&format!("{}      {}\n", f, l));
        assert_eq!((st, n), (Status::Unconverted, 0), "{}", l);
        assert!(
            why.iter().any(|w| w.starts_with("loop_not_converted")),
            "{}: {:?}",
            l,
            why
        );
    }
    // More iterations than the limit.
    let long: Vec<String> = (0..=MAX_ITEMS).map(|i| format!("/srv/{}", i)).collect();
    let (st, why, _, n) = codes(&format!("{}      loop: [{}]\n", f, long.join(", ")));
    assert_eq!((st, n), (Status::Unconverted, 0));
    assert!(why[0].contains("more than 2000 iterations"), "{:?}", why);
    // Options of one file: merged; the same key twice is not.
    let ini = "      ini_file: { path: /etc/x.ini, section: s, option: \"{{ item.o }}\", value: \"{{ item.v }}\" }\n      loop:\n";
    let (st, _, notes, n) = codes(&format!(
        "{}        - {{ o: a, v: 1 }}\n        - {{ o: b, v: 2 }}\n",
        ini
    ));
    assert_eq!((st, n), (Status::Converted, 1));
    assert!(notes.contains(&"ini_settings_merged"));
    let (st, why, _, _) = codes(&format!(
        "{}        - {{ o: a, v: 1 }}\n        - {{ o: a, v: 2 }}\n",
        ini
    ));
    assert_eq!(st, Status::Unconverted);
    assert_eq!(why, vec!["duplicate_target (path)"]);
    // A weakening value in one iteration is still never written.
    let (st, why, _, _) = codes("      ini_file: { path: /etc/dnf/dnf.conf, section: main, option: \"{{ item.o }}\", value: \"{{ item.v }}\" }\n      loop:\n        - { o: keepcache, v: 1 }\n        - { o: gpgcheck, v: 0 }\n");
    assert_eq!(st, Status::Unconverted);
    assert!(
        why[0].starts_with("package_trust_allowance_required"),
        "{:?}",
        why
    );
}

#[test]
fn templates_are_converted_only_without_jinja2_of_their_own() {
    let d = private_dir();
    std::fs::create_dir(d.path().join("templates")).unwrap();
    let ctl = Controller {
        playbook_dir: std::fs::canonicalize(d.path()).unwrap(),
        recipe_dir: std::fs::canonicalize(d.path()).unwrap(),
    };
    let convert_body = |body: &[u8]| {
        std::fs::write(d.path().join("templates/t.j2"), body).unwrap();
        let input = b"- hosts: all\n  vars: { a: x, n: 5, b: yes, api_token: t }\n  tasks:\n    - template: { src: t.j2, dest: /etc/t, mode: \"0644\" }\n";
        let c = convert_with(
            "p.yml",
            input,
            "r.yaml",
            "r.json",
            d.path(),
            Some(ctl.clone()),
        )
        .unwrap();
        let it = c.items[0].clone();
        (it.status, it.reasons, c.recipe, c.report)
    };
    let (st, _, recipe, _) = convert_body(b"plain\n[x]\n");
    assert_eq!(st, Status::Converted);
    assert!(recipe.contains("source: \"templates/t.j2\""));
    // The text Ansible writes, byte for byte: line ends, blanks, no Python literal reading.
    for (body, want) in [
        ("[{{ a }}]\n", "[x]\\n"),
        ("{{a}}-{{ n }}\n\n", "x-5\\n\\n"),
        ("  {{ a }}", "  x"),
    ] {
        let (st, why, recipe, _) = convert_body(body.as_bytes());
        assert_eq!(st, Status::Converted, "{:?} {:?}", body, why);
        assert!(
            recipe.contains(&format!("content: \"{}\"\n", want)),
            "{}",
            recipe
        );
    }
    for body in [
        "{{ b }}\n", // Jinja2 writes True
        "{{ missing }}\n",
        "{{ a | upper }}\n",
        "{% if b %}x{% endif %}\n",
        "{# c #}x\n",
        "{{ a }\n",
        "{{ api_token }}\n",
        "#jinja2: trim_blocks: False\nx\n",
        "x\r\n",
        "{{ a }}\npassword = hunter2hunter2\n",
    ] {
        let (st, why, recipe, report) = convert_body(body.as_bytes());
        assert_eq!(st, Status::Unconverted, "{:?}", body);
        assert_eq!(why[0].code, "template_not_converted", "{:?}", body);
        assert!(!recipe.contains("type: file"), "{:?}", body);
        assert!(!recipe.contains("hunter2") && !report.contains("hunter2"));
    }
    assert_eq!(convert_body(&[0xff, 0xfe, b'\n']).0, Status::Unconverted);
    // A template Ansible would decrypt.
    assert_eq!(
        convert_body(b"$ANSIBLE_VAULT;1.1;AES256\n00\n").1[0].code,
        "copy_src_vault"
    );
}

#[test]
fn an_owner_that_belongs_to_a_converted_group_is_accepted() {
    let c = convert_bytes(
        b"- hosts: all\n  tasks:\n    - group: { name: g1 }\n    - group: { name: g2 }\n    - user: { name: u, group: g2, groups: [g1], append: true, create_home: false }\n    - copy: { dest: /etc/x, content: x, owner: u, group: g1, mode: \"0600\" }\n",
    )
    .unwrap();
    for i in &c.items {
        assert_eq!(i.status, Status::Converted, "{:?}", i.reasons);
    }
    assert!(c.recipe.contains("depends_on: [\"user-u\", \"group-g1\"]"));
}

#[test]
fn only_os_conditions_are_converted() {
    let run = |play: &str, when: &str| {
        play_task(
            play,
            &format!(
                "      package: {{ name: x1, state: present }}\n      when: {}\n",
                when
            ),
        )
    };
    for (when, want) in [
        (
            "ansible_os_family == 'RedHat'",
            "facts.os.family == 'redhat'",
        ),
        (
            "ansible_facts['os_family']==\"Debian\"",
            "facts.os.family == 'debian'",
        ),
        (
            "ansible_facts.os_family != \"RedHat\"",
            "facts.os.family != 'redhat'",
        ),
        (
            "[ansible_os_family != 'Debian', ansible_os_family == 'RedHat']",
            "facts.os.family != 'debian' && facts.os.family == 'redhat'",
        ),
        (
            "ansible_os_family != 'Debian' and ansible_os_family == 'RedHat'",
            "facts.os.family != 'debian' && facts.os.family == 'redhat'",
        ),
        (
            "ansible_os_family == 'RedHat' or ansible_os_family == 'Debian'",
            "facts.os.family == 'redhat' || facts.os.family == 'debian'",
        ),
        (
            "ansible_distribution == 'Debian'",
            "facts.os.id == 'debian'",
        ),
        (
            "[ansible_distribution == 'Rocky' or ansible_distribution == 'RedHat', ansible_distribution_major_version|int >= 9]",
            "(facts.os.id == 'rocky' || facts.os.id == 'rhel') && facts.os.version_major >= 9",
        ),
    ] {
        let (st, why, notes, recipe) = run("", when);
        assert_eq!(st, Status::Converted, "{} {:?}", when, why);
        assert_eq!(
            notes.contains(&"when_os_family"),
            when.contains("os_family"),
            "{}",
            when
        );
        assert_eq!(
            notes.contains(&"when_os_release"),
            when.contains("distribution"),
            "{}",
            when
        );
        assert!(
            recipe.contains(&format!("    when: \"{}\"\n", want)),
            "{}",
            recipe
        );
    }
    for when in [
        "ansible_os_family == 'Suse'",
        "ansible_os_family == 'redhat'",
        "ansible_os_family == RedHat",
        "ansible_os_family | lower == 'redhat'",
        "not ansible_os_family == 'RedHat'",
        "ansible_os_family == 'RedHat' or x",
        "ansible_os_family == 'RedHat' and x",
        "ansible_os_family in ['RedHat']",
        "ansible_distribution == 'Amazon'",
        "ansible_distribution_major_version == 9",
        "true",
        "[]",
        "",
    ] {
        let (st, why, _, recipe) = run("", when);
        assert_eq!(st, Status::Unconverted, "{}", when);
        assert_eq!(why.len(), 1, "{:?}", why);
        assert!(why[0].starts_with("conditional_not_converted"), "{:?}", why);
        assert!(!recipe.contains("type: package"), "{}", when);
    }
    assert_eq!(
        run("  gather_facts: false\n", "ansible_os_family == 'RedHat'").0,
        Status::Unconverted
    );
    assert_eq!(
        run(
            "  vars: { ansible_os_family: RedHat }\n",
            "ansible_os_family == 'RedHat'"
        )
        .0,
        Status::Unconverted
    );
    // Nothing depends on an account that may be skipped, and a directory a
    // key implies is left out only for one that is always declared.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsyntheticSYNTHETICsyntheticSYNTHETICsynthetic0";
    let play = |when: &str| {
        let input = format!(
            "- hosts: all\n  tasks:\n    - user: {{ name: u, home: /h/u, create_home: false }}\n{w}    - file: {{ path: /h/u/.ssh, state: directory, owner: u, group: u, mode: \"0700\" }}\n{w}    - authorized_key: {{ user: u, path: /h/u/.ssh/authorized_keys, key: \"{k}\" }}\n",
            w = when,
            k = key
        );
        convert_bytes(input.as_bytes()).unwrap()
    };
    let c = play("");
    assert!(c.items.iter().all(|i| i.status == Status::Converted));
    assert_eq!(c.recipe.matches("type: directory").count(), 1);
    assert_eq!(c.recipe.matches("depends_on: [\"user-u\"]").count(), 2);
    let c = play("      when: ansible_os_family == 'Debian'\n");
    assert!(!c.recipe.contains("depends_on"));
    assert_eq!(c.items[2].status, Status::Unconverted);
    assert_eq!(c.items[2].reasons[0].code, "duplicate_target");
}

#[test]
fn authorized_keys_are_only_added_and_only_public_key_lines() {
    let key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsyntheticSYNTHETICsyntheticSYNTHETICsynthetic00";
    let (st, why, recipe) = one_task(&format!(
        "      authorized_key: {{ user: opsa, key: \"{} c\" }}\n",
        key
    ));
    assert_eq!(
        (st, why),
        (Status::Partial, vec!["authorized_key_home_assumed"])
    );
    assert!(
        recipe.contains("path: \"/home/opsa/.ssh\"\n      owner: \"opsa\"\n      mode: \"0700\"")
    );
    assert!(recipe.contains(&format!("line: \"{} c\"", key)));
    for (args, code) in [
        (
            format!("user: root, state: absent, key: \"{}\"", key),
            "authorized_key_removal",
        ),
        (
            format!("user: root, exclusive: true, key: \"{}\"", key),
            "authorized_key_exclusive",
        ),
        (
            format!("user: root, path: /etc/k, key: \"{}\"", key),
            "authorized_key_manage_dir",
        ),
        (format!("user: ../x, key: \"{}\"", key), "unsupported_value"),
        (
            format!("user: root, key_options: no-pty, key: \"{}\"", key),
            "unsupported_argument",
        ),
        (
            "user: root, key: \"-----BEGIN OPENSSH PRIVATE KEY-----\"".into(),
            "unsupported_value",
        ),
        (
            "user: root, key: \"https://example.com/k\"".into(),
            "unsupported_value",
        ),
        (
            "user: root, key: \"ssh-ed25519 short\"".into(),
            "unsupported_value",
        ),
        ("user: root".into(), "missing_argument"),
    ] {
        let (st, why, recipe) = one_task(&format!("      authorized_key: {{ {} }}\n", args));
        assert_eq!(st, Status::Unconverted, "{}", args);
        assert_eq!(why, vec![code], "{}", args);
        assert!(!recipe.contains("type: "), "{}", args);
    }
}

/// The other ways to write a task end in the same resources as the long form,
/// with the same refusals.
#[test]
fn short_forms_give_the_resources_of_the_long_form() {
    for (short, long) in [
        (
            "      file: path=/srv/a state=directory mode=750 owner=root\n",
            "      file: { path: /srv/a, state: directory, mode: \"750\", owner: root }\n",
        ),
        (
            "      dnf: name=a1,b1\n",
            "      dnf: { name: \"a1,b1\" }\n",
        ),
        (
            "      user: name=u1 password=synthetic-value create_home=no\n",
            "      user: { name: u1, password: synthetic-value, create_home: false }\n",
        ),
        (
            "      file: { path: /srv/a, state: directory, mode: \"u=rwx,go=rx\" }\n",
            "      file: { path: /srv/a, state: directory, mode: \"0755\" }\n",
        ),
        (
            "      copy: { content: x, dest: /etc/a, mode: a=r }\n",
            "      copy: { content: x, dest: /etc/a, mode: \"0444\" }\n",
        ),
        (
            "      dnf: name=a1 enablerepo=x\n",
            "      dnf: { name: a1, enablerepo: x }\n",
        ),
        ("      group: name=yes\n", "      group: { name: yes }\n"),
    ] {
        let (a, b) = (one_task(short), one_task(long));
        assert_eq!((a.0, &a.1), (b.0, &b.1), "{}", short);
        let body = |r: &str| r.split_once("version: 1\n").unwrap().1.to_string();
        assert_eq!(body(&a.2), body(&b.2), "{}", short);
        assert!(!a.2.contains("synthetic-value"), "{}", short);
    }
}

/// A block that only groups tasks is as complete as its tasks.
#[test]
fn a_block_is_as_complete_as_its_tasks() {
    let block = |tasks: &str| {
        let input = format!("- hosts: all\n  tasks:\n    - block:\n{}", tasks);
        let c = convert_bytes(input.as_bytes()).unwrap();
        (c.items[0].status, c.counts.items, c.complete)
    };
    let good = "        - dnf: { name: a1 }\n";
    let bad = "        - dnf: { name: a2, state: latest }\n";
    assert_eq!(block(good), (Status::Converted, 2, true));
    assert_eq!(block(bad), (Status::Unconverted, 2, false));
    assert_eq!(
        block(&format!("{}{}", good, bad)),
        (Status::Partial, 3, false)
    );
    // A later task that declares the same object takes the first one out.
    let input = "- hosts: all\n  tasks:\n    - block:\n        - dnf: { name: a1 }\n    - dnf: { name: a1, state: absent }\n";
    let c = convert_bytes(input.as_bytes()).unwrap();
    assert!(c.items.iter().all(|i| i.status == Status::Unconverted));
}

#[test]
fn a_module_without_a_mapping_is_reported_with_the_existing_way() {
    for (module, want) in [
        ("ansible.posix.mount", ".mount unit"),
        ("community.general.ufw", "/etc/nftables.conf"),
        ("community.general.pam_limits", "/etc/security/limits.d"),
        ("cron", "systemd_timer"),
        ("git", "no resource"),
    ] {
        let input = format!("- hosts: all\n  tasks:\n    - {}: {{ name: x }}\n", module);
        let c = convert_bytes(input.as_bytes()).unwrap();
        assert_eq!(c.items[0].status, Status::Unconverted, "{}", module);
        let detail = c.items[0].reasons[0].detail.as_deref().unwrap_or("");
        assert!(detail.contains(want), "{}: {}", module, detail);
    }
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
                let want = match state {
                    "absent" => Status::Partial,
                    _ => Status::Converted,
                };
                assert_eq!(status, want, "{} {} {}", module, spec, state);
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

/// `plan` on a new host accepts a missing unit only when the service depends
/// on the package that brings it.
#[test]
fn a_service_depends_on_the_packages_before_it() {
    let deps = |tasks: &str| {
        let c = convert_bytes(format!("- hosts: all\n  tasks:\n{}", tasks).as_bytes()).unwrap();
        c.recipe
            .lines()
            .filter(|l| l.trim_start().starts_with("depends_on"))
            .map(|l| l.trim().to_string())
            .collect::<Vec<_>>()
    };
    let pkg =
        |n: &str, when: &str| format!("    - package: {{ name: {n}, state: present }}\n{when}");
    let svc = |n: &str| format!("    - service: {{ name: {n}, state: started }}\n");
    let deb = "      when: ansible_facts['os_family'] == 'Debian'\n";
    // The package with the name of the unit, else every earlier one.
    let two = pkg("tree", "") + &pkg("nginx", "");
    assert_eq!(
        deps(&(two.clone() + &svc("nginx.service"))),
        ["depends_on: [\"pkg-nginx\"]"]
    );
    assert_eq!(
        deps(&(two + &svc("web"))),
        ["depends_on: [\"pkg-tree\", \"pkg-nginx\"]"]
    );
    // Not a later one, not a removed one, not one under another condition.
    assert!(deps(&(svc("nginx") + &pkg("nginx", ""))).is_empty());
    assert!(deps(&(pkg("nginx", "").replace("present", "absent") + &svc("nginx"))).is_empty());
    assert!(deps(&(pkg("nginx", deb) + &svc("nginx"))).is_empty());
    assert_eq!(
        deps(&(pkg("nginx", deb) + &svc("nginx") + deb)),
        ["depends_on: [\"pkg-nginx\"]"]
    );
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
        err.starts_with("INCOMPLETE CONVERSION: 13 of 13 items"),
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

/// What a removal can mean, as far as the playbook says it (IA-02).
#[test]
fn a_removal_is_never_said_to_be_complete_when_the_kind_is_unknown() {
    let status = |tasks: &str| {
        let c = convert_bytes(format!("- hosts: all\n  tasks:\n{}", tasks).as_bytes()).unwrap();
        let it = c
            .items
            .iter()
            .find(|i| i.name.as_deref() == Some("gone"))
            .unwrap();
        let codes: Vec<_> = it.reasons.iter().map(|r| r.code).collect();
        (it.status, codes, c.recipe.contains("path: \"/srv/old\""))
    };
    let gone = "    - name: gone\n      file: { path: /srv/old, state: absent }\n";
    assert_eq!(
        status(gone),
        (Status::Partial, vec!["removes_regular_file_only"], true)
    );
    // Known to be a directory: another task names a path below it, in any form.
    let tree = (
        Status::Unconverted,
        vec!["directory_removal_not_supported"],
        false,
    );
    for other in [
        "    - copy: { dest: /srv/old/a.conf, content: x }\n",
        "    - copy: dest=/srv/old/a.conf content=x\n",
        "    - command: rm -f /srv/old/a.conf\n",
        "    - file: { path: \"{{ item }}\", state: absent }\n      loop: [/srv/old/a, /srv/b]\n",
    ] {
        assert_eq!(status(&format!("{}{}", gone, other)), tree, "{}", other);
        assert_eq!(status(&format!("{}{}", other, gone)), tree, "{}", other);
    }
    assert_eq!(
        status("    - name: gone\n      file: { path: /srv/old/, state: absent }\n"),
        tree
    );
    // A longer name is not below it.
    let near = format!(
        "{}    - copy: {{ dest: /srv/old.conf, content: x }}\n",
        gone
    );
    assert_eq!(status(&near).0, Status::Partial);
}

/// What a removal leaves on the host, and that the SELinux type of a new file
/// can differ, is said: seen in the comparison with Ansible on real hosts.
#[test]
fn what_the_recipe_leaves_undone_is_said() {
    let item = |task: &str| {
        convert_bytes(format!("- hosts: all\n  tasks:\n    - {}\n", task).as_bytes())
            .unwrap()
            .items
            .remove(0)
    };
    for (task, code, text) in [
        (
            "package: { name: httpd, state: absent }",
            "package_dependents_not_removed",
            "stops with an error when an installed package depends on it",
        ),
        (
            "user: { name: a, state: absent, remove: true }",
            "home_not_removed",
            "its files stay",
        ),
        (
            "sysctl: { name: kernel.panic, state: absent }",
            "sysctl_absent_file_differs",
            "a line there still counts at the next boot",
        ),
    ] {
        let i = item(task);
        assert_eq!(i.status, Status::Partial, "{}", task);
        assert_eq!(i.reasons[0].code, code, "{}", task);
        let detail = i.reasons[0].detail.as_deref().unwrap();
        assert!(detail.contains(text), "{}", detail);
    }
    // Both give a new file the SELinux type of the policy (before R2 of
    // v1.25.0 Sinter did not, and this item was partial).
    let status = |path: &str| {
        let i = item(&format!(
            "copy: {{ dest: {}, content: x, mode: '0644' }}",
            path
        ));
        (
            i.status,
            i.reasons.iter().map(|r| r.code).collect::<Vec<_>>(),
        )
    };
    assert_eq!(status("/srv/www/index.html"), (Status::Converted, vec![]));
    assert_eq!(status("/etc/app.conf"), (Status::Converted, vec![]));
}

/// The report keeps apart what the converter knows and what it cannot know.
#[test]
fn the_report_names_what_was_not_checked() {
    let c = run("02-partial");
    let j: serde_json::Value = serde_json::from_str(&c.report).unwrap();
    assert_eq!(
        j["summary"]["levels"],
        serde_json::json!({
            "written": 12, "same_meaning": 0,
            "purpose_reached": "not_checked", "confirmed_on_host": "not_checked",
        })
    );
}

#[test]
fn handlers_are_found_by_listen_and_per_loop_item() {
    let c = convert_bytes(
        b"- hosts: all\n  tasks:\n    - name: units\n      copy: { dest: \"/etc/{{ item }}.conf\", content: x, mode: \"0644\" }\n      notify: Restart {{ item }}\n      loop: [one, two]\n    - name: all\n      copy: { dest: /etc/all.conf, content: x, mode: \"0644\" }\n      notify: web changed\n    - name: lost\n      copy: { dest: /etc/lost.conf, content: x, mode: \"0644\" }\n      notify: Restart {{ nobody }}\n  handlers:\n    - name: Restart one\n      service: { name: one, state: restarted }\n      listen: web changed\n    - name: Restart two\n      service: { name: two, state: restarted }\n      listen: [web changed, other]\n",
    )
    .unwrap();
    let at = |name: &str| {
        let i = c.items.iter().find(|i| i.name.as_deref() == Some(name));
        i.unwrap().status
    };
    assert_eq!(at("units"), Status::Converted);
    assert_eq!(at("all"), Status::Converted);
    assert_eq!(at("lost"), Status::Unconverted);
    let notify: Vec<&str> = c
        .recipe
        .lines()
        .filter(|l| l.starts_with("    notify:"))
        .collect();
    assert_eq!(
        notify,
        [
            "    notify: [\"handler-restart-one\"]",
            "    notify: [\"handler-restart-two\"]",
            "    notify: [\"handler-restart-one\", \"handler-restart-two\"]",
        ]
    );
    // A listener that is not converted is a dropped notification.
    let c = convert_bytes(
        b"- hosts: all\n  tasks:\n    - name: t\n      copy: { dest: /etc/a, content: x, mode: \"0644\" }\n      notify: web changed\n  handlers:\n    - name: one\n      service: { name: one, state: restarted }\n      listen: web changed\n    - name: two\n      command: /bin/true\n      listen: web changed\n",
    )
    .unwrap();
    let t = &c.items[0];
    assert_eq!(
        (t.status, t.reasons[0].code),
        (Status::Partial, "notify_dropped")
    );
}

// ---------------------------------------------------------------------------
// --firewalld-plugin
// ---------------------------------------------------------------------------

/// A plugin root with the first-party plugin firewalld 0.3.0.
fn plugin_root() -> tempfile::TempDir {
    let d = private_dir();
    let root = d.path().join("plugins");
    let (code, out, err) = sinter(
        d.path(),
        &[
            "plugin",
            "install",
            "firewalld@0.3.0",
            "--plugin-root",
            root.to_str().unwrap(),
            "--yes",
        ],
    );
    assert_eq!(code, 0, "{}{}", out, err);
    d
}

const FW: &str = "- hosts: all\n  tasks:\n    - name: web\n      ansible.posix.firewalld: { zone: public, service: http, permanent: true, immediate: true, state: enabled }\n";

#[test]
fn firewalld_tasks_need_the_option_and_the_installed_plugin() {
    let d = private_dir();
    std::fs::write(d.path().join("p.yml"), FW).unwrap();
    // Without the option: no plugin resource, and the hint names the option.
    let (code, out, err) = sinter(d.path(), &["convert", "ansible", "p.yml", "-o", "a.yaml"]);
    assert_eq!(code, 4, "{}{}", out, err);
    let recipe = std::fs::read_to_string(d.path().join("a.yaml")).unwrap();
    assert!(!recipe.contains("plugins:") && !recipe.contains("type: firewalld"));
    assert!(recipe.contains("--firewalld-plugin"), "{}", recipe);
    // With it, but not installed: nothing is written, the command is named.
    let empty = d.path().join("none");
    let with = |root: &str, out: &str| {
        sinter(
            d.path(),
            &[
                "convert",
                "ansible",
                "p.yml",
                "-o",
                out,
                "--firewalld-plugin",
                "--plugin-root",
                root,
            ],
        )
    };
    let (code, _, err) = with(empty.to_str().unwrap(), "b.yaml");
    assert_eq!(code, 2, "{}", err);
    assert!(
        err.contains("sinter plugin install firewalld@0.3.0"),
        "{}",
        err
    );
    assert!(!d.path().join("b.yaml").exists() && !d.path().join("b.yaml.convert.json").exists());
    // Installed: complete, and the recipe loads with that root only.
    let p = plugin_root();
    let root = p.path().join("plugins");
    let root = root.to_str().unwrap();
    let (code, out, err) = with(root, "c.yaml");
    assert_eq!(code, 0, "{}{}", out, err);
    let recipe = std::fs::read_to_string(d.path().join("c.yaml")).unwrap();
    assert!(recipe.contains("plugins:\n  - { id: firewalld, version: 0.3.0 }\n"));
    assert!(recipe.contains("type: firewalld.service"), "{}", recipe);
    let (code, _, err) = sinter(d.path(), &["validate", "c.yaml", "--plugin-root", root]);
    assert_eq!(code, 0, "{}", err);
    let (code, _, _) = sinter(
        d.path(),
        &[
            "validate",
            "c.yaml",
            "--plugin-root",
            empty.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 2);
    // --plugin-root means nothing without the option.
    let (code, _, _) = sinter(
        d.path(),
        &[
            "convert",
            "ansible",
            "p.yml",
            "-o",
            "e.yaml",
            "--plugin-root",
            root,
        ],
    );
    assert_eq!(code, 2);
}

#[test]
fn firewalld_arguments_keep_their_meaning_or_are_refused() {
    use Status::{Converted as C, Partial as P, Unconverted as U};
    let p = plugin_root();
    let root = p.path().join("plugins");
    let both = "permanent: true, immediate: true";
    let cases: &[(&str, Status, &[&str], &str)] = &[
        (
            "zone: public, port: 8080/tcp, BOTH, state: enabled",
            C,
            &[],
            "firewalld.port",
        ),
        (
            "zone: public, port: 8080/tcp, BOTH, state: disabled",
            C,
            &[],
            "firewalld.port",
        ),
        (
            "zone: public, port: 161-162/udp, BOTH, state: enabled",
            C,
            &[],
            "firewalld.port_range",
        ),
        (
            "zone: public, port: 161-162/udp, BOTH, state: disabled",
            U,
            &["unsupported_value"],
            "",
        ),
        (
            "zone: public, protocol: ospf, BOTH, state: enabled",
            C,
            &[],
            "firewalld.protocol",
        ),
        (
            "zone: internal, source: 192.0.2.0/24, BOTH, state: enabled",
            C,
            &[],
            "firewalld.source",
        ),
        (
            "zone: trusted, interface: eth2, BOTH, state: enabled",
            C,
            &[],
            "firewalld.interface",
        ),
        (
            "zone: custom, permanent: true, state: present",
            C,
            &[],
            "firewalld.zone",
        ),
        (
            "service: http, BOTH, state: enabled",
            P,
            &["firewalld_zone_assumed"],
            "firewalld.service",
        ),
        (
            "zone: public, service: http, permanent: true, state: enabled",
            P,
            &["firewalld_running_changed_too"],
            "firewalld.service",
        ),
        (
            "zone: public, service: http, state: enabled",
            U,
            &["firewalld_runtime_only"],
            "",
        ),
        (
            "zone: public, service: http, immediate: true, state: enabled",
            U,
            &["firewalld_runtime_only"],
            "",
        ),
        (
            "zone: public, service: http, BOTH, timeout: 60, state: enabled",
            U,
            &["unsupported_value"],
            "",
        ),
        (
            "zone: public, service: http, port: 80/tcp, BOTH, state: enabled",
            U,
            &["unsupported_argument"],
            "",
        ),
        (
            "zone: public, service: http, BOTH, state: present",
            U,
            &["unsupported_value"],
            "",
        ),
        (
            "zone: public, rich_rule: rule accept, BOTH, state: enabled",
            U,
            &["firewalld_no_resource_type"],
            "",
        ),
        (
            "zone: public, masquerade: true, BOTH, state: enabled",
            U,
            &["firewalld_no_resource_type"],
            "",
        ),
        (
            "interface: eth2, BOTH, state: enabled",
            U,
            &["missing_argument"],
            "",
        ),
        (
            "zone: public, service: http, BOTH",
            U,
            &["missing_argument"],
            "",
        ),
        (
            "zone: public, service: \"{{ x | lower }}\", BOTH, state: enabled",
            U,
            &["jinja_template"],
            "",
        ),
        // The plugin refuses to close the management service.
        (
            "zone: public, service: ssh, BOTH, state: disabled",
            U,
            &["sinter_validation_failed"],
            "",
        ),
    ];
    for (args, status, codes, ty) in cases {
        let input = format!(
            "- hosts: all\n  tasks:\n    - name: t\n      firewalld: {{ {} }}\n",
            args.replace("BOTH", both)
        );
        let d = private_dir();
        let c = sinter::convert::ansible::convert_with_plugin(
            "in.yml",
            input.as_bytes(),
            "out.yaml",
            "out.yaml.convert.json",
            d.path(),
            None,
            Some(sinter::plugin::PluginContext::controller(Some(&root))),
        )
        .unwrap_or_else(|e| panic!("{}: {}", args, e.message));
        let it = &c.items[0];
        let got: Vec<_> = it.reasons.iter().map(|r| r.code).collect();
        assert_eq!((it.status, &got[..]), (*status, *codes), "{}", args);
        let has = c.recipe.contains("plugins:");
        assert_eq!(has, !ty.is_empty(), "{}", args);
        assert!(
            ty.is_empty() || c.recipe.contains(&format!("type: {}\n", ty)),
            "{}",
            c.recipe
        );
    }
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
    assert!(out.contains("--firewalld-plugin"));
    assert!(out.contains("nothing becomes a `command`") || out.contains("command"));
}

// ---------------------------------------------------------------------------
// Account expiry, SELinux rules and downloads (v1.25.0, design §5.24–§5.26)
// ---------------------------------------------------------------------------

#[test]
fn an_expiry_is_the_day_ansible_sets_or_is_reported() {
    let user = |v: &str| {
        let (st, why, _, recipe) = play_task(
            "",
            &format!(
                "      user: {{ name: a, create_home: false, expires: {} }}\n",
                v
            ),
        );
        let day = recipe
            .lines()
            .find_map(|l| l.trim().strip_prefix("expires: "))
            .map(|d| d.trim_matches('"').to_string());
        (st, why, day)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (v, want) in [
        ("4070908799", "2098-12-31"), // one second before midnight, UTC
        ("4070908800", "2099-01-01"),
        ("\"4070995199\"", "2099-01-01"),
        ("4107542400", "2100-03-01"), // 2100 is no leap year
        ("-1", "never"),
        ("\"-1\"", "never"),
        ("-86400", "never"),
    ] {
        let (st, why, day) = user(v);
        assert_eq!(
            (st, day.as_deref()),
            (Status::Converted, Some(want)),
            "{}: {:?}",
            v,
            why
        );
    }
    // Two days ahead, so that midnight during the test changes nothing.
    assert_eq!(user(&(now + 2 * 86_400).to_string()).0, Status::Converted);
    for v in ["0", "1", "1422403387", &now.to_string()] {
        let (st, why, day) = user(v);
        assert_eq!((st, day), (Status::Unconverted, None), "{}", v);
        assert!(why[0].starts_with("user_expires_past"), "{:?}", why);
        assert!(why[0].contains("expires: expired"), "{:?}", why);
    }
    for v in [
        "1.5e9",
        "4070908800.5",
        "2099-01-01",
        "never",
        "99999999999999999",
        "true",
    ] {
        assert_eq!(user(v).1, ["unsupported_value (expires)"], "{}", v);
    }
    let (st, why, _) = one_task("      user: { name: a, state: absent, expires: -1 }\n");
    assert_eq!(
        (st, why),
        (Status::Unconverted, vec!["unsupported_argument"])
    );
}

#[test]
fn the_age_of_a_password_keeps_its_numbers_and_only_the_named_fields() {
    let user = |name: &str, args: &str| {
        let (st, why, _, recipe) = play_task(
            "",
            &format!(
                "      user: {{ name: {}, create_home: false, {} }}\n",
                name, args
            ),
        );
        let fields: Vec<String> = recipe
            .lines()
            .find_map(|l| l.trim().strip_prefix("password_aging: { "))
            .and_then(|l| l.strip_suffix(" }"))
            .map(|l| l.split(", ").map(str::to_string).collect())
            .unwrap_or_default();
        (st, why, fields)
    };
    for (args, want) in [
        ("password_expire_max: 10", vec!["max_days: 10"]),
        ("password_expire_max: 0", vec!["max_days: 0"]),
        ("password_expire_min: \"5\"", vec!["min_days: 5"]),
        ("password_expire_warn: -1", vec!["warn_days: -1"]),
        ("password_expire_warn: \"-1\"", vec!["warn_days: -1"]),
        (
            "password_expire_account_disable: 2147483647",
            vec!["inactive_days: 2147483647"],
        ),
        (
            "password_expire_warn: 7, password_expire_max: 90",
            vec!["max_days: 90", "warn_days: 7"],
        ),
    ] {
        let (st, why, fields) = user("a", args);
        assert_eq!(st, Status::Converted, "{}: {:?}", args, why);
        assert_eq!(fields, want, "{}", args);
    }
    for k in ["max", "min", "warn", "account_disable"] {
        for v in ["-2", "2147483648", "1.5", "ten", "true", "[1]"] {
            let (st, why, fields) = user("a", &format!("password_expire_{}: {}", k, v));
            assert_eq!(st, Status::Unconverted, "{} {}", k, v);
            assert_eq!(why, [format!("unsupported_value (password_expire_{})", k)]);
            assert!(fields.is_empty());
        }
    }
    // Sinter refuses both for root, so the recipe would never apply.
    for args in ["password_expire_max: 90", "expires: 4070952000"] {
        let (st, why, _) = user("root", args);
        assert_eq!(st, Status::Unconverted, "{}", args);
        assert!(why[0].starts_with("user_root_never_expires"), "{:?}", why);
    }
    assert_eq!(user("root", "expires: -1").0, Status::Converted);
    let (st, why, _) = one_task("      user: { name: a, state: absent, password_expire_max: 9 }\n");
    assert_eq!(
        (st, why),
        (Status::Unconverted, vec!["unsupported_argument"])
    );
}

#[test]
fn a_restorecon_command_is_taken_into_the_rule_of_exactly_its_tree() {
    // The items after the rule, and whether the recipe relabels.
    let run = |rule: &str, after: &str| {
        let c = convert_bytes(
            format!(
                "- hosts: all\n  tasks:\n    - sefcontext: {{ target: '{}', setype: a_t }}\n{}",
                rule, after
            )
            .as_bytes(),
        )
        .unwrap();
        let last = c.items.last().unwrap();
        assert!(!c.recipe.contains("type: command"));
        (last.status, c.recipe.contains("\n      relabel: true\n"))
    };
    let app = "/srv/app(/.*)?";
    for (cmd, st) in [
        ("command: restorecon -Rv /srv/app", Status::Partial),
        ("shell: /sbin/restorecon -r -i /srv/app/", Status::Partial),
        ("command: restorecon -RxFv /srv/app", Status::Unconverted),
        ("command: restorecon -Rxv /srv/app", Status::Converted),
        (
            "command: { cmd: restorecon -R -x /srv/app }",
            Status::Converted,
        ),
        (
            "command: { argv: [restorecon, -Rx, /srv/app] }",
            Status::Converted,
        ),
        // More, less or something else than the relabel of this rule.
        ("command: restorecon -v /srv/app", Status::Unconverted),
        ("command: restorecon -Rn /srv/app", Status::Unconverted),
        ("command: restorecon -Rx /srv", Status::Unconverted),
        ("command: restorecon -Rx /srv/app/a", Status::Unconverted),
        (
            "command: restorecon -Rx /srv/app /srv/b",
            Status::Unconverted,
        ),
        ("command: restorecon -Rx /srv/app/*", Status::Unconverted),
        (
            "shell: restorecon -Rx /srv/app && true",
            Status::Unconverted,
        ),
        (
            "command: { cmd: restorecon -Rx /srv/app, creates: /x }",
            Status::Unconverted,
        ),
        (
            "command: restorecon -Rx /srv/app\n      notify: h",
            Status::Unconverted,
        ),
        (
            "command: restorecon -Rx /srv/app\n      changed_when: false",
            Status::Unconverted,
        ),
        (
            "command: restorecon -Rx /srv/app\n      loop: [1, 2]",
            Status::Unconverted,
        ),
        (
            "command: restorecon -Rx /srv/app\n      when: ansible_os_family == 'RedHat'",
            Status::Unconverted,
        ),
        (
            "command: restorecon -Rx /srv/app\n      register: r",
            Status::Partial,
        ),
    ] {
        assert_eq!(
            run(app, &format!("    - {}\n", cmd)),
            (st, st != Status::Unconverted),
            "{}",
            cmd
        );
    }
    // Something is written between the rule and the command: Sinter would
    // relabel too early.
    let between =
        "    - copy: { dest: /srv/app/a, content: x }\n    - command: restorecon -Rx /srv/app\n";
    assert_eq!(run(app, between), (Status::Unconverted, false));
    // A tree of the system, which Sinter does not relabel.
    let lib = "    - command: restorecon -Rx /var/lib\n";
    assert_eq!(run("/var/lib(/.*)?", lib), (Status::Unconverted, false));
    // The rule is taken out later: the command goes with it.
    let again = format!(
        "    - command: restorecon -Rx /srv/app\n    - sefcontext: {{ target: '{}', setype: b_t }}\n",
        app
    );
    let c = convert_bytes(
        format!(
            "- hosts: all\n  tasks:\n    - sefcontext: {{ target: '{}', setype: a_t }}\n{}",
            app, again
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(c.items.iter().all(|i| i.status == Status::Unconverted));
    assert!(c.recipe.contains("resources: []"), "{}", c.recipe);
}

#[test]
fn selinux_rules_keep_their_meaning_or_are_refused() {
    let port = |more: &str| {
        let (st, codes, recipe) = one_task(&format!(
            "      seport: {{ setype: http_port_t, {} }}\n",
            more
        ));
        (st, codes, recipe.matches("type: selinux_port").count())
    };
    for (more, n) in [
        ("proto: tcp, ports: 8888", 1),
        ("proto: udp, ports: \"8888\"", 1),
        ("proto: tcp, ports: '10000-10100,10112'", 2),
        ("proto: tcp, ports: [10000-10100, 10112]", 2),
    ] {
        let want = vec!["selinux_port_of_policy_refused"];
        assert_eq!(port(more), (Status::Partial, want, n), "{}", more);
    }
    let gone = "proto: tcp, ports: 8888, state: absent, local: true";
    assert_eq!(port(gone).1, ["selinux_port_absent_any_type"]);
    for (more, code) in [
        ("proto: tcp, ports: 0", "unsupported_value"),
        ("proto: tcp, ports: 65536", "unsupported_value"),
        ("proto: tcp, ports: 20-10", "unsupported_value"),
        ("proto: tcp, ports: [http]", "unsupported_value"),
        ("proto: tcp, ports: []", "unsupported_value"),
        ("proto: tcp, ports: [1, 1]", "duplicate_target"),
        ("proto: sctp, ports: 8888", "unsupported_value"),
        ("ports: 8888", "missing_argument"),
        ("proto: tcp", "missing_argument"),
        ("proto: tcp, ports: 8888, local: true", "unsupported_value"),
        (
            "proto: tcp, ports: 8888, reload: false",
            "unsupported_value",
        ),
    ] {
        let (st, codes, n) = port(more);
        assert_eq!((st, n), (Status::Unconverted, 0), "{}", more);
        assert!(codes.contains(&code), "{}: {:?}", more, codes);
    }
    let rule = |more: &str| {
        let (st, codes, recipe) = one_task(&format!("      sefcontext: {{ {} }}\n", more));
        assert_eq!(
            recipe.contains("type: selinux_fcontext"),
            st != Status::Unconverted
        );
        (st, codes)
    };
    assert_eq!(
        rule("target: /srv/a, setype: a_t"),
        (Status::Partial, vec!["selinux_target_of_policy_refused"])
    );
    assert_eq!(
        rule("target: /srv/a, setype: a_t, state: absent"),
        (Status::Converted, vec![])
    );
    for (more, code) in [
        ("setype: a_t", "missing_argument"),
        ("target: /srv/a", "missing_argument"),
        (
            "target: /srv/a, path: /srv/b, setype: a_t",
            "unsupported_argument",
        ),
        ("target: /srv/a, setype: a_t, ftype: x", "unsupported_value"),
        (
            "target: /srv/a, setype: a_t, seuser: system_u",
            "selinux_type_only",
        ),
        (
            "target: /srv/a, setype: a_t, reload: false",
            "unsupported_value",
        ),
        ("target: /srv/a, equal: /srv/b", "selinux_equivalence"),
        // What the resource itself refuses.
        ("target: '/(.*)?', setype: a_t", "sinter_validation_failed"),
        ("target: srv/a, setype: a_t", "sinter_validation_failed"),
    ] {
        let (st, codes) = rule(more);
        assert_eq!(st, Status::Unconverted, "{}", more);
        assert!(codes.contains(&code), "{}: {:?}", more, codes);
    }
}

#[test]
fn a_download_needs_https_and_the_digest_in_the_task() {
    let sha = "0123456789abcdef".repeat(4);
    let get = |more: &str| {
        let c = convert_bytes(
            format!("- hosts: all\n  tasks:\n    - get_url: {{ {} }}\n", more).as_bytes(),
        )
        .unwrap();
        assert!(
            !c.recipe.contains("CANARY") && !c.report.contains("CANARY"),
            "{}",
            more
        );
        let codes: Vec<_> = c.items[0].reasons.iter().map(|r| r.code).collect();
        (c.items[0].status, codes)
    };
    let url = "url: https://dl.example.com/a";
    let sum = format!("checksum: 'sha256:{}'", sha);
    for more in [
        "mode: '0644'",
        "force: true",
        "use_proxy: false",
        "validate_certs: true",
        "timeout: 60",
    ] {
        let t = format!("{}, dest: /etc/a, {}, {}", url, sum, more);
        assert_eq!(get(&t), (Status::Converted, vec![]), "{}", more);
    }
    let t = format!("{}, dest: /etc/a, {}, backup: true", url, sum);
    assert_eq!(get(&t), (Status::Partial, vec!["backup_not_converted"]));
    let t = format!("{}, dest: /opt/a, {}", url, sum);
    assert_eq!(get(&t), (Status::Converted, vec![]));
    for (t, code) in [
        (
            format!("{}, dest: /etc/a", url),
            "download_checksum_missing",
        ),
        (
            format!("{}, dest: /etc/a, checksum: ''", url),
            "download_checksum_missing",
        ),
        (
            format!("{}, dest: /etc/a, checksum: 'sha512:{}'", url, sha),
            "download_checksum_unsupported",
        ),
        (
            format!("{}, dest: /etc/a, checksum: 'sha256:{}'", url, &sha[1..]),
            "download_checksum_unsupported",
        ),
        (
            format!("{}, dest: /etc/a, checksum: '{}'", url, sha),
            "download_checksum_unsupported",
        ),
        (
            format!("url: http://dl.example.com/a, dest: /etc/a, {}", sum),
            "download_url_refused",
        ),
        (
            format!("url: ftp://dl.example.com/a, dest: /etc/a, {}", sum),
            "download_url_refused",
        ),
        (
            format!(
                "url: 'https://u:CANARY@dl.example.com/a', dest: /etc/a, {}",
                sum
            ),
            "download_url_refused",
        ),
        (
            format!(
                "url: 'https://dl.example.com/a?t=CANARY', dest: /etc/a, {}",
                sum
            ),
            "download_url_refused",
        ),
        (
            format!("{}, dest: /etc/a, {}, headers: {{ X: CANARY }}", url, sum),
            "download_request_option",
        ),
        (
            format!("{}, dest: /etc/a, {}, password: CANARY", url, sum),
            "download_request_option",
        ),
        (
            format!("{}, dest: /etc/a, {}, validate_certs: false", url, sum),
            "download_certificate_unchecked",
        ),
        (
            format!("{}, dest: /etc/, {}", url, sum),
            "dest_is_directory",
        ),
        (
            format!("{}, dest: /etc/apt/sources.list, {}", url, sum),
            "download_package_trust",
        ),
        (
            format!("{}, dest: /etc/a, {}, tmp_dest: /var/tmp", url, sum),
            "unsupported_argument",
        ),
    ] {
        assert_eq!(get(&t), (Status::Unconverted, vec![code]), "{}", t);
    }
}

#[test]
fn unpacking_is_never_converted_and_says_what_to_write() {
    for (args, want) in [
        (
            "src: /opt/a.tar.gz, dest: /opt, remote_src: true",
            "Write a directory resource",
        ),
        ("src: a.tgz, dest: /opt", "copies the archive to the host"),
        (
            "src: \"https://dl.example.com/a.txz\", dest: /opt, remote_src: true",
            "with url and sha256",
        ),
        (
            "src: /opt/a.zip, dest: /opt, copy: false",
            "is none of them",
        ),
    ] {
        let (st, why, _, recipe) = play_task("", &format!("      unarchive: {{ {} }}\n", args));
        assert_eq!(st, Status::Unconverted, "{}", args);
        assert!(
            why[0].starts_with("unarchive_not_equal") && why[0].contains(want),
            "{:?}",
            why
        );
        assert!(recipe.contains("resources: []"));
    }
}
