//! v1.20.0 S3 (DESIGN §6): `depends_on` may name a loop; it then depends on
//! every instance. Production loader and engine on the scripted target.
#![cfg(unix)]

mod common;

use common::*;
use sinter::engine::{Mode, RunReport};
use sinter::executor::FakeTarget;
use sinter::model::{load_model, Model};
use sinter::result::{Disposition, Execution};

fn load(body: &str) -> Result<Model, String> {
    let dir = trusted_root("ld-load");
    load_model(&write_recipe(&dir, "r.yaml", body)).map_err(|e| {
        assert_eq!(e.kind.exit_code(), 2, "{}", e.message);
        e.message
    })
}

fn ok(body: &str) -> Model {
    load(body).unwrap_or_else(|e| panic!("refused: {e}\n{body}"))
}

fn refused(body: &str) -> String {
    match load(body) {
        Ok(_) => panic!("accepted:\n{body}"),
        Err(e) => e,
    }
}

fn deps(m: &Model, id: &str) -> Vec<String> {
    let r = m.resources.iter().find(|r| r.id == id);
    r.unwrap_or_else(|| panic!("no {id}")).depends_on.clone()
}

fn allowed(m: &Model, id: &str) -> Vec<String> {
    let r = m.resources.iter().find(|r| r.id == id).unwrap();
    r.allow_skipped.iter().cloned().collect()
}

/// One directory resource.
fn d(id: &str, extra: &str) -> String {
    let path = if extra.contains("loop:") {
        format!("/etc/app/{id}-{{{{ item }}}}")
    } else {
        format!("/etc/app/{id}")
    };
    format!("  - id: {id}\n    type: directory\n    with: {{ path: \"{path}\" }}\n{extra}")
}

fn doc(parts: &[String]) -> String {
    format!("version: 1\nresources:\n{}", parts.concat())
}

fn host() -> FakeTarget {
    FakeTarget::rocky9()
        .with_fake_fs()
        .as_root()
        .with_fs_dir("/etc")
        .with_fs_dir("/etc/app")
}

fn run(body: &str, mode: Mode) -> RunReport {
    let dir = trusted_root("ld-run");
    run_recipe_fake(&write_recipe(&dir, "r.yaml", body), mode, false, host())
}

#[test]
fn a_loop_id_stands_for_every_instance_in_item_order() {
    let m = ok(&doc(&[
        d("after", "    depends_on: [dirs, one]\n"),
        d("dirs", "    loop: [a, b, c]\n"),
        d("one", ""),
        d("each", "    depends_on: [dirs]\n    loop: [x, y]\n"),
    ]));
    assert_eq!(deps(&m, "after"), ["dirs[0]", "dirs[1]", "dirs[2]", "one"]);
    for id in ["each[0]", "each[1]"] {
        assert_eq!(deps(&m, id), ["dirs[0]", "dirs[1]", "dirs[2]"]);
    }
    assert!(m.warnings.is_empty(), "{:?}", m.warnings);
    // `after` is written first and still runs last.
    let r = run(
        &doc(&[
            d("after", "    depends_on: [dirs]\n"),
            d("dirs", "    loop: [a, b]\n"),
        ]),
        Mode::Apply,
    );
    let ids: Vec<&str> = r.resources.iter().map(|x| x.id.as_str()).collect();
    assert_eq!(ids, ["dirs[0]", "dirs[1]", "after"]);
    assert!(r
        .resources
        .iter()
        .all(|x| x.execution == Execution::Succeeded));
}

#[test]
fn instances_and_loop_ids_mix_without_duplicates() {
    let m = ok(&doc(&[
        d("dirs", "    loop: [a, b, c]\n"),
        d("x", "    depends_on: [\"dirs[1]\", dirs, dirs]\n"),
        d("y", "    depends_on: [dirs, \"dirs[1]\"]\n"),
        // No loop id: exactly as written, duplicates too, as before.
        d(
            "z",
            "    depends_on: [\"dirs[2]\", \"dirs[0]\", \"dirs[2]\"]\n",
        ),
    ]));
    assert_eq!(deps(&m, "x"), ["dirs[1]", "dirs[0]", "dirs[2]"]);
    assert_eq!(deps(&m, "y"), ["dirs[0]", "dirs[1]", "dirs[2]"]);
    assert_eq!(deps(&m, "z"), ["dirs[2]", "dirs[0]", "dirs[2]"]);
    let e = refused(&doc(&[
        d("dirs", "    loop: [a]\n"),
        d("x", "    depends_on: [\"dirs[1]\"]\n"),
    ]));
    assert!(e.contains("dirs[1]"), "{e}");
}

#[test]
fn a_loop_without_items_satisfies_and_is_noted() {
    let body = doc(&[
        d("none", "    loop: []\n"),
        d("x", "    depends_on: [none]\n"),
    ]);
    let m = ok(&body);
    assert!(deps(&m, "x").is_empty());
    assert_eq!(
        m.warnings,
        ["x: depends_on names the loop none, which has no items; the dependency counts as satisfied"]
    );
    let r = run(&body, Mode::Apply);
    assert_eq!(find(&r, "x").execution, Execution::Succeeded);
}

#[test]
fn self_dependencies_and_cycles_are_refused_also_through_loops_without_items() {
    for items in ["", "a", "a, b"] {
        let l = format!("    loop: [{items}]\n");
        let e = refused(&doc(&[d("l", &format!("    depends_on: [l]\n{l}"))]));
        assert!(e.contains("l: depends_on names the resource itself"), "{e}");
        let e = refused(&doc(&[
            d("a", "    depends_on: [l]\n"),
            d("l", &format!("    depends_on: [b]\n{l}")),
            d("b", "    depends_on: [a]\n"),
        ]));
        assert!(e.contains("dependency cycle detected involving"), "{e}");
    }
    let e = refused(&doc(&[
        d("x", "    depends_on: [l]\n"),
        d("l", "    depends_on: [\"l[0]\"]\n    loop: [a, b]\n"),
    ]));
    assert!(e.contains("l: depends_on names the resource itself"), "{e}");
    // The resource named is on the cycle, not one that only waits for it.
    let e = refused(&doc(&[
        d("waits", "    depends_on: [p]\n"),
        d("p", "    depends_on: [l]\n"),
        d("l", "    depends_on: [p]\n    loop: []\n"),
    ]));
    assert!(
        e.ends_with("involving p") || e.ends_with("involving l"),
        "{e}"
    );
}

#[test]
fn unknown_and_ambiguous_ids_are_refused() {
    let e = refused(&doc(&[d("x", "    depends_on: [nothing]\n")]));
    assert!(e.contains("nothing"), "{e}");
    let e = refused(&doc(&[
        d("l", "    loop: [a]\n"),
        d("l", ""),
        d("x", "    depends_on: [l]\n"),
    ]));
    assert!(
        e.contains("l is the id of a loop and of another resource"),
        "{e}"
    );
    // A loop has no result of its own, also when it is a dependency.
    let e = refused(&doc(&[
        d("l", "    loop: [a]\n"),
        d("x", "    depends_on: [l]\n    when: resources.l.changed\n"),
    ]));
    assert!(e.contains("resources.l names a loop"), "{e}");
    let m = ok(&doc(&[
        d("l", "    loop: [a]\n"),
        d("x", "    depends_on: [l]\n    when: \"true\"\n"),
    ]));
    assert_eq!(deps(&m, "x"), ["l[0]"]);
}

const SKIP_B: &str = "    when: item != 'b'\n    loop: [a, b]\n";

#[test]
fn a_skipped_instance_blocks_unless_the_entry_allows_it() {
    let body = |dep: &str| {
        doc(&[
            d("l", SKIP_B),
            d("x", &format!("    depends_on: [{dep}]\n")),
        ])
    };
    let r = run(&body("l"), Mode::Apply);
    assert_eq!(
        find(&r, "l[1]").disposition,
        Disposition::SkippedByCondition
    );
    let x = find(&r, "x");
    assert_ne!(x.execution, Execution::Succeeded);
    assert!(
        x.reason.as_deref().unwrap_or("").contains("l[1]"),
        "{:?}",
        x.reason
    );
    let allow = body("{ id: l, allow_skipped: true }");
    assert_eq!(allowed(&ok(&allow), "x"), ["l[0]", "l[1]"]);
    let r = run(&allow, Mode::Apply);
    assert_eq!(find(&r, "x").execution, Execution::Succeeded);
    // Neither form weakens the other, in either order.
    for dep in [
        "{ id: l, allow_skipped: true }, \"l[1]\"",
        "\"l[1]\", { id: l, allow_skipped: true }",
        "l, { id: \"l[1]\", allow_skipped: true }",
    ] {
        let e = refused(&body(dep));
        assert!(
            e.contains("l[1] is listed on its own and through its loop"),
            "{e}"
        );
    }
    // Said twice the same way is not a contradiction.
    let m = ok(&body(
        "{ id: l, allow_skipped: true }, { id: \"l[1]\", allow_skipped: true }",
    ));
    assert_eq!(allowed(&m, "x"), ["l[0]", "l[1]"]);
}

#[test]
fn a_failed_instance_blocks_with_and_without_allow_skipped() {
    // The parent of `l[1]` does not exist: it fails.
    for dep in ["l", "{ id: l, allow_skipped: true }"] {
        let body = doc(&[
            "  - id: l\n    type: file\n    with: { path: \"{{ item }}\", content: x }\n    loop: [/etc/app/a, /nowhere/b]\n".to_string(),
            d("x", &format!("    depends_on: [{dep}]\n")),
        ]);
        let r = run(&body, Mode::Apply);
        assert_eq!(find(&r, "l[1]").execution, Execution::Failed);
        let x = find(&r, "x");
        assert_ne!(x.execution, Execution::Succeeded, "{dep}");
    }
}

/// `n` resources that each depend on a loop of `m` items.
fn product(n: usize, m: usize, extra: &str) -> String {
    let list = |n: usize| (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    format!(
        "version: 1\nresources:\n  - id: l\n    type: directory\n    with: {{ path: \"/etc/l{{{{ item }}}}\" }}\n    loop: [{}]\n  - id: x\n    type: directory\n    with: {{ path: \"/etc/x{{{{ item }}}}\" }}\n    depends_on: [l{extra}]\n    loop: [{}]\n",
        list(m),
        list(n)
    )
}

#[test]
fn the_number_of_dependencies_is_bounded_before_they_are_made() {
    assert_eq!(sinter::model::MAX_LOOP_DEPENDENCIES, 65_536);
    let edges = |m: &Model| {
        m.resources
            .iter()
            .map(|r| r.depends_on.len())
            .sum::<usize>()
    };
    // One below, exactly at.
    assert_eq!(edges(&ok(&product(5, 13_107, ""))), 65_535);
    assert_eq!(edges(&ok(&product(256, 256, ""))), 65_536);
    // One above, by one dependency on a loop of one item; counted before
    // duplicates are removed, so naming a loop twice counts twice.
    let one = format!(
        "{}  - id: s\n    type: directory\n    with: {{ path: \"/etc/s{{{{ item }}}}\" }}\n    loop: [a]\n  - id: t\n    type: directory\n    with: {{ path: /etc/t }}\n    depends_on: [s]\n",
        product(256, 256, "")
    );
    for body in [one, product(257, 256, ""), product(129, 256, ", l")] {
        let e = refused(&body);
        assert!(
            e.contains("loop_dependency_limit") && e.contains("65536 dependencies"),
            "{e}"
        );
    }
    assert_eq!(edges(&ok(&product(128, 256, ", l"))), 128 * 256);
    // Far above: refused from the count alone, nothing is copied.
    let t = std::time::Instant::now();
    let e = refused(&product(7_000, 7_000, ""));
    assert!(e.contains("loop_dependency_limit"), "{e}");
    assert!(t.elapsed().as_secs() < 60, "{:?}", t.elapsed());
}

#[test]
fn long_ids_are_bounded_in_bytes() {
    let id = "l".repeat(100_000);
    let body = |n: usize| {
        product(n, 16, "")
            .replace("id: l\n", &format!("id: {id}\n"))
            .replace("[l]", &format!("[{id}]"))
    };
    // 10 * 16 * 100,003 or 100,004 bytes stay below 16 MiB, 11 do not.
    ok(&body(10));
    let e = refused(&body(11));
    assert!(
        e.contains("loop_dependency_limit"),
        "{}",
        &e[e.len() - 400..]
    );
}

#[test]
fn ids_written_one_by_one_are_not_counted() {
    let ids: Vec<String> = (0..256).map(|i| format!("\"l[{i}]\"")).collect();
    let body = product(300, 256, "").replace(
        "depends_on: [l]",
        &format!("depends_on: [{}]", ids.join(",")),
    );
    let m = ok(&body);
    assert_eq!(
        m.resources
            .iter()
            .map(|r| r.depends_on.len())
            .sum::<usize>(),
        300 * 256
    );
}

#[test]
fn yaml_and_toml_give_the_same_dependencies() {
    let toml = "version = 1\n\n[[resources]]\nid = \"l\"\ntype = \"directory\"\nloop = [\"a\", \"b\"]\n[resources.with]\npath = \"/etc/{{ item }}\"\n\n[[resources]]\nid = \"x\"\ntype = \"directory\"\ndepends_on = [{ id = \"l\", allow_skipped = true }]\n[resources.with]\npath = \"/etc/x\"\n";
    let dir = trusted_root("ld-toml");
    let t =
        load_model(&write_recipe(&dir, "r.toml", toml)).unwrap_or_else(|e| panic!("{}", e.message));
    let y = ok("version: 1\nresources:\n  - id: l\n    type: directory\n    with: { path: \"/etc/{{ item }}\" }\n    loop: [a, b]\n  - id: x\n    type: directory\n    with: { path: /etc/x }\n    depends_on: [{ id: l, allow_skipped: true }]\n");
    assert_eq!(deps(&t, "x"), ["l[0]", "l[1]"]);
    assert_eq!(deps(&t, "x"), deps(&y, "x"));
    assert_eq!(allowed(&t, "x"), allowed(&y, "x"));
}
