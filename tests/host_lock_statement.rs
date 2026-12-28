//! What the lock on the managed host excludes and what not is said in the
//! help, the documentation and the Skill in the same words, and nothing a user
//! reads promises more (DESIGN §73.2a).

use sinter::applylock::LIMITS;
use std::path::{Path, PathBuf};
use std::process::Command;

const JA: &str = "ホストロックは完全な排他ではありません。
- root の実行どうしは排他します。同じ一般アカウントの実行どうしも排他します。
- root の実行中に一般アカウントが後から始めた実行は、原則として拒否します。
- 一般アカウントの実行中に始まる root の実行は、排他しません。
- 異なる一般アカウントの実行どうしは、排他しません。
- ロックは v1.25.0 で追加しました。それより前の Sinter は、どちらの向きでも検出できません。
- ほかのツールと手作業は排他しません。";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The text without emphasis, line breaks and spaces.
fn plain(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '*')
        .collect()
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn help_documentation_and_skill_say_the_same() {
    for (file, text) in [
        ("docs-site/src/content/docs/en/reference/cli.md", LIMITS),
        ("skills/builtin/sinter-safe-apply/SKILL.md", LIMITS),
        ("docs-site/src/content/docs/ja/reference/cli.md", JA),
        ("skills/builtin/sinter-safe-apply/references/ja.md", JA),
    ] {
        let all = plain(&read(&root().join(file)));
        assert!(all.contains(&plain(text)), "{file} says something else");
    }
    for args in [&["apply", "--help"][..], &["backup", "restore", "--help"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .output()
            .unwrap();
        let help = String::from_utf8(o.stdout).unwrap();
        assert!(plain(&help).contains(&plain(LIMITS)), "{args:?}: {help}");
    }
}

#[test]
fn shorter_texts_name_what_is_not_excluded() {
    let en = [
        "not complete mutual exclusion",
        "different ordinary accounts",
        "other tools",
        "manual work",
    ];
    let ja = [
        "完全な排他ではありません",
        "異なる一般アカウント",
        "ほかのツール",
        "手作業",
    ];
    for (file, words) in [
        ("README.md", en),
        (
            "docs-site/src/content/docs/en/compatibility/platforms.md",
            en,
        ),
        ("CHANGELOG.md", en),
        ("DESIGN.md", en),
        ("README.ja.md", ja),
        (
            "docs-site/src/content/docs/ja/compatibility/platforms.md",
            ja,
        ),
    ] {
        let all = plain(&read(&root().join(file)));
        for w in words {
            assert!(all.contains(&plain(w)), "{file} does not say {w:?}");
        }
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p
            .extension()
            .is_some_and(|x| ["md", "mdx", "json", "ts"].iter().any(|y| x == *y))
        {
            out.push(p);
        }
    }
}

#[test]
fn nothing_promises_more() {
    let mut all = vec![
        root().join("README.md"),
        root().join("README.ja.md"),
        root().join("CHANGELOG.md"),
    ];
    files(&root().join("docs-site/src"), &mut all);
    files(&root().join("skills/builtin"), &mut all);
    assert!(all.len() > 100);
    for p in all {
        let text = plain(&read(&p)).to_lowercase();
        for w in [
            "one apply per host at a time",
            "one apply at a time on a host",
            "two of them cannot change it at the same time",
            "1 台のホストへの apply は 1 つずつ",
            "1 台のホストで同時に動く apply は 1 つ",
        ] {
            assert!(!text.contains(&plain(w)), "{} says {w:?}", p.display());
        }
    }
}
