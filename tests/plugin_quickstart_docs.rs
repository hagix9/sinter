//! v1.22.0 Phase 3-A: "Your First Plugin" is run as it is written. Every
//! command block and every file block of the English page is executed in a
//! disposable HOME with this build, in order; the Japanese page must have the
//! same blocks. Only two things are replaced: the digest and fingerprint
//! placeholders (by what the commands before them printed) and the passphrase
//! prompt of `ssh-keygen`. Blocks that run `plan`, `apply` or `audit` need a
//! disposable Linux target and are not run here.
#![cfg(unix)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn page(lang: &str, name: &str) -> String {
    let p = format!(
        "{}/docs-site/src/content/docs/{lang}/guides/{name}.md",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(p).unwrap()
}

#[derive(Debug, Clone, PartialEq)]
struct Block {
    lang: String,
    title: String,
    body: String,
}

fn blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut open: Option<Block> = None;
    for l in text.lines() {
        match (&mut open, l.strip_prefix("```")) {
            (None, Some(info)) => {
                let (lang, rest) = info.split_once(' ').unwrap_or((info, ""));
                let title = rest
                    .strip_prefix("title=\"")
                    .and_then(|t| t.strip_suffix('"'))
                    .unwrap_or("");
                open = Some(Block {
                    lang: lang.into(),
                    title: title.into(),
                    body: String::new(),
                });
            }
            (Some(_), Some("")) => out.push(open.take().unwrap()),
            (Some(b), _) => {
                b.body.push_str(l);
                b.body.push('\n');
            }
            (None, None) => {}
        }
    }
    assert!(open.is_none(), "an unclosed block");
    out
}

/// A command block without its trailing comments (translated on one page).
fn commands(b: &Block) -> String {
    b.body
        .lines()
        .map(|l| l.split("  # ").next().unwrap().trim_end().to_string() + "\n")
        .collect()
}

fn needs_a_target(b: &Block) -> bool {
    b.lang == "sh"
        && ["sinter plan", "sinter apply", "sinter audit"]
            .iter()
            .any(|c| b.body.contains(c))
}

/// The file a file block names: the last word of its title that is a path.
fn file_of(title: &str) -> &str {
    title
        .split_whitespace()
        .find(|w| w.ends_with(".toml") || w.ends_with(".yml"))
        .unwrap_or_else(|| panic!("no file in the title {title:?}"))
}

#[test]
fn both_languages_have_the_same_commands_and_files() {
    for name in ["plugin-quickstart", "api-plugins"] {
        let (en, ja) = (blocks(&page("en", name)), blocks(&page("ja", name)));
        assert!(!en.is_empty(), "{name}");
        assert_eq!(en.len(), ja.len(), "{name}");
        for (e, j) in en.iter().zip(&ja) {
            assert_eq!(e.lang, j.lang);
            assert_eq!(commands(e), commands(j));
            assert_eq!(e.title.is_empty(), j.title.is_empty());
            if !e.title.is_empty() {
                assert_eq!(file_of(&e.title), file_of(&j.title));
            }
        }
    }
}

/// A new directory whose ancestors the plugin root rule accepts, or None.
fn trusted_home() -> Option<tempfile::TempDir> {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let me = d.path().metadata().unwrap().uid();
    let real = d.path().canonicalize().unwrap();
    let bad = real.ancestors().find(|a| {
        let m = a.metadata().unwrap();
        (m.uid() != 0 && m.uid() != me) || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
    });
    if let Some(b) = bad {
        assert!(
            std::env::var_os("SINTER_TEST_REQUIRE_TRUSTED_TMPDIR").is_none(),
            "untrusted temporary directory: {}",
            b.display()
        );
        eprintln!("not trusted here; skipped");
        return None;
    }
    Some(d)
}

fn digest_after(text: &str, word: &str) -> Option<String> {
    let l = text.lines().find(|l| l.contains(word))?;
    l.split_whitespace()
        .find(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
}

#[test]
fn every_command_of_the_page_works_as_written() {
    let Some(d) = trusted_home() else { return };
    if !Path::new("/usr/bin/ssh-keygen").exists() {
        eprintln!("no /usr/bin/ssh-keygen; skipped");
        return;
    }
    let home = d.path().canonicalize().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_sinter")).parent().unwrap();
    let path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.display());
    let mut cwd = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let work = home.join("my-plugin");
    let (mut old, mut new, mut print) = (String::new(), String::new(), String::new());
    let (mut ran, mut files, mut left_out) = (0, 0, 0);
    for b in blocks(&page("en", "plugin-quickstart")) {
        if needs_a_target(&b) {
            left_out += 1;
            continue;
        }
        if !b.title.is_empty() {
            let f = work.join(file_of(&b.title));
            let before = std::fs::read_to_string(&f).unwrap();
            let after = if b.title.starts_with("Add at the end of ") {
                format!("{before}\n{}", b.body)
            } else if b.title.starts_with("Replace [permissions] in ") {
                format!(
                    "{}{}",
                    before.split("[permissions]").next().unwrap(),
                    b.body
                )
            } else {
                assert!(b.title.starts_with("Replace "), "{}", b.title);
                b.body.clone()
            };
            std::fs::write(&f, after).unwrap();
            files += 1;
            continue;
        }
        if b.lang != "sh" {
            continue;
        }
        let script = b
            .body
            .replace("NEW_CATALOG_SHA256", &new)
            .replace("CATALOG_SHA256", &old)
            .replace("SHA256:FINGERPRINT", &print)
            .replace("ssh-keygen -t ", "ssh-keygen -q -N '' -t ");
        let o = Command::new("/bin/sh")
            .args(["-euc", &format!("{script}\npwd > \"$HOME/cwd\"\n")])
            .current_dir(&cwd)
            .env_clear()
            .env("HOME", &home)
            .env("TMPDIR", &home)
            .env("PATH", &path)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let t = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.code(), Some(0), "{script}\n{t}");
        assert!(!t.contains("PRIVATE KEY"));
        cwd = std::fs::read_to_string(home.join("cwd"))
            .unwrap()
            .trim_end()
            .into();
        if script.contains("plugin describe") {
            let c = digest_after(&t, " catalog ").expect("the catalog digest");
            if old.is_empty() {
                old = c;
            } else {
                new = c;
            }
        }
        if script.contains("ssh-keygen -l") {
            print = t
                .split_whitespace()
                .find(|w| w.starts_with("SHA256:"))
                .unwrap()
                .to_string();
        }
        if script.contains("sinter plugin list") {
            assert!(t.contains("installed (mutate: create_marker)"), "{t}");
        }
        if script.contains("rename.sh hello_marker") {
            assert!(t.contains("OK: my_marker@0.1.0 passed every check"), "{t}");
        }
        ran += 1;
    }
    assert_ne!(old, new, "the second version has another catalog");
    assert_eq!((ran, files, left_out), (10, 4, 1));
    // Nothing of the plugin is left in the store.
    let store = home.join(".config/sinter/plugins/third-party/plugins");
    assert_eq!(std::fs::read_dir(store).map_or(0, |d| d.count()), 0);
}
