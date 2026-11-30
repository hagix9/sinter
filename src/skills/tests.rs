use super::registry::{ImportOptions, Registry};
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Synthetic credential-shaped strings, assembled at run time so that the
/// source file itself contains no token-shaped literal.
fn fake_akid() -> String {
    format!("{}{}", "AK", "IA1234567890ABCDEF")
}
fn fake_gh() -> String {
    format!("{}_{}", "ghp", "abcdefghijklmnopqrstuvwxyz0123456789")
}
fn fake_pk_header() -> String {
    format!("-----BEGIN OPENSSH {} KEY-----", "PRIVATE")
}

fn raw(rel: &str, body: &str) -> RawFile {
    RawFile {
        rel: rel.to_string(),
        bytes: body.as_bytes().to_vec(),
        executable: false,
    }
}

fn skill_md(name: &str) -> String {
    format!("---\nname: {name}\ndescription: Test skill {name}.\nlicense: MIT\n---\n# {name}\n\nBody.\n")
}

#[test]
fn names_and_namespaces() {
    assert!(valid_skill_name("sinter-recipe"));
    for bad in ["", "-a", "a-", "a--b", "A", "a_b", &"a".repeat(65)] {
        assert!(!valid_skill_name(bad), "{bad}");
    }
    assert!(valid_namespace("ext.aws"));
    assert!(valid_namespace("site"));
    for bad in ["", ".a", "a.", "a..b", "A", "a/b", "-a", "a-.b"] {
        assert!(!valid_namespace(bad), "{bad}");
    }
}

#[test]
fn relative_paths() {
    assert!(validate_rel_path("references/ja.md").is_ok());
    for bad in [
        "",
        "/etc/passwd",
        "a/../b",
        "./a",
        "a//b",
        "a/",
        "a\\b",
        "r\u{e9}f.md",
        "a\u{200b}b",
        "a\nb",
        "1/2/3/4/5/6/7/8/9",
    ] {
        assert!(validate_rel_path(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn frontmatter_rules() {
    let ok = parse_frontmatter(skill_md("x-y").as_bytes(), "x-y").unwrap();
    assert_eq!(ok["name"], "x-y");
    assert_eq!(ok["license"], "MIT");
    assert!(parse_frontmatter(skill_md("x-y").as_bytes(), "other").is_err());
    assert!(parse_frontmatter(b"# no frontmatter\n", "x").is_err());
    assert!(parse_frontmatter(b"---\nname: x\n", "x").is_err());
    assert!(
        parse_frontmatter(b"---\nname: x\n---\n", "x").is_err(),
        "description required"
    );
    let long = format!("---\nname: x\ndescription: {}\n---\n", "d".repeat(1025));
    assert!(parse_frontmatter(long.as_bytes(), "x").is_err());
    // Unknown keys are kept verbatim (e.g. AWS Agent Toolkit's `version`).
    let extra = parse_frontmatter(
        b"---\nname: x\ndescription: d\nversion: 1\nmetadata:\n  k: v\n---\n",
        "x",
    )
    .unwrap();
    assert_eq!(extra["version"], 1);
    assert_eq!(extra["metadata"]["k"], "v");
}

#[test]
fn screening() {
    use screen::{credential_class, screen_file};
    assert!(
        credential_class("key AKIAIOSFODNN7EXAMPLE in docs").is_none(),
        "documentation example allowed"
    );
    assert!(credential_class(&format!("id={}", fake_akid())).is_some());
    assert!(credential_class(&format!("token {}", fake_gh())).is_some());
    assert!(credential_class(&fake_pk_header()).is_some());
    assert!(
        credential_class("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzzzzz")
            .is_some()
    );
    assert!(
        credential_class("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
            .is_none()
    );
    assert!(credential_class("key type sk-ssh-ed25519@openssh.com").is_none());
    assert!(credential_class("plain text with AKIA prefix only").is_none());
    assert!(screen_file("a.md", "fine\ttext\r\n".as_bytes()).is_ok());
    assert!(screen_file("a.md", "bidi \u{202e} trick".as_bytes()).is_err());
    assert!(screen_file("a.md", "zero\u{200b}width".as_bytes()).is_err());
    assert!(screen_file("a.md", b"bell \x07").is_err());
    assert!(
        screen_file("a.bin", &[0xff, 0xfe, 0x00, 0x01]).is_err(),
        "undecodable binary refused"
    );
    assert!(screen_file("a.png", b"\x89PNG\r\n\x1a\n\x00\x00binary").is_ok());
    // An error names file, line and class, never the value.
    let e = screen_file("x.md", format!("line1\nid={}\n", fake_akid()).as_bytes())
        .unwrap_err()
        .0;
    assert!(e.contains("x.md:2") && !e.contains(&fake_akid()), "{e}");
}

#[test]
fn grouping_and_nesting() {
    let files = vec![
        raw("LICENSE", "MIT"),
        raw("a/SKILL.md", &skill_md("a")),
        raw("a/references/r.md", "r"),
        raw("a/b/SKILL.md", &skill_md("b")),
        raw("a/b/x.md", "x"),
    ];
    let (g, rest) = group_skills(files);
    assert_eq!(rest.len(), 1);
    assert_eq!(
        g["a"].iter().map(|f| f.rel.as_str()).collect::<Vec<_>>(),
        ["SKILL.md", "references/r.md"]
    );
    assert_eq!(
        g["a/b"].iter().map(|f| f.rel.as_str()).collect::<Vec<_>>(),
        ["SKILL.md", "x.md"]
    );
}

#[test]
fn build_limits_and_scripts() {
    let mut files = vec![
        raw("SKILL.md", &skill_md("s")),
        raw("scripts/run.py", "print(1)"),
    ];
    files.push(RawFile {
        rel: "bin/tool".into(),
        bytes: b"#!/bin/sh\n".to_vec(),
        executable: true,
    });
    let s = build_skill(
        "ext.t",
        "s",
        files.clone(),
        Scope::Local,
        "o",
        ScriptsPolicy::Withhold,
        1024,
    )
    .unwrap();
    assert_eq!(
        s.files.iter().map(|f| f.rel.as_str()).collect::<Vec<_>>(),
        ["SKILL.md"]
    );
    assert_eq!(s.withheld, ["bin/tool", "scripts/run.py"]);
    let p = build_skill(
        "ext.t",
        "s",
        files,
        Scope::Local,
        "o",
        ScriptsPolicy::PublishAsText,
        1024,
    )
    .unwrap();
    assert_eq!(p.files.len(), 3);
    let big = vec![
        raw("SKILL.md", &skill_md("s")),
        raw("big.md", &"x".repeat(2000)),
    ];
    assert!(build_skill(
        "ext.t",
        "s",
        big,
        Scope::Local,
        "o",
        ScriptsPolicy::Withhold,
        1024
    )
    .is_err());
    let many: Vec<RawFile> = std::iter::once(raw("SKILL.md", &skill_md("s")))
        .chain((0..MAX_FILES_PER_SKILL).map(|i| raw(&format!("f{i}.md"), "x")))
        .collect();
    assert!(build_skill(
        "ext.t",
        "s",
        many,
        Scope::Local,
        "o",
        ScriptsPolicy::Withhold,
        1024
    )
    .is_err());
    assert!(
        build_skill(
            "ext.t",
            "s",
            vec![raw("x.md", "x")],
            Scope::Local,
            "o",
            ScriptsPolicy::Withhold,
            1024
        )
        .is_err(),
        "SKILL.md required"
    );
}

#[test]
fn catalog_lookup_and_directories() {
    let s = build_skill(
        "site",
        "s",
        vec![
            raw("SKILL.md", &skill_md("s")),
            raw("references/a.md", "A"),
            raw("references/deep/b.md", "B"),
        ],
        Scope::Local,
        "o",
        ScriptsPolicy::Withhold,
        1024,
    )
    .unwrap();
    let cat = Catalog::new(vec![s]).unwrap();
    assert!(cat.get("skill://site/s/SKILL.md").is_some());
    assert!(
        cat.get("skill://site/s/references/a.md").is_none(),
        "get takes only SKILL.md URIs"
    );
    assert_eq!(
        cat.read("skill://site/s/references/a.md").unwrap().bytes,
        b"A"
    );
    assert!(cat.read("skill://site/s/../s/SKILL.md").is_none());
    assert!(cat.read("skill://site/other/SKILL.md").is_none());
    let root = cat.read_dir("skill://site/s").unwrap();
    assert_eq!(
        root.iter()
            .map(|e| (e.name.as_str(), e.is_dir))
            .collect::<Vec<_>>(),
        [("SKILL.md", false), ("references", true)]
    );
    let refs = cat.read_dir("skill://site/s/references").unwrap();
    assert_eq!(
        refs.iter()
            .map(|e| (e.name.as_str(), e.is_dir))
            .collect::<Vec<_>>(),
        [("a.md", false), ("deep", true)]
    );
    assert!(
        cat.read_dir("skill://site/s/").is_none(),
        "trailing slash refused"
    );
    assert!(cat.read_dir("skill://site/s/nope").is_none());
    let entry = cat.get("skill://site/s/SKILL.md").unwrap().entry();
    let first = &entry["resources"][0];
    assert_eq!(first["uri"], "skill://site/s/SKILL.md");
    assert_eq!(
        first["digest"],
        format!("sha256:{}", sha256_hex(skill_md("s").as_bytes()))
    );
    assert_eq!(first["size"], skill_md("s").len());
    let dup = build_skill(
        "site",
        "s",
        vec![raw("SKILL.md", &skill_md("s"))],
        Scope::Local,
        "o",
        ScriptsPolicy::Withhold,
        1024,
    )
    .unwrap();
    assert!(Catalog::new(vec![dup.clone(), dup]).is_err());
}

#[test]
fn scope_visibility() {
    assert!(Scope::Tunnel.visible_to(Scope::Tunnel));
    assert!(Scope::Tunnel.visible_to(Scope::Local));
    assert!(Scope::Local.visible_to(Scope::Local));
    assert!(!Scope::Local.visible_to(Scope::Tunnel));
    assert!(!Scope::None.visible_to(Scope::Local));
}

#[test]
fn base64_vectors() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
}

#[test]
fn builtin_skills_are_valid() {
    let skills = builtin_skills().expect("built-in skills validate");
    let names: Vec<&str> = skills.iter().map(|s| s.name.as_str()).collect();
    for expected in [
        "sinter-overview",
        "sinter-recipe",
        "sinter-bundle",
        "sinter-resource-reference",
        "sinter-plan",
        "sinter-safe-apply",
        "sinter-audit",
        "sinter-backup-restore",
        "sinter-troubleshooting",
        "sinter-security",
        "sinter-plugin-development",
        "sinter-aws",
        "sinter-aws-emulator",
    ] {
        assert!(
            names.contains(&expected),
            "missing built-in skill {expected}"
        );
    }
    for s in &skills {
        assert_eq!(s.namespace, BUILTIN_NAMESPACE);
        assert!(s.withheld.is_empty(), "{} has script-like files", s.name);
        assert!(
            s.file("references/ja.md").is_some(),
            "{} has no Japanese reference",
            s.name
        );
    }
}

// ---------------------------------------------------------------------------
// Registry

fn write(p: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn source_tree(dir: &Path) {
    write(&dir.join("LICENSE"), "MIT License\n");
    write(&dir.join("one/SKILL.md"), &skill_md("one"));
    write(&dir.join("one/references/r.md"), "ref\n");
    write(&dir.join("two/SKILL.md"), &skill_md("two"));
    write(&dir.join("two/scripts/x.py"), "print('never run')\n");
}

fn registry() -> (tempfile::TempDir, Registry) {
    let t = tempfile::tempdir().unwrap();
    let r = Registry::open(&t.path().join("reg")).unwrap();
    (t, r)
}

#[test]
fn registry_import_enable_scope_serve() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    let n = reg
        .add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    assert!(!n.enabled);
    assert_eq!(n.scope, "none");
    assert_eq!(n.license_files, ["LICENSE"]);
    assert!(
        reg.served(Scope::Local).unwrap().is_empty(),
        "disabled namespaces are not served"
    );
    reg.set_enabled("site", true).unwrap();
    assert!(
        reg.served(Scope::Local).unwrap().is_empty(),
        "scope none is not served"
    );
    reg.set_scope("site", Scope::Local).unwrap();
    let served = reg.served(Scope::Local).unwrap();
    assert_eq!(served.len(), 2);
    assert!(
        reg.served(Scope::Tunnel).unwrap().is_empty(),
        "local scope is not served to the tunnel"
    );
    let two = served.iter().find(|s| s.name == "two").unwrap();
    assert_eq!(two.withheld, ["scripts/x.py"]);
    assert!(two.file("scripts/x.py").is_none());
    // The source can change afterwards: the snapshot is a copy.
    write(&src.join("one/references/r.md"), "changed\n");
    let one = reg
        .served(Scope::Local)
        .unwrap()
        .into_iter()
        .find(|s| s.name == "one")
        .unwrap();
    assert_eq!(one.file("references/r.md").unwrap().bytes, b"ref\n");
    assert!(
        reg.add_dir("site", &src, &ImportOptions::default())
            .is_err(),
        "duplicate namespace"
    );
    assert!(
        reg.add_dir("sinter", &src, &ImportOptions::default())
            .is_err(),
        "reserved namespace"
    );
    // Ledger is hash-chained.
    let ledger = std::fs::read_to_string(reg.root().join("skills-ledger.jsonl")).unwrap();
    let lines: Vec<&str> = ledger.lines().collect();
    assert!(lines.len() >= 3);
    for w in lines.windows(2) {
        let next: serde_json::Value = serde_json::from_str(w[1]).unwrap();
        assert_eq!(next["prev"], sha256_hex(w[0].as_bytes()));
    }
    reg.remove("site").unwrap();
    assert!(reg.namespaces().unwrap().is_empty());
}

#[test]
fn registry_refuses_links_specials_secrets_and_missing_license() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    std::os::unix::fs::symlink("/etc/hosts", src.join("one/references/link.md")).unwrap();
    assert!(reg
        .add_dir("a", &src, &ImportOptions::default())
        .unwrap_err()
        .0
        .contains("symbolic link"));
    std::fs::remove_file(src.join("one/references/link.md")).unwrap();

    std::fs::hard_link(
        src.join("one/references/r.md"),
        src.join("one/references/hard.md"),
    )
    .unwrap();
    assert!(reg
        .add_dir("a", &src, &ImportOptions::default())
        .unwrap_err()
        .0
        .contains("hard link"));
    std::fs::remove_file(src.join("one/references/hard.md")).unwrap();

    write(
        &src.join("one/references/leak.md"),
        &format!("token {}\n", fake_gh()),
    );
    let e = reg
        .add_dir("a", &src, &ImportOptions::default())
        .unwrap_err()
        .0;
    assert!(
        e.contains("possible credential") && !e.contains(&fake_gh()),
        "{e}"
    );
    std::fs::remove_file(src.join("one/references/leak.md")).unwrap();

    std::fs::remove_file(src.join("LICENSE")).unwrap();
    // Skills declare `license` in frontmatter, so this is still accepted…
    assert!(reg.add_dir("ok", &src, &ImportOptions::default()).is_ok());
    // …but not when a skill lacks it.
    write(
        &src.join("one/SKILL.md"),
        "---\nname: one\ndescription: d\n---\n",
    );
    assert!(reg
        .add_dir("b", &src, &ImportOptions::default())
        .unwrap_err()
        .0
        .contains("license"));
    let opts = ImportOptions {
        license_exception: Some(("internal docs".into(), "2027-01-31".into())),
        ..Default::default()
    };
    assert!(reg.add_dir("b", &src, &opts).is_ok());
    assert!(reg.namespaces().unwrap().iter().all(|n| !n.enabled));
}

#[test]
fn registry_detects_tampering_and_refuses_enable() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    let n = reg
        .add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    let f = reg
        .root()
        .join("snapshots/site")
        .join(&n.snapshot)
        .join("files/one/references/r.md");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&f, "tampered\n").unwrap();
    assert!(reg
        .set_enabled("site", true)
        .unwrap_err()
        .0
        .contains("does not match its manifest"));
    assert!(reg.verify().is_err());
}

#[test]
fn registry_root_must_be_private() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("reg");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    // open() resets the mode it creates; an existing world-writable root is
    // corrected to 0700 before use.
    let r = Registry::open(&root).unwrap();
    let mode = std::fs::metadata(r.root()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

// ---------------------------------------------------------------------------
// Git fetch (local file:// repository; the https-only rule is tested
// separately and the test hook is compiled only for tests).

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new(git::GIT)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn git_url_and_revision_rules() {
    assert!(git::validate_url("https://github.com/aws/agent-toolkit-for-aws").is_ok());
    for bad in [
        "http://example.com/r",
        "ssh://example.com/r",
        "git://example.com/r",
        "file:///tmp/r",
        "https://user@example.com/r",
        "https://example.com",
        "ext::sh -c x",
        "https://example.com/r x",
    ] {
        assert!(git::validate_url(bad).is_err(), "{bad}");
    }
    assert!(git::validate_commit(&"a".repeat(40)).is_ok());
    for bad in [
        "main",
        "v1.0",
        &"a".repeat(39),
        &"A".repeat(40),
        &"g".repeat(40),
    ] {
        assert!(git::validate_commit(bad).is_err(), "{bad}");
    }
}

#[test]
fn git_ls_tree_parsing() {
    let out = b"100644 blob 0123456789abcdef0123456789abcdef01234567      12\tskills/a/SKILL.md\x00120000 blob 89abcdef0123456789abcdef0123456789abcdef       9\tskills/a/link\0";
    let e = git::parse_ls_tree(out).unwrap();
    assert_eq!(e.len(), 2);
    assert_eq!(e[0].size, Some(12));
    assert_eq!(e[1].mode, "120000");
}

#[test]
fn git_fetch_exact_commit_without_checkout() {
    if !Path::new(git::GIT).is_file() {
        eprintln!("skipping: {} not present", git::GIT);
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let work = t.path().join("work");
    std::fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q"]);
    write(&work.join("skills/LICENSE"), "MIT\n");
    write(&work.join("NOTICE"), "root notice\n");
    write(&work.join("skills/a/SKILL.md"), &skill_md("a"));
    write(&work.join("skills/a/scripts/s.py"), "print(1)\n");
    write(&work.join("other/ignored.md"), "x\n");
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "one"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    let url = format!("file://{}", work.display().to_string().replace(' ', "%20"));
    let limits = git::FetchLimits::default();
    let f = git::fetch_allow_file(&url, &sha, "skills", &t.path().join("q1"), &limits).unwrap();
    let rels: Vec<&str> = f.files.iter().map(|x| x.rel.as_str()).collect();
    assert_eq!(
        rels,
        ["LICENSE", "_source/NOTICE", "a/SKILL.md", "a/scripts/s.py"]
    );
    assert_eq!(f.commit, sha);
    assert!(
        !t.path().join("q1/repo.git/index").exists(),
        "no working tree or index"
    );

    // A symbolic link in the tree is refused.
    std::os::unix::fs::symlink("../LICENSE", work.join("skills/a/link")).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "link"]);
    let sha2 = git(&work, &["rev-parse", "HEAD"]);
    let e =
        git::fetch_allow_file(&url, &sha2, "skills", &t.path().join("q2"), &limits).unwrap_err();
    assert!(e.0.contains("symbolic link"), "{e}");

    // Per-file limit is checked from the tree before reading blobs.
    let small = git::FetchLimits {
        per_file_bytes: 4,
        ..limits
    };
    assert!(
        git::fetch_allow_file(&url, &sha, "skills", &t.path().join("q3"), &small)
            .unwrap_err()
            .0
            .contains("exceeds")
    );

    // Unknown commit fails.
    assert!(git::fetch_allow_file(
        &url,
        &"0".repeat(40),
        "skills",
        &t.path().join("q4"),
        &limits
    )
    .is_err());
}
