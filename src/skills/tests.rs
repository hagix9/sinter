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

/// Check ancestors only below `p` (the shared test volume is not under the
/// tests' control); every component is still walked with O_NOFOLLOW.
fn set_boundary(p: &Path) {
    super::registry::TEST_BOUNDARY.with(|b| *b.borrow_mut() = Some(p.to_path_buf()));
}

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
    set_boundary(t.path());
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
    set_boundary(t.path());
    let root = t.path().join("reg");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    // A root writable by others is refused, not silently corrected.
    let e = Registry::open(&root).err().expect("refused");
    assert!(e.0.contains("writable by group or others"), "{e}");
    assert_eq!(
        std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o777
    );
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

// ---------------------------------------------------------------------------
// Phase 1 audit fixes (H-1 descriptor walk and manifest binding, H-2 broader
// credential screening, M-1 duplicate names, M-2 license files, M-5 reference
// drift, M-8 URL query).

fn snapshot_dir(reg: &Registry, ns: &str) -> std::path::PathBuf {
    let n = reg.namespace(ns).unwrap();
    reg.root().join("snapshots").join(ns).join(&n.snapshot)
}

#[test]
fn h1_symlink_swapped_into_snapshot_path_is_refused() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    reg.add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    let snap = snapshot_dir(&reg, "site");
    // Replace files/one (a directory) with a symlink to an attacker copy.
    let evil = t.path().join("evil");
    std::fs::create_dir_all(evil.join("references")).unwrap();
    std::fs::write(evil.join("SKILL.md"), skill_md("one")).unwrap();
    std::fs::write(evil.join("references/r.md"), "ref\n").unwrap();
    let one = snap.join("files/one");
    std::fs::set_permissions(&one, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&one, t.path().join("moved-away")).unwrap();
    std::os::unix::fs::symlink(&evil, &one).unwrap();
    let e = reg.set_enabled("site", true).unwrap_err().0;
    assert!(
        e.contains("symbolic link") || e.contains("does not match"),
        "{e}"
    );
    assert!(reg.verify().is_err());
}

#[test]
fn h1_manifest_and_file_tampered_together_is_refused() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    reg.add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    let snap = snapshot_dir(&reg, "site");
    let f = snap.join("files/one/references/r.md");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&f, "tampered\n").unwrap();
    // Rewrite the manifest consistently with the tampered file.
    let mp = snap.join("manifest.json");
    std::fs::set_permissions(&mp, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    for e in m["files"].as_array_mut().unwrap() {
        if e["path"] == "one/references/r.md" {
            e["sha256"] = serde_json::json!(sha256_hex(b"tampered\n"));
            e["size"] = serde_json::json!(9);
        }
    }
    std::fs::write(&mp, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
    let e = reg.set_enabled("site", true).unwrap_err().0;
    assert!(e.contains("digest recorded in registry.toml"), "{e}");
}

#[test]
fn h1_registry_toml_values_are_validated_before_use() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    reg.add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    let toml_path = reg.root().join("registry.toml");
    let text = std::fs::read_to_string(&toml_path).unwrap();
    let n = reg.namespace("site").unwrap();
    for (from, to) in [
        (
            format!("snapshot = \"{}\"", n.snapshot),
            "snapshot = \"../../../elsewhere\"".to_string(),
        ),
        ("name = \"site\"".to_string(), "name = \"..\"".to_string()),
    ] {
        std::fs::write(&toml_path, text.replace(&from, &to)).unwrap();
        assert!(reg.verify().is_err(), "accepted {to}");
        if to.contains("..\"") {
            assert!(
                reg.remove("..").is_err(),
                "remove of an invalid namespace name must be refused"
            );
            assert!(reg.root().exists());
        }
    }
    std::fs::write(&toml_path, &text).unwrap();
    assert!(reg.verify().is_ok());
}

#[test]
fn h1_hard_link_in_snapshot_is_refused() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    reg.add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    let snap = snapshot_dir(&reg, "site");
    std::fs::hard_link(
        snap.join("files/one/references/r.md"),
        t.path().join("extra-link"),
    )
    .unwrap();
    let e = reg.set_enabled("site", true).unwrap_err().0;
    assert!(e.contains("hard link"), "{e}");
}

#[test]
fn h2_broader_credential_screening() {
    use screen::credential_class;
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    );
    let samples = [
        format!("token: {jwt}"),
        format!("{}-{}", "glpat", "abcdefghij0123456789"),
        format!("key = {}{}", "sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"),
        "password: Tr0ub4dor&3xyz".to_string(),
        format!(
            "https://{}/services/{}",
            "hooks.slack.com", "T00000000/B00000000/XXXXXXXX"
        ),
        format!("Authorization: Bearer {}", "abc123def456ghi789jkl"),
        format!("Cookie: theme=dark; sessionid={}", "8f3a9c2e7b1d4f60a5e9"),
        // re-audit R-1b: a random part next to a naming word
        format!("api_key: {}-{}", "key", "3f9a1c7e5b2d8f4a6c0e9b1d7f3a5c2e"),
        format!("password = {}_{}", "prod_key", "Zq81Lr0pXw2mN7vBk4Hd"),
        format!("token: {}-{}", "test", "a8F3k9Q2m7Z1x6V4c0B5"),
        format!("secret: {}-{}", "user", "0f1e2d3c4b5a69788796a5b4c3d2e1f0"),
        format!("document.cookie = 'sid={}'", "Zq81Lr0pXw2mN7vB"),
        // base64 of a fake access key id
        format!(
            "data: {}",
            base64(format!("id={}{}", "AK", "IA1234567890ABCDEF").as_bytes())
        ),
    ];
    for s in &samples {
        assert!(credential_class(s).is_some(), "missed: {}", s.len());
    }
    let clean = [
        "password: <your-password>",
        "password: ${DB_PASSWORD}",
        "api_key = os.environ.get(\"API_KEY\")",
        "\"authorization\": authorization",
        "token: example-token-value",
        "\"Resource\": f\"arn:aws:secretsmanager:{region}:{account}:secret:name-*\"",
        "session_id = resp[\"session\"][\"id\"]",
        "the secret is stored in AWS Secrets Manager",
        "an unrelated app cookie like `document.cookie = 'theme=dark'` or",
        "Cookie: theme=dark; lang=en",
    ];
    for s in clean {
        assert!(credential_class(s).is_none(), "false positive: {s}");
    }
    // Three levels of encoding are refused as unclassifiable.
    let lvl3 =
        base64(base64(base64(b"just some harmless padding text here").as_bytes()).as_bytes());
    assert_eq!(
        credential_class(&format!("blob {lvl3}")),
        Some("nested encoding")
    );
}

#[test]
fn m1_duplicate_skill_names_refused_at_import() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    write(&src.join("LICENSE"), "MIT\n");
    write(&src.join("a/foo/SKILL.md"), &skill_md("foo"));
    write(&src.join("b/foo/SKILL.md"), &skill_md("foo"));
    let e = reg
        .add_dir("site", &src, &ImportOptions::default())
        .unwrap_err()
        .0;
    assert!(e.contains("names must be unique"), "{e}");
}

#[test]
fn m2_license_files_are_served_with_each_skill() {
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    write(&src.join("NOTICE"), "notice\n");
    reg.add_dir("site", &src, &ImportOptions::default())
        .unwrap();
    reg.set_enabled("site", true).unwrap();
    reg.set_scope("site", Scope::Local).unwrap();
    for s in reg.served(Scope::Local).unwrap() {
        assert_eq!(
            s.file("_source/LICENSE").unwrap().bytes,
            b"MIT License\n",
            "{}",
            s.name
        );
        assert_eq!(s.file("_source/NOTICE").unwrap().bytes, b"notice\n");
        assert!(s.entry()["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["uri"].as_str().unwrap().ends_with("/_source/LICENSE")));
    }
}

/// The built-in resource reference is the docs data without its `"version"`
/// (V117-L26, release-hardening §2.2 option A; since v1.17.1): the binary carries no release
/// number in embedded data, so the RC (docs still name the previous release)
/// and the docs commit D (docs name the new release) both pass. Everything
/// else must be equal as JSON; the Japanese text has no version and stays
/// byte-identical.
#[test]
fn m5_builtin_resource_reference_matches_docs_data() {
    let embedded: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../skills/builtin/sinter-resource-reference/references/resources.json"
    ))
    .expect("embedded resources.json is JSON");
    let mut docs: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../docs-site/src/data/resources.json"))
            .expect("docs resources.json is JSON");
    assert!(
        embedded.get("version").is_none(),
        "the embedded resources.json must not carry a \"version\" (release-hardening §2.2 option A)"
    );
    let docs_version = docs
        .as_object_mut()
        .expect("docs resources.json is an object")
        .remove("version");
    assert!(
        matches!(docs_version, Some(serde_json::Value::String(_))),
        "docs-site/src/data/resources.json keeps its string \"version\" for WebMCP"
    );
    assert_eq!(
        embedded, docs,
        "skills/builtin resources.json drifted from docs-site/src/data/resources.json (version key aside)"
    );
    assert_eq!(
        include_bytes!(
            "../../skills/builtin/sinter-resource-reference/references/resources.ja.json"
        )
        .as_slice(),
        include_bytes!("../../docs-site/src/data/resources.ja.json").as_slice(),
    );
}

#[test]
fn m8_source_url_with_query_or_fragment_refused() {
    assert!(git::validate_url("https://github.com/a/b?access_token=x").is_err());
    assert!(git::validate_url("https://github.com/a/b#frag").is_err());
}

/// Re-audit R-1 (REAUDIT-PHASE1B §4): the generic `key: value` rule's false
/// negatives. Every value is assembled at run time.
#[test]
fn r1_reaudit_probes_are_detected() {
    use screen::credential_class;
    let pw = format!("{}{}", "Tr0ub4dor&", "3xyzQ");
    let b64 = format!("{}{}", "Zq81vR3m/X0pLw7Ty2Kc5", "aB9dE4fG6hJ8kL1mN3p+");
    let hex_akid: String = format!("{}{}", "AK", "IA1234567890ABCDEF")
        .bytes()
        .map(|c| format!("{c:02x}"))
        .collect();
    let probes = [
        format!("password: {}{}", "CorrectHorse", "BatteryStaple"),
        format!("password: {}{}", "p@ssw0rd", "Super2024"),
        format!("DB_PASSWORD={}{}", "Sup3r*", "Secret99"),
        format!("client_secret={}{}", "abc(def)", "123456"),
        format!("password = \"{}{}\"", "abc{123}", "xyz789"),
        format!("secret = {b64}"),
        format!("token: {}{}", "Zq81vR3m/", "X0pLw7Ty2Kc5"),
        format!("mypassword: {pw}"),
        format!("secret_key: {pw}"),
        format!("AWS_SECRET_KEY={pw}"),
        format!("db_password_prod: {pw}"),
        format!("Authorization: Bearer {}{}", "qwertyuiop", "asdfghjklzxcv"),
        format!("postgres://{}:{}@db.internal:5432/app", "user", "pass"),
        format!("key id (hex): {hex_akid}"),
        // near misses of the reference forms above
        format!("password: {}{}", "MyPassword", "2024"),
        format!("password: {}{}", "MyPassw0rd", "Is.Long"),
        format!("token: {}{}", "Zq81vR3m", "(x)9Kd2Lp0"),
        format!("password: {}{}", "/Zq81vR3m+X0pLw7", "Ty2Kc5aB9dE4=="),
        format!("secret: {}{}", "/Zq81vR3mX0pLw7", "Ty2Kc5aB9dE4fG6"),
    ];
    for (i, s) in probes.iter().enumerate() {
        assert!(credential_class(s).is_some(), "probe {i} missed");
    }
}

/// Key shapes: any `[\w-]*` prefix and a new-word suffix are keys; a
/// credential word inside a longer word, or a key that names a reference
/// (`secretName`, `SecretId`, `TokenUrl`), is not.
#[test]
fn r1_key_shapes() {
    use screen::credential_class;
    let pw = format!("{}{}", "Tr0ub4dor&", "3xyzQ");
    for key in [
        "password",
        "mypassword",
        "db_password",
        "DB_PASSWORD",
        "Passwords",
        "secret_key",
        "SecretKey",
        "AWS_SECRET_KEY",
        "db_password_prod",
        "clientSecret",
        "client_secret",
        "accessToken",
        "X-Api-Key",
        "apiKey",
        "privateKey",
        "credentials",
        "sessionid",
        "--password",
    ] {
        assert!(
            credential_class(&format!("{key}: {pw}")).is_some(),
            "key {key} missed"
        );
        assert!(
            credential_class(&format!("{key}=\"{pw}\"")).is_some(),
            "key {key}= missed"
        );
    }
    for key in [
        "secretName",
        "SecretId",
        "TokenUrl",
        "passwordSecretRef",
        "secret_arn",
        "tokenizer",
        "passwordless",
        "secretProviderClass",
        "password_hash",
    ] {
        assert!(
            credential_class(&format!("{key}: {pw}")).is_none(),
            "key {key} flagged"
        );
    }
}

/// Values that refer to something else, whole-value only.
#[test]
fn r1_reference_and_placeholder_values_are_clean() {
    use screen::credential_class;
    let clean = [
        "password: ${DB_PASSWORD}",
        "password: $DB_PASSWORD",
        "password: {{ secrets.db }}",
        "password: <db-password>",
        "password: %DB_PASSWORD%",
        "token: /run/secrets/api-token",
        "token: ./secrets/api-token.txt",
        "token: ~/.config/app/token",
        "password: getpass.getpass()",
        "token = boto3.client(\"sts\").get_session_token()",
        "api_key: Optional[str]",
        "secret: arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf",
        "token = os.environ[\"TOKEN\"]",
        "password = self.db_password_value",
        "TokenUrl: https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
        "token_endpoint: https://auth.service.test/oauth2/token",
        "passwordSecretRef: db-pass-v2",
        "\"SecretId\": \"prod-db-credentials-2024\"",
        "postgres://user:${DB_PASSWORD}@db/app",
        "postgres://<user>:<password>@db/app",
        "https://user@host.test/path",
        "redis://cache.test:6379/0",
        // documentation identifiers seen in the AWS Agent Toolkit
        "client = valkey.Valkey(host=endpoint, port=6379, ssl=True, password=auth_token)",
        "                       username=\"appuser\", password=rbac_password)",
        "    - secretName: cache-credentials",
        "store_message(session_id='sess-123', role='user', content='hi')",
        "username, password = \"kv-cache-user\", secret",
        "CREATE LOGIN app_user WITH PASSWORD = 'strong-password-here';",
        "  \"password\": \"secure_password_123\",",
        "--context '{\"Task\":{\"Token\":\"test-token-123\"}}' \\",
        "Not for secrets: command-line values land in shell history",
        "## Authorization: system-table rows missing for a non-superuser",
        "\"authorization\": str|None, \"token\"",
        "- warn if using NONE authorization: \"WARNING: Using NONE authorization\"",
        "Authorization: Bearer YOUR_ACCESS_TOKEN",
        "Authorization: Bearer ACCESS_TOKEN",
        "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request",
        "            paymentSessionId=PAYMENT_SESSION_ID,",
        "    clientToken: options.clientToken ?? randomUUID(),",
        "  `://user:pass@`; API tokens or bearer strings",
        "- Follow the path to the first token: routing/admission, queueing, preprocessing",
        "    credentials: ClientCredentials,",
        "- Must contain exactly ONE uniqueness token: `!{sequence-number}` OR `!{kafka-offset}`",
        "                 VARCHAR UserPassword=@UserPassword,",
        "token = (aws[0].get(\"extra\") or {}).get(\"quoteToken\") or \"\"",
        "    ClientToken=\"orders-2026-10-29\",  # reuse on retry",
        "  walletPassword: walletPassword,",
        "    \"oracle+oracledb://app_user:password@db.test:1521/?service_name=orcl\",",
        "    secret = json.loads(client.get_secret_value(SecretId=secret_name)[\"SecretString\"])",
        "       ON qh.session_id = cl.session_id",
        "  secret: a.string().authorization(allow => [allow.owner()]),",
        "  \"password_verifier\": \"SCRAM-SHA-256 verifier\",",
    ];
    for s in clean {
        assert!(credential_class(s).is_none(), "false positive: {s}");
    }
}

/// Multi-byte characters next to a key or a URL never split a character.
#[test]
fn r1_non_ascii_neighbours_do_not_panic() {
    use screen::credential_class;
    for s in [
        "\u{3000}secret: arn:aws:secretsmanager:us-east-1:123456789012:secret:x",
        "\u{2192}://user:pass@host",
        "\u{65e5}\u{672c}postgres://user:${PW}@db/app",
        "\u{3000}password\u{3000}=\u{3000}value",
    ] {
        let _ = credential_class(s);
    }
    assert!(credential_class(&format!("{}postgres://u:{}@h/d", '\u{3000}', "Zq81vR3m")).is_some());
}

/// The cookie rule reads the first token after the separator and the
/// `name=value` pairs only, so prose after `cookie:` is not a value.
#[test]
fn cookie_value_is_first_token_or_pairs() {
    use screen::credential_class;
    let sid = format!("{}{}", "8f3a9c2e7b", "1d4f60a5e9");
    for s in [
        format!("Cookie: theme=dark; sessionid={sid}"),
        format!("Set-Cookie: {sid}"),
        format!("cookie = \"sid={sid}; Path=/\""),
    ] {
        assert!(credential_class(&s).is_some(), "cookie missed");
    }
    for s in [
        "never a presigned URL or cookie: `region`, `endpoint_url` (non-presigned) 2024-01-01T00:00:00Z",
        "cookie: see the session_store_v2 table for details",
        "Cookie: theme=dark; lang=en",
    ] {
        assert!(credential_class(s).is_none(), "false positive: {s}");
    }
}

/// Re-audit R-3: import and update apply the registry reader's name rule
/// (`[A-Za-z0-9._-]`, at most 128 bytes per component) before promotion.
#[test]
fn r3_file_names_follow_the_reader_rule() {
    let max = "a".repeat(MAX_NAME_BYTES);
    assert!(validate_rel_path(&format!("references/{max}")).is_ok());
    assert!(validate_rel_path("_source/NOTICE").is_ok());
    assert!(validate_rel_path("scripts/run-1.2_x.py").is_ok());
    for bad in [
        "references/a b.md".to_string(),
        "references/a+b.md".to_string(),
        "references/a@b.md".to_string(),
        "references/a#b.md".to_string(),
        "refs~/a.md".to_string(),
        format!("references/{max}a"),
        format!("{max}a/x.md"),
    ] {
        let e = validate_rel_path(&bad).unwrap_err().0;
        assert!(e.contains("file name not allowed"), "{bad}: {e}");
    }

    // Local import: refused before promotion, naming the file.
    let (t, reg) = registry();
    let src = t.path().join("src");
    source_tree(&src);
    write(&src.join("one/references/a+b.md"), "ref\n");
    let e = reg
        .add_dir("site", &src, &ImportOptions::default())
        .unwrap_err()
        .0;
    // (The local walker's descriptor listing already refuses the name with
    // the reader rule; the message names the file either way.)
    assert!(e.contains("a+b.md"), "{e}");
    assert!(reg.namespace("site").is_err(), "nothing promoted");

    // Git import: refused while reading the tree.
    if !Path::new(git::GIT).is_file() {
        eprintln!("skipping git part: {} not present", git::GIT);
        return;
    }
    let work = t.path().join("work");
    std::fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q"]);
    write(&work.join("skills/LICENSE"), "MIT\n");
    write(&work.join("skills/a/SKILL.md"), &skill_md("a"));
    write(&work.join("skills/a/references/x@y.md"), "x\n");
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "one"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    let url = format!("file://{}", work.display().to_string().replace(' ', "%20"));
    let e = git::fetch_allow_file(
        &url,
        &sha,
        "skills",
        &t.path().join("q1"),
        &git::FetchLimits::default(),
    )
    .unwrap_err()
    .0;
    assert!(
        e.contains("x@y.md") && e.contains("file name not allowed"),
        "{e}"
    );
}

/// RC review of the screening boundary: credential-store file names,
/// `.netrc` / `.pgpass` line syntax, percent and backslash escapes, and the
/// git source URL and path. The documented boundary (short values,
/// placeholders) is pinned so that a change to it is deliberate.
#[test]
fn rc_screen_names_line_formats_escapes_and_source() {
    use screen::{credential_class, credential_store_name, screen_file};
    // Synthetic random-looking value, assembled at run time.
    let rnd = format!("{}{}", "Zq81vR3m", "K2pLx7Wd");
    let akid = fake_akid();

    // Credential-store file names are refused whatever their content.
    for name in [
        ".netrc",
        "_netrc",
        "references/.pgpass",
        "a/.git-credentials",
        "conf/.htpasswd",
        "keys/id_ed25519",
        "id_rsa",
        "assets/client.p12",
        "assets/store.JKS",
        "putty/key.ppk",
    ] {
        assert!(credential_store_name(name).is_some(), "{name}");
        let e = screen_file(name, b"harmless\n").unwrap_err().0;
        assert!(e.contains("credential store"), "{name}: {e}");
    }
    for name in [
        ".env.example",
        "keys/id_ed25519.pub",
        "references/netrc.md",
        "references/keystore-guide.md",
        "SKILL.md",
        ".env",
    ] {
        assert!(credential_store_name(name).is_none(), "{name}");
    }

    let positive = [
        format!("machine api.example.com login bob password {rnd}"),
        format!("default login deploy password \"{rnd}\""),
        format!("db.internal:5432:app:appuser:{rnd}"),
        format!("*:*:*:*:{rnd}"),
        format!("curl -d 'user=bob&password%3D{rnd}'"),
        format!("{{\"pass\\u0077ord\": \"{rnd}\"}}"),
        format!("id \\u0041{}", &akid[1..]),
        format!("id \\x41{}", &akid[1..]),
    ];
    for s in &positive {
        assert!(credential_class(s).is_some(), "missed: {s}");
    }
    let clean = [
        "machine api.example.com login bob password <your-password>",
        "machine host login user password $NETRC_PASSWORD",
        "Enter the login password twice.",
        "login with your password manager",
        "*:*:*:*:${PGPASSWORD}",
        "localhost:5432:mydb:postgres:mypassword",
        "12:30:45:00:99",
        "50%25 of hosts",
        "%E3%81%82 is a Japanese character",
        "caf\\u00e9 and \\x41BC",
        "see https://example.com/a%20b/c",
        "password: %DB_PASSWORD%",
    ];
    for s in clean {
        assert!(credential_class(s).is_none(), "false positive: {s}");
    }

    // Documented boundary (FN by design, see the Skills user guide): values
    // under 8 characters are never findings, and values under 12 that
    // contain a reference character are taken as references.
    assert!(credential_class("password: hunter2").is_none());
    assert!(credential_class("password: p@ssw0rd").is_none());
    // A letter or digit written as `%XX` is not decoded (only punctuation).
    assert!(credential_class(&format!("id %41{}", &akid[1..])).is_none());
    assert!(credential_class(&format!("password: {rnd}")).is_some());

    // The git source URL and path are screened before anything is fetched;
    // the value is never echoed.
    assert!(git::validate_url("https://github.com/aws/agent-toolkit-for-aws").is_ok());
    let gh = fake_gh();
    let e = git::validate_url(&format!("https://git.example.org/org/repo/{gh}"))
        .unwrap_err()
        .0;
    assert!(e.contains("credential") && !e.contains(&gh), "{e}");
    let t = tempfile::tempdir().unwrap();
    let e = git::fetch_allow_file(
        "file:///nonexistent",
        &"a".repeat(40),
        &format!("skills/{gh}"),
        &t.path().join("q"),
        &git::FetchLimits::default(),
    )
    .unwrap_err()
    .0;
    assert!(e.contains("credential") && !e.contains(&gh), "{e}");
}
