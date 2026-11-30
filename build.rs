// Embeds the built-in Skills (skills/builtin/**) into the binary.
//
// Generates $OUT_DIR/builtin_skills.rs with one `include_bytes!` per file,
// sorted by path. Symbolic links and special files fail the build; the
// runtime validates the files again with the same rules as imported skills.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.expect("dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e
            .file_name()
            .into_string()
            .expect("UTF-8 file name in skills/builtin");
        if name.starts_with('.') {
            panic!("hidden file in skills/builtin: {rel}{name}");
        }
        let m = fs::symlink_metadata(e.path()).expect("stat");
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if m.file_type().is_symlink() {
            panic!("symbolic link in skills/builtin: {child}");
        } else if m.is_dir() {
            walk(&e.path(), &child, out);
        } else if m.is_file() {
            out.push((child, e.path()));
        } else {
            panic!("special file in skills/builtin: {child}");
        }
    }
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("skills")
        .join("builtin");
    println!("cargo:rerun-if-changed=skills/builtin");
    let mut files = Vec::new();
    if root.is_dir() {
        walk(&root, "", &mut files);
    }
    for (rel, _) in &files {
        // Directories too, so additions are picked up.
        if let Some(parent) = Path::new(rel).parent() {
            println!("cargo:rerun-if-changed=skills/builtin/{}", parent.display());
        }
        println!("cargo:rerun-if-changed=skills/builtin/{rel}");
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("builtin_skills.rs");
    let mut f = fs::File::create(&out).expect("create builtin_skills.rs");
    writeln!(f, "pub static FILES: &[(&str, &[u8])] = &[").unwrap();
    for (rel, path) in &files {
        writeln!(
            f,
            "    ({rel:?}, include_bytes!({:?})),",
            path.display().to_string()
        )
        .unwrap();
    }
    writeln!(f, "];").unwrap();
}
