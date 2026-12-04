//! OD-P11: the fixed validation-tree script and the contract of its answers
//! (plugin-platform §6.4, §6.7; DESIGN §20 limited exception, third script).
//!
//! The managed-publication pipeline validates a candidate configuration in a
//! **staged tree**: a private `.sinter-vtree.XXXXXXXX` directory under the
//! product's configuration root that mirrors the files the validator reads.
//! The tree is made, filled and removed by **one call of a fixed shell
//! script** (`fsvtree.sh`) per step, each a single process that opens the
//! root and the tree once and keeps working on those open directories, so a
//! name swapped in between two commands cannot redirect a later one (the
//! reason of DESIGN §23.5).
//!
//! Like `fsstage.sh` and `fsbackup.sh` this is a limited exception to the
//! argv-only command contract (DESIGN §20): the script is the constant
//! [`SCRIPT`], never built at run time, never extended, used for its three
//! operations only, and every varying value is an argument
//! (`sh -c <script> sh <op> <args…>`), so no value can become shell syntax. A
//! test pins its SHA-256. It never renames anything to a live name, never
//! publishes, never follows a symlink and never reads a file: the bytes of
//! every file in the tree (candidates and unmanaged files alike) are read by
//! the existing held-descriptor reader and sent by Core on standard input.

use crate::executor::Output;
pub use crate::fsstage::Cleanup;

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";

/// The script text (a constant of the binary).
pub const SCRIPT: &str = include_str!("fsvtree.sh");

/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "7e0db11c97c1efdb3f32c2d9c4ccc486c7833229735979c04efcfcfe5ba218ba";

/// Exit code: refused (identity or arguments not proven); nothing was written.
pub const EXIT_REJECT: i32 = 3;
/// Exit code of `discard`: done, but the state of the tree is unknown.
pub const EXIT_ATTENTION: i32 = 5;

/// Components of a relative path in the tree (plugin-platform §6.7).
pub const MAX_DEPTH: usize = 4;
/// Bytes of one component.
pub const MAX_COMPONENT: usize = 64;
/// Bytes of one file `put` writes (the held-descriptor reader's cap for the
/// files it mirrors is smaller; this is the script call's own bound).
pub const MAX_PUT_BYTES: usize = 1024 * 1024;

/// The command line of one step: `-c <script> sh <op> <args…>`.
pub fn argv(op_args: &[String]) -> Vec<String> {
    let mut v = vec!["-c".to_string(), SCRIPT.to_string(), "sh".to_string()];
    v.extend(op_args.iter().cloned());
    v
}

/// The script named by its digest in the command log.
pub fn loggable_arg(arg: &str) -> Option<String> {
    (arg == SCRIPT).then(|| format!("[fsvtree.sh sha256:{}]", SCRIPT_SHA256))
}

/// A relative path inside the tree as Core builds it: 1..=[`MAX_DEPTH`]
/// components of `[A-Za-z0-9._-]`, none `.`, `..`, empty or starting with
/// `-`, each at most [`MAX_COMPONENT`] bytes. The script checks the same rule
/// again.
pub fn relpath_ok(p: &str) -> bool {
    if p.is_empty() || p.starts_with('/') || p.ends_with('/') {
        return false;
    }
    let comps: Vec<&str> = p.split('/').collect();
    comps.len() <= MAX_DEPTH
        && comps.iter().all(|c| {
            !c.is_empty()
                && c.len() <= MAX_COMPONENT
                && *c != "."
                && *c != ".."
                && !c.starts_with('-')
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// A file mode `put` accepts: three octal digits, no special bits.
pub fn mode_ok(mode: u32) -> bool {
    mode <= 0o777
}

fn is_dev_ino(s: &str) -> bool {
    let mut it = s.split(':');
    let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit())
        && b.bytes().all(|c| c.is_ascii_digit())
}

fn tree_name_ok(n: &str) -> bool {
    n.strip_prefix(".sinter-vtree.")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric()))
}

/// A tree the script made and left in place for `put`, the validator and
/// `discard`. Only [`parse_made`] builds it, from a `make` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// The configuration root it was made in (absolute, normal form).
    root: String,
    /// `device:inode` of the root, as Core observed it before `make`.
    root_id: String,
    /// `.sinter-vtree.XXXXXXXX`.
    name: String,
    /// The creation-time group that identifies the tree (root), or `-`.
    group: String,
    /// `device:inode` of the tree.
    dir_id: String,
}

impl Tree {
    pub fn root(&self) -> &str {
        &self.root
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn group(&self) -> &str {
        &self.group
    }
    pub fn dir_id(&self) -> &str {
        &self.dir_id
    }
    /// `<root>/<tree name>`.
    pub fn path(&self) -> String {
        format!("{}/{}", self.root.trim_end_matches('/'), self.name)
    }
    /// `<root>/<tree name>/<relpath>`: the `{staged_root_conf}` value of a
    /// validator template (Core-generated, never input).
    pub fn file_path(&self, relpath: &str) -> Option<String> {
        relpath_ok(relpath).then(|| format!("{}/{}", self.path(), relpath))
    }
    fn identity(&self) -> [String; 5] {
        [
            self.root.clone(),
            self.root_id.clone(),
            self.name.clone(),
            self.group.clone(),
            self.dir_id.clone(),
        ]
    }
}

/// The arguments of `make`. `None` when the root is not an absolute path in
/// normal form or the identity is not `device:inode`.
pub fn make_args(root: &str, root_id: &str) -> Option<Vec<String>> {
    if !crate::plugin::fields::path_syntax_ok(root) || !is_dev_ino(root_id) {
        return None;
    }
    Some(vec![
        "make".to_string(),
        root.to_string(),
        root_id.to_string(),
    ])
}

/// The arguments of `put` (the bytes go on standard input).
pub fn put_args(tree: &Tree, relpath: &str, mode: u32) -> Option<Vec<String>> {
    if !relpath_ok(relpath) || !mode_ok(mode) {
        return None;
    }
    let mut v = vec!["put".to_string()];
    v.extend(tree.identity());
    v.push(relpath.to_string());
    v.push(format!("{:03o}", mode));
    Some(v)
}

/// The arguments of `discard`.
pub fn discard_args(tree: &Tree) -> Vec<String> {
    let mut v = vec!["discard".to_string()];
    v.extend(tree.identity());
    v
}

/// The answer of `make`: exactly one line of three well-formed fields.
pub fn parse_made(out: &Output, root: &str, root_id: &str) -> Option<Tree> {
    if out.stdout_truncated {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    let line = text.strip_suffix('\n')?;
    if line.contains('\n') {
        return None;
    }
    let f: Vec<&str> = line.split(' ').collect();
    if f.len() != 3 {
        return None;
    }
    let group_ok = f[1] == "-" || (!f[1].is_empty() && f[1].bytes().all(|c| c.is_ascii_digit()));
    if !(tree_name_ok(f[0]) && group_ok && is_dev_ino(f[2])) {
        return None;
    }
    if !crate::plugin::fields::path_syntax_ok(root) || !is_dev_ino(root_id) {
        return None;
    }
    Some(Tree {
        root: root.to_string(),
        root_id: root_id.to_string(),
        name: f[0].to_string(),
        group: f[1].to_string(),
        dir_id: f[2].to_string(),
    })
}

/// The cleanup line of a `discard` answer (same grammar as `fsstage.sh`; a
/// `link-remains` answer cannot come from this script and is `Unknown`).
pub fn parse_cleanup(out: &Output) -> Cleanup {
    match crate::fsstage::parse_cleanup(out) {
        Cleanup::LinkRemains(_) => Cleanup::Unknown,
        c => c,
    }
}

/// A sentence for a result's note about the tree.
pub fn describe_cleanup(c: &Cleanup) -> String {
    match c {
        Cleanup::Clean => "the validation tree was removed".to_string(),
        Cleanup::Left(p) => format!(
            "the validation tree {} was left in place; look at it and remove it (a later apply on this root is refused until it is gone, plugin-platform §6.8)",
            if p == crate::fsstage::UNSHOWN_PATH {
                "(under a name with control characters, not shown)".to_string()
            } else {
                crate::diff::sanitize_line(p)
            }
        ),
        Cleanup::LinkRemains(_) | Cleanup::Unknown => {
            "the state of the validation tree could not be determined; look for a stray .sinter-vtree.* directory in the configuration root".to_string()
        }
    }
}

/// The reason of a `REJECT:` line on stderr (the script's own wording, which
/// never carries a value).
pub fn reject_reason(out: &Output) -> Option<String> {
    crate::fsstage::reject_reason(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::Completion;

    fn out(stdout: &str) -> Output {
        Output {
            completion: Completion::Exited(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    #[test]
    fn the_script_is_pinned() {
        use sha2::{Digest, Sha256};
        let hex: String = Sha256::digest(SCRIPT.as_bytes())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        assert_eq!(
            hex, SCRIPT_SHA256,
            "src/fsvtree.sh changed: it is reviewed as a whole; update SCRIPT_SHA256 only with that review"
        );
    }

    #[test]
    fn the_script_is_a_constant_with_three_operations_and_no_publication() {
        assert!(SCRIPT.starts_with("# Sinter fixed validation-tree script"));
        assert!(SCRIPT.ends_with("esac\n"));
        assert!(!SCRIPT.contains("{}") && !SCRIPT.contains("{0}"));
        // Never renames, never links, never publishes, never copies or reads a
        // file, never evaluates text: none of these commands appears as a word
        // of the code (comments and quoted messages removed).
        let mut words = std::collections::BTreeSet::new();
        for line in SCRIPT.lines() {
            let code = match line.find("  #") {
                Some(i) => &line[..i],
                None if line.trim_start().starts_with('#') => "",
                None => line,
            };
            let mut unquoted = String::new();
            let mut q: Option<char> = None;
            for c in code.chars() {
                match q {
                    Some(o) if c == o => q = None,
                    Some(_) => {}
                    None if c == '\'' || c == '"' => q = Some(c),
                    None => unquoted.push(c),
                }
            }
            for w in unquoted.split(|c: char| c.is_whitespace() || ";|&(){}".contains(c)) {
                words.insert(w.to_string());
            }
            // `.` (source) is refused in command position: the first word of
            // every simple command, after shell keywords and `!`. (`.` as an
            // argument, the current directory, is fine; so is `.` as a case
            // pattern, which only lines with `case … in` carry.)
            let commands = match unquoted.find(" in ") {
                Some(i) if unquoted.contains("case ") => match unquoted[i..].find(')') {
                    Some(j) => unquoted[i + j + 1..].to_string(),
                    None => String::new(),
                },
                _ => unquoted.clone(),
            };
            for seg in commands.split(|c: char| ";|&(){}".contains(c)) {
                let first = seg
                    .split_whitespace()
                    .find(|w| !["then", "else", "do", "!", "if", "while", "elif"].contains(w));
                assert_ne!(
                    first,
                    Some("."),
                    "fsvtree.sh must not source a file: {:?}",
                    line
                );
            }
        }
        for forbidden in [
            "mv",
            "ln",
            "rm",
            "rmdir",
            "rename",
            "eval",
            "source",
            "dd",
            "tee",
            "cp",
            "xargs",
            "sudo",
            "head",
            "tail",
            "sed",
            "awk",
            "readlink -f",
            "realpath",
        ] {
            assert!(
                !words.contains(forbidden),
                "fsvtree.sh must not use {:?}",
                forbidden
            );
        }
        // `cat` only as the writer of put's standard input.
        assert_eq!(SCRIPT.matches("cat ").count(), 1);
        assert!(SCRIPT.contains("set -C; cat > \"$rest\"; set +C"));
        // Exactly the three operations.
        let ops: Vec<&str> = SCRIPT
            .lines()
            .filter_map(|l| l.strip_suffix(')'))
            .filter(|l| !l.starts_with(' ') && !l.starts_with('#') && !l.contains(' '))
            .collect();
        assert_eq!(ops, ["make", "put", "discard"], "{ops:?}");
    }

    #[test]
    fn argv_passes_values_only_after_the_script() {
        let v = argv(&["make".to_string(), "/etc/x; rm -rf /".to_string()]);
        assert_eq!(&v[..3], ["-c", SCRIPT, "sh"]);
        assert_eq!(v[4], "/etc/x; rm -rf /");
        assert!(!v[1].contains("rm -rf /"));
        assert_eq!(
            loggable_arg(SCRIPT).unwrap(),
            format!("[fsvtree.sh sha256:{}]", SCRIPT_SHA256)
        );
        assert!(loggable_arg("echo").is_none());
    }

    #[test]
    fn relative_paths_follow_the_component_rules() {
        for ok in [
            "nginx.conf",
            "conf.d/sinter-docs.conf",
            "a/b/c/d",
            "mime.types",
            "x_y-z.1",
            "..a",
        ] {
            assert!(relpath_ok(ok), "{ok}");
        }
        let long = "a".repeat(MAX_COMPONENT + 1);
        for bad in [
            "",
            "/abs",
            "a/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a/b/c/d/e",
            "-x",
            "a/-x",
            "sp ace",
            "semi;colon",
            "dollar$(x)",
            "new\nline",
            "quote'",
            "uni\u{e9}",
            long.as_str(),
        ] {
            assert!(!relpath_ok(bad), "{bad:?}");
        }
        assert!(mode_ok(0o644) && mode_ok(0o600) && mode_ok(0o777));
        assert!(!mode_ok(0o4755) && !mode_ok(0o1777) && !mode_ok(0o2755));
    }

    fn tree() -> Tree {
        parse_made(
            &out(".sinter-vtree.Ab12Cd34 3000000007 64768:991\n"),
            "/etc/nginx",
            "64768:12",
        )
        .unwrap()
    }

    #[test]
    fn make_answers_are_parsed_strictly() {
        let t = tree();
        assert_eq!(t.name(), ".sinter-vtree.Ab12Cd34");
        assert_eq!(t.group(), "3000000007");
        assert_eq!(t.dir_id(), "64768:991");
        assert_eq!(t.path(), "/etc/nginx/.sinter-vtree.Ab12Cd34");
        assert_eq!(
            t.file_path("nginx.conf").unwrap(),
            "/etc/nginx/.sinter-vtree.Ab12Cd34/nginx.conf"
        );
        assert!(t.file_path("../nginx.conf").is_none());
        assert!(parse_made(&out(".sinter-vtree.Ab - 1:2\n"), "/r", "1:1").is_some());
        for bad in [
            "",
            "\n",
            ".sinter-vtree.Ab - 1:2",
            ".sinter-vtree.Ab - 1:2 x\n",
            ".sinter-vtree.Ab - 1:2\nextra\n",
            ".sinter-stage.Ab - 1:2\n",
            ".sinter-vtree. - 1:2\n",
            ".sinter-vtree.a/b - 1:2\n",
            ".sinter-vtree.a*b - 1:2\n",
            ".sinter-vtree.Ab x 1:2\n",
            ".sinter-vtree.Ab - 12\n",
            ".sinter-vtree.Ab - 1:2:3\n",
        ] {
            assert!(parse_made(&out(bad), "/r", "1:1").is_none(), "{bad:?}");
        }
        // The root must be the absolute normal-form path Core checked.
        assert!(parse_made(&out(".sinter-vtree.Ab - 1:2\n"), "rel", "1:1").is_none());
        assert!(parse_made(&out(".sinter-vtree.Ab - 1:2\n"), "/r/", "1:1").is_none());
        assert!(parse_made(&out(".sinter-vtree.Ab - 1:2\n"), "/r", "-").is_none());
        let mut t = out(".sinter-vtree.Ab - 1:2\n");
        t.stdout_truncated = true;
        assert!(parse_made(&t, "/r", "1:1").is_none());
    }

    #[test]
    fn arguments_are_built_from_checked_values_only() {
        assert_eq!(
            make_args("/etc/nginx", "1:2").unwrap(),
            ["make", "/etc/nginx", "1:2"]
        );
        assert!(make_args("/etc/nginx", "-").is_none());
        assert!(make_args("etc", "1:2").is_none());
        assert!(make_args("/etc/../x", "1:2").is_none());
        let t = tree();
        assert_eq!(
            put_args(&t, "conf.d/sinter-a.conf", 0o644).unwrap(),
            [
                "put",
                "/etc/nginx",
                "64768:12",
                ".sinter-vtree.Ab12Cd34",
                "3000000007",
                "64768:991",
                "conf.d/sinter-a.conf",
                "644"
            ]
        );
        assert_eq!(put_args(&t, "a", 0o600).unwrap()[7], "600");
        assert!(put_args(&t, "../x", 0o644).is_none());
        assert!(put_args(&t, "a", 0o4644).is_none());
        assert_eq!(
            discard_args(&t),
            [
                "discard",
                "/etc/nginx",
                "64768:12",
                ".sinter-vtree.Ab12Cd34",
                "3000000007",
                "64768:991"
            ]
        );
    }

    #[test]
    fn discard_answers_reuse_the_cleanup_grammar() {
        assert_eq!(parse_cleanup(&out("CLEANUP:clean\n")), Cleanup::Clean);
        assert_eq!(
            parse_cleanup(&out("CLEANUP:left:/etc/nginx/.sinter-vtree.A\n")),
            Cleanup::Left("/etc/nginx/.sinter-vtree.A".into())
        );
        // fsvtree.sh never prints link-remains: such a line is not understood.
        assert_eq!(
            parse_cleanup(&out("CLEANUP:link-remains:/x\n")),
            Cleanup::Unknown
        );
        assert_eq!(
            parse_cleanup(&out("CLEANUP:clean\nCLEANUP:clean\n")),
            Cleanup::Unknown
        );
        assert!(describe_cleanup(&Cleanup::Left("?".into())).contains("not shown"));
        assert!(describe_cleanup(&Cleanup::Left("/r/.sinter-vtree.A".into())).contains("§6.8"));
    }
}
