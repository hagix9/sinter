//! `directory` with `archive` (v1.25.0): a directory made from an archive on
//! the managed host whose SHA-256 the recipe names. This module holds the
//! fields, their rules, the fixed script and the words of its answers.
//!
//! The directory is made once and never replaced: when it is there and is not
//! the unpacked tree the recipe describes, the resource fails and nothing is
//! touched. The script is the constant [`SCRIPT`] under the limited exception
//! of DESIGN §20: every value is an argument, its SHA-256 is pinned by a test.
//! Design: `docs/design/v1.25.0/r1-features-fetch-unpack.md`.

use crate::error::{Result, SinterError};
use crate::expressions::EvalVal;
use crate::fetch::digest;
use crate::resources::{ev_int, ev_str};
use crate::value::Value;
use std::collections::BTreeMap;

/// The fields of a `directory` that belong to unpacking.
pub const FIELDS: &[&str] = &[
    "archive",
    "sha256",
    "strip_top",
    "max_bytes",
    "max_entries",
    "timeout_seconds",
];

/// The script text (a constant of the binary).
pub const SCRIPT: &str = concat!(
    include_str!("ondisk.sh"),
    include_str!("fslabel.sh"),
    include_str!("fsunpack.sh")
);
/// SHA-256 of [`SCRIPT`]: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "5ed7d5832c81ef45ec44e45c6ae4a8c712b139d1b949553f69b45b82dc880c25";
/// Exit code: not unpacked, or not known; the `UNPACK:` line says why.
pub const EXIT_NOT_UNPACKED: i32 = 6;

const DEFAULT_MAX_BYTES: i64 = 1024 * 1024 * 1024;
const LIMIT_MAX_BYTES: i64 = 16 * 1024 * 1024 * 1024;
const DEFAULT_MAX_ENTRIES: i64 = 100_000;
const LIMIT_MAX_ENTRIES: i64 = 1_000_000;
const DEFAULT_SECONDS: i64 = 300;
const LIMIT_SECONDS: i64 = 3600;

/// One archive to unpack, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpack {
    pub archive: String,
    /// 64 lower-case hexadecimal digits.
    pub sha256: String,
    pub kind: &'static str,
    pub strip_top: bool,
    pub max_bytes: u64,
    pub max_entries: u64,
    pub seconds: u64,
}

impl Unpack {
    /// What plan shows as the directory to come.
    pub fn describe(&self) -> String {
        format!(
            "directory unpacked from {} (sha256 {}{}, at most {} bytes in {} entries)",
            self.archive,
            self.sha256,
            if self.strip_top {
                ", without its top directory"
            } else {
                ""
            },
            self.max_bytes,
            self.max_entries
        )
    }
}

/// The arguments as the command log records them (see `fsbackup`).
pub fn loggable_arg(arg: &str) -> Option<String> {
    (arg == SCRIPT).then(|| format!("[fsunpack.sh sha256:{SCRIPT_SHA256}]"))
}

/// Whether a resource declares an archive, also one that is incomplete.
pub fn declares(with: &BTreeMap<String, Value>) -> bool {
    FIELDS.iter().any(|k| with.contains_key(*k))
}

/// The rules of the declaration. Values of expressions are checked by
/// [`of_values`].
pub fn check_declaration(with: &BTreeMap<String, Value>, ctx: &str) -> Result<()> {
    let bad = |m: String| Err(SinterError::schema(format!("{ctx}: {m}")));
    if !declares(with) {
        return Ok(());
    }
    let written = |k: &str| !matches!(with.get(k), None | Some(Value::Null));
    if !written("archive") {
        return bad(format!(
            "{} of a directory need archive",
            FIELDS[1..].join(", ")
        ));
    }
    if !written("sha256") {
        return bad(
            "archive needs sha256: only an archive whose SHA-256 the recipe names is unpacked"
                .to_string(),
        );
    }
    for other in ["parents", "on_conflict"] {
        if with.contains_key(other) {
            return bad(format!("archive and {other} cannot be used together"));
        }
    }
    if matches!(with.get("state"), Some(Value::Str(s)) if s != "present") {
        return bad("archive needs state: present".to_string());
    }
    for key in FIELDS {
        let checked = match with.get(*key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Bool(_)) if *key == "strip_top" => Ok(()),
            Some(_) if *key == "strip_top" => Err("strip_top must be true or false".to_string()),
            Some(Value::Str(s)) if crate::expressions::has_interpolation(s) => Ok(()),
            Some(Value::Str(s)) if *key == "archive" => archive_kind(s).map(|_| ()),
            Some(Value::Str(s)) if *key == "sha256" => digest(s).map(|_| ()),
            Some(Value::Int(n)) if *key != "archive" && *key != "sha256" => {
                limit(key, *n).map(|_| ())
            }
            Some(_) => Err(match *key {
                "archive" => "archive must be a string".to_string(),
                "sha256" => "sha256 must be a quoted string".to_string(),
                _ => format!("{key} must be an integer"),
            }),
        };
        if let Err(m) = checked {
            return bad(m);
        }
    }
    Ok(())
}

/// The archive of the evaluated fields; `None` when the resource has none.
pub fn of_values(id: &str, vals: &BTreeMap<String, EvalVal>) -> Result<Option<Unpack>> {
    let bad = |m: String| SinterError::schema(format!("{id}: {m}"));
    let Some((archive, _)) = ev_str(vals, "archive")? else {
        return match vals.contains_key("archive") {
            true => Err(bad("archive has no value".to_string())),
            false => Ok(None),
        };
    };
    let Some((sha, _)) = ev_str(vals, "sha256")? else {
        return Err(bad("archive needs sha256".to_string()));
    };
    let number = |key: &str, default: i64| -> Result<u64> {
        limit(key, ev_int(vals, key)?.unwrap_or(default)).map_err(bad)
    };
    Ok(Some(Unpack {
        kind: archive_kind(&archive).map_err(bad)?,
        sha256: digest(&sha).map_err(bad)?,
        strip_top: matches!(
            vals.get("strip_top").and_then(|v| v.val.as_ref()),
            Some(Value::Bool(true))
        ),
        max_bytes: number("max_bytes", DEFAULT_MAX_BYTES)?,
        max_entries: number("max_entries", DEFAULT_MAX_ENTRIES)?,
        seconds: number("timeout_seconds", DEFAULT_SECONDS)?,
        archive,
    }))
}

fn limit(key: &str, n: i64) -> std::result::Result<u64, String> {
    let max = match key {
        "max_bytes" => LIMIT_MAX_BYTES,
        "max_entries" => LIMIT_MAX_ENTRIES,
        _ => LIMIT_SECONDS,
    };
    match n {
        1.. if n <= max => Ok(n as u64),
        _ => Err(format!("{key} of an archive must be 1 to {max}")),
    }
}

/// The compression, from the name. The script refuses a file that is
/// something else.
fn archive_kind(path: &str) -> std::result::Result<&'static str, String> {
    crate::paths::validate_path(path).map_err(|e| format!("archive: {}", e.message))?;
    [
        (".tar", "tar"),
        (".tar.gz", "gz"),
        (".tgz", "gz"),
        (".tar.xz", "xz"),
        (".txz", "xz"),
    ]
    .iter()
    .find(|(end, _)| path.ends_with(end))
    .map(|(_, kind)| *kind)
    .ok_or_else(|| {
        "archive must be a file on the managed host named .tar, .tar.gz, .tgz, .tar.xz or .txz"
            .to_string()
    })
}

/// Places where a file is a setting as soon as it is there. Sinter judges such
/// content before it writes it (package trust, sudo, SSH, systemd, boot), and
/// of an archive it knows only the digest.
pub fn check_path(id: &str, path: &str) -> Result<()> {
    let below = |top: &str| {
        path == top || (path.starts_with(top) && path.as_bytes().get(top.len()) == Some(&b'/'))
    };
    let closed = [
        "/etc",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/var/run",
        "/var/spool/cron",
        "/var/lib/sinter",
    ];
    let usr = below("/usr") && !below("/usr/local") && !below("/usr/share") && !below("/usr/src");
    let named = path
        .split('/')
        .any(|c| c.starts_with('.') || c == "systemd" || c == "polkit-1");
    if usr || named || closed.iter().any(|t| below(t)) {
        return Err(SinterError::schema(format!(
            "{id}: an archive is not unpacked into a place that holds system settings or programs of the OS, or below a hidden directory: what it would change there cannot be shown before (use a directory such as /opt/NAME-VERSION, and a link or file resources)"
        )));
    }
    Ok(())
}

/// The line the script answered with, without `UNPACK:`, and whether its
/// private directory remains.
pub fn answer(stdout: &str) -> (String, bool) {
    let mut lines = stdout.lines().filter_map(|l| l.strip_prefix("UNPACK:"));
    let first = lines.next().unwrap_or("").to_string();
    let left = first == "left" || lines.any(|l| l == "left");
    (first, left)
}

/// The SELinux types of the tree, when the script said they are not known to be right.
pub fn label(stdout: &str) -> crate::fslabel::Label {
    use crate::fslabel::Label;
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("UNPACK:label:"))
        .map_or(Label::Done, |w| {
            Label::parse(w).unwrap_or(Label::Unknown("the answer was not understood"))
        })
}

/// What is at the path of a directory that should be the unpacked archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Same,
    /// Something else, in words.
    Other(&'static str),
}

pub fn found(word: &str) -> Option<Found> {
    Some(match word {
        "same" => Found::Same,
        "no-record" => Found::Other("a directory that Sinter did not unpack"),
        "other-archive" => Found::Other("unpacked from another archive"),
        "settings" => Found::Other("unpacked with another owner, group, mode or strip_top"),
        "changed" => Found::Other("changed since it was unpacked"),
        _ => return None,
    })
}

/// Why nothing was unpacked: fixed words, numbers and a digest, never a name
/// from the archive.
pub fn failure(word: &str, u: &Unpack) -> String {
    if let Some(got) = word.strip_prefix("digest:").filter(|d| digest(d).is_ok()) {
        return format!(
            "the archive is not the one the recipe names: sha256 {got}, expected {}",
            u.sha256
        );
    }
    if let Some(tool) = word.strip_prefix("tool:") {
        if !tool.is_empty() && tool.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return format!("the program {tool} is not on the managed host");
        }
    }
    match word {
        "no-archive" => "the archive is not there, or is not a regular file",
        "copy" => "the archive could not be copied (is the file system full?)",
        "size" => return format!("its content is larger than max_bytes ({})", u.max_bytes),
        "entries" => return format!("it has more than max_entries ({}) entries", u.max_entries),
        "time" => return format!("not finished within {} seconds", u.seconds),
        "broken" => "it is damaged, empty or not of the kind its name says",
        "kind" => "it holds something other than files, directories and symbolic links (a hard link, a device or another special file)",
        "setid" => "it holds a file or directory with a setuid, setgid or sticky bit",
        "name" => "it holds a name with a control character, a backslash or bytes that are not UTF-8, or the name .sinter-unpacked",
        "path" => "it holds an absolute name or a name with ..",
        "twice" => "it holds a name twice, or names that lead to the same place",
        "link" => "it holds a symbolic link that leads out of the directory",
        "top" => "strip_top needs an archive with exactly one top directory and nothing beside it",
        "unpack" => "tar could not unpack it (is the file system full?)",
        "unreadable" => "the unpacked tree could not be read back",
        "disk" => "what was unpacked could not be written to the disk",
        "owner" => "only root can give the directory to another account",
        "exists" => "something is at the path already",
        _ => "the answer was not understood",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn the_script_is_the_reviewed_one() {
        assert_eq!(
            crate::resources::sha256_hex(SCRIPT.as_bytes()),
            SCRIPT_SHA256
        );
        assert!(loggable_arg(SCRIPT).unwrap().contains(SCRIPT_SHA256));
        assert!(loggable_arg("x").is_none());
    }

    #[test]
    fn places() {
        for ok in [
            "/opt/app-1.2",
            "/srv/www/site",
            "/usr/local/node-24",
            "/usr/share/app",
            "/var/lib/app/data",
            "/home/app/current",
            "/etcetera",
        ] {
            check_path("r", ok).unwrap();
        }
        for bad in [
            "/etc",
            "/etc/app",
            "/usr",
            "/usr/bin",
            "/usr/lib/systemd/system/x.service.d",
            "/usr/local/lib/systemd/system",
            "/lib/modules/x",
            "/run/app",
            "/root/.ssh",
            "/home/app/.config/x",
            "/var/lib/sinter/x",
            "/var/spool/cron",
        ] {
            assert!(check_path("r", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_say_the_kind() {
        assert_eq!(archive_kind("/a/b.tar"), Ok("tar"));
        assert_eq!(archive_kind("/a/b.tar.gz"), Ok("gz"));
        assert_eq!(archive_kind("/a/b.tgz"), Ok("gz"));
        assert_eq!(archive_kind("/a/b.tar.xz"), Ok("xz"));
        for bad in ["b.tar", "/a/b.zip", "/a/b.gz", "/a/../b.tar", ""] {
            assert!(archive_kind(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_failure_holds_only_known_words() {
        let u = Unpack {
            archive: "/a.tar".into(),
            sha256: SHA.into(),
            kind: "tar",
            strip_top: false,
            max_bytes: 10,
            max_entries: 3,
            seconds: 5,
        };
        for (word, want) in [
            ("size", "max_bytes (10)"),
            ("entries", "max_entries (3)"),
            ("tool:xz", "program xz"),
            ("tool:CANARY x", "not understood"),
            ("digest:CANARY", "not understood"),
            ("CANARY", "not understood"),
        ] {
            let got = failure(word, &u);
            assert!(got.contains(want) && !got.contains("CANARY"), "{got}");
        }
        assert!(failure(&format!("digest:{}", "a".repeat(64)), &u).contains("expected"));
        assert_eq!(answer("UNPACK:link\nUNPACK:left\n"), ("link".into(), true));
        assert_eq!(answer("UNPACK:done\n"), ("done".into(), false));
        assert_eq!(answer("noise\n"), (String::new(), false));
        assert_eq!(found("same"), Some(Found::Same));
        assert_eq!(found("done"), None);
    }
}
