//! The fixed script that checks sudoers and sshd_config files and puts a sudoers
//! file in place (DESIGN §40.14).
//!
//! Like `fsbackup` it is a limited exception to the argv-only command contract
//! (DESIGN §20): the script is the constant [`SCRIPT`], never built at run
//! time, every varying value is an argument, and a test pins its SHA-256.

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";

/// The script text (a constant of the binary).
pub const SCRIPT: &str = include_str!("fsaccess.sh");

/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "2acebacbc507550044165cd1546255bae84c6f8dfeace017a1647d2ce4e75e65";

/// Nothing was changed.
pub const EXIT_REJECT: i32 = 3;
/// The previous file is back.
pub const EXIT_PUT_BACK: i32 = 4;

/// Which program checks a file. The table is fixed: no recipe, copy or option
/// can name another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    Sudoers,
    Sshd,
}

impl Checked {
    pub fn of(path: &str) -> Option<Self> {
        let below = |dir: &str| {
            path.strip_prefix(dir)
                .is_some_and(|r| r.len() > 1 && r.starts_with('/'))
        };
        if path == "/etc/sudoers" || below("/etc/sudoers.d") {
            Some(Checked::Sudoers)
        } else if path == "/etc/ssh/sshd_config" || below("/etc/ssh/sshd_config.d") {
            Some(Checked::Sshd)
        } else {
            None
        }
    }

    pub fn kind(self) -> &'static str {
        match self {
            Checked::Sudoers => "sudoers",
            Checked::Sshd => "sshd",
        }
    }

    pub fn command(self) -> &'static str {
        match self {
            Checked::Sudoers => "visudo -cf",
            Checked::Sshd => "sshd -t",
        }
    }
}

/// The command line of one operation.
pub fn argv(op: &str, rest: &[&str]) -> Vec<String> {
    ["-c", SCRIPT, "sh", op]
        .iter()
        .chain(rest)
        .map(|s| s.to_string())
        .collect()
}

/// The arguments as the command log records them (see `fsbackup`).
pub fn loggable_arg(arg: &str) -> Option<String> {
    (arg == SCRIPT).then(|| format!("[fsaccess.sh sha256:{SCRIPT_SHA256}]"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_script_is_the_reviewed_one() {
        let digest = Sha256::digest(SCRIPT.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, SCRIPT_SHA256);
    }

    #[test]
    fn only_the_fixed_places_have_a_check() {
        use Checked::*;
        for (p, want) in [
            ("/etc/sudoers", Some(Sudoers)),
            ("/etc/sudoers.d/admin", Some(Sudoers)),
            ("/etc/ssh/sshd_config", Some(Sshd)),
            ("/etc/ssh/sshd_config.d/10-x.conf", Some(Sshd)),
            ("/etc/sudoers.d", None),
            ("/etc/sudoers.d/", None),
            ("/etc/sudoers.db", None),
            ("/etc/ssh/ssh_config", None),
            ("/srv/etc/sudoers", None),
        ] {
            assert_eq!(Checked::of(p), want, "{p}");
        }
    }
}
