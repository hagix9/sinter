//! The fixed script of per-host backup directories (DESIGN §40.12): the host's
//! marker, and publishing a staged copy only when it differs from the last
//! backup. Comparing and renaming stay on the target: no content and no digest
//! of content reaches the controller.
//!
//! Like `fsbackup` it is a limited exception to the argv-only command contract
//! (DESIGN §20): the script is the constant [`SCRIPT`], never built at run
//! time, every varying value is an argument, and a test pins its SHA-256.

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";

/// The script text (a constant of the binary).
pub const SCRIPT: &str = concat!(include_str!("ondisk.sh"), include_str!("fsdedup.sh"));

/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "124cb660430af0ebb26ab07f1df35aef6364b5138ac1c7929d4076778a3189c6";

/// The command line of one operation.
pub fn argv(op: &str, host_dir: &str, rest: &[&str]) -> Vec<String> {
    ["-c", SCRIPT, "sh", op, host_dir]
        .iter()
        .chain(rest)
        .map(|s| s.to_string())
        .collect()
}

/// The arguments as the command log records them (see `fsbackup`).
pub fn loggable_arg(arg: &str) -> Option<String> {
    (arg == SCRIPT).then(|| format!("[fsdedup.sh sha256:{SCRIPT_SHA256}]"))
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
    fn every_value_is_an_argument() {
        let a = argv("settle", "/s/web01", &[".sinter-stage-r", "etc/x"]);
        assert_eq!(a[1], SCRIPT);
        assert_eq!(
            a[2..],
            ["sh", "settle", "/s/web01", ".sinter-stage-r", "etc/x"]
        );
    }
}
