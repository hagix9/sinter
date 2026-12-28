//! The part of the fixed scripts that puts files and directories on the disk
//! and tells when that failed (docs/design/v1.25.0/r2-sync.md). It is no
//! script of its own: it stands in front of those that promise it, inside the
//! SHA-256 that a test pins for each of them.

/// The text (a constant of the binary).
pub const FUNCTIONS: &str = include_str!("ondisk.sh");

#[cfg(test)]
mod tests {
    use super::*;

    /// Every fixed script that waits for the disk uses these functions, and
    /// none calls `sync` in a way that can hide a failed write.
    #[test]
    fn no_script_has_a_sync_of_its_own() {
        for script in [
            crate::owed::SCRIPT,
            crate::fsaccess::SCRIPT,
            crate::fsdedup::SCRIPT,
            crate::unpack::SCRIPT,
        ] {
            let own = script.strip_prefix(FUNCTIONS).unwrap();
            for l in own.lines().filter(|l| !l.trim_start().starts_with('#')) {
                let called = l
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .any(|w| w == "sync");
                assert!(!called || l.starts_with("for t in "), "{l}");
            }
        }
        // The staged file has its own: fdatasync of one file, which every
        // implementation reports.
        assert_eq!(
            crate::fsstage::SCRIPT
                .lines()
                .filter(|l| l.contains("sync ") && !l.starts_with('#'))
                .collect::<Vec<_>>(),
            ["on_disk() { sync -d -- payload; }  # the data and the size of this one file"]
        );
    }
}
