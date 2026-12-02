//! Writing executable test stubs without a writable descriptor in the test
//! process (v1.18.0, `docs/design/v1.18.0/release-hardening.md` §5, V117-L29).
//!
//! Linux refuses `execve(2)` with `ETXTBSY` while any open file description of
//! the file is open for writing. A test that writes a stub with
//! `std::fs::write` (or `File::create`) and then runs it races with every other
//! thread of the same test binary that starts a process meanwhile: the new
//! child gets a copy of the writer's descriptor and keeps it until its own
//! `execve` (`O_CLOEXEC` acts only then), so the stub's `execve` can fail even
//! after the test closed its descriptor. Renaming a finished file does not help
//! (the inherited descriptor follows the inode).
//!
//! These helpers write the file in a separate, short-lived `/bin/sh` process
//! (`cat > path`) and wait for it to exit: the test process never opens the
//! stub for writing, so a process it starts before, during or after the write
//! has nothing to inherit. The mode is set afterwards with `chmod(2)` on the
//! path, which opens nothing.
//!
//! One file, std only, shared by the library unit tests (`src/lib.rs`,
//! `#[cfg(test)]`), the root integration tests and the gateway tests through
//! `#[path]`. No retry and no sleep: a failure of the writer is a test failure.
#![allow(dead_code)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Writes `body` to `path` (created or truncated) in a separate process and
/// sets mode 0755.
pub fn write_executable(path: impl AsRef<Path>, body: impl AsRef<[u8]>) {
    write_executable_mode(path, body, 0o755)
}

/// Writes `body` to `path` (created or truncated) in a separate process and
/// sets `mode`. Use it for every file a test (or the code under test) will
/// `execve`, also when the mode is deliberately not executable.
pub fn write_executable_mode(path: impl AsRef<Path>, body: impl AsRef<[u8]>, mode: u32) {
    let path = path.as_ref();
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 077 && exec cat > \"$1\"")
        .arg("exec-stub-writer")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("start the stub writer for {}: {e}", path.display()));
    {
        let mut stdin = child.stdin.take().expect("stub writer stdin");
        stdin
            .write_all(body.as_ref())
            .unwrap_or_else(|e| panic!("send the stub {} to its writer: {e}", path.display()));
    }
    let status = child
        .wait()
        .unwrap_or_else(|e| panic!("wait for the stub writer of {}: {e}", path.display()));
    assert!(
        status.success(),
        "the stub writer for {} failed: {status}",
        path.display()
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod {:o} {}: {e}", mode, path.display()));
}
