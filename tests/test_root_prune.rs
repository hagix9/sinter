// Housekeeping of $HOME/.sinter-tests: roots of ended test processes are
// removed, roots of live processes, other names and symbolic links are kept.
mod common;

use std::path::Path;

#[test]
fn test_root_names_are_parsed_strictly() {
    assert_eq!(common::test_root_pid("a-int-whole-32545-0"), Some(32545));
    assert_eq!(common::test_root_pid("drift-10675-2"), Some(10675));
    assert_eq!(common::test_root_pid("mh-abc123"), None);
    assert_eq!(common::test_root_pid("x-12-"), None);
    assert_eq!(common::test_root_pid("-12-3"), None);
    assert_eq!(common::test_root_pid("x-0-3"), None);
    assert_eq!(common::test_root_pid("x-1a-3"), None);
    assert_eq!(common::test_root_pid("plain"), None);
}

#[test]
fn only_roots_of_ended_processes_are_pruned() {
    let container = tempfile::tempdir().unwrap();
    let c = container.path();
    // A pid that has ended: a child we started and reaped.
    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    // A live process other than this one (the own pid is skipped separately).
    let mut sleeper = std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let live = sleeper.id();
    let own = std::process::id();
    let mk = |name: &str| {
        std::fs::create_dir(c.join(name)).unwrap();
        std::fs::write(c.join(name).join("f"), b"x").unwrap();
    };
    mk(&format!("ended-{dead}-0"));
    mk(&format!("live-{live}-1"));
    mk(&format!("own-{own}-3"));
    mk("mh-unrelated");
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("keep"), b"x").unwrap();
    std::os::unix::fs::symlink(outside.path(), c.join(format!("link-{dead}-2"))).unwrap();

    common::prune_finished_test_roots(c);
    let _ = sleeper.kill();
    let _ = sleeper.wait();

    let exists = |name: &str| Path::new(&c.join(name)).symlink_metadata().is_ok();
    assert!(
        !exists(&format!("ended-{dead}-0")),
        "root of an ended process must be removed"
    );
    assert!(
        exists(&format!("live-{live}-1")),
        "root of a live process must stay"
    );
    assert!(
        exists(&format!("own-{own}-3")),
        "root of this process must stay"
    );
    assert!(exists("mh-unrelated"), "other names must stay");
    assert!(
        exists(&format!("link-{dead}-2")),
        "a symbolic link must not be removed"
    );
    assert!(
        outside.path().join("keep").exists(),
        "the link target must be untouched"
    );
}
