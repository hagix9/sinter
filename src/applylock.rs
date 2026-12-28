//! The lock of one apply on its target host (docs/design/v1.24.0/apply-lock.md).
//!
//! One fixed script ([`SCRIPT`], the limited exception of DESIGN §20) runs on the target for as long as the
//! apply does, holds `flock` on a file there and keeps a record of the run. The controller tells it before every
//! command that one starts and afterwards that it has ended, so that a cut connection never looks like a finished
//! run. This module holds the script, its answers and what a refusal says; the executors keep the process.

use crate::error::SinterError;
use crate::executor::ExecRequest;

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";

/// The script text (a constant of the binary).
pub const SCRIPT: &str = include_str!("applylock.sh");

/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "a3d8b80a876fb4de268585e52e1f34efd0d5a05597091738e43c0537f5c44d94";

/// What the lock does and does not exclude, shown by `--help`. The
/// documentation and the Skill say the same words (`tests/host_lock_statement.rs`).
pub const LIMITS: &str = "\
The host lock is not complete mutual exclusion:
- Runs as root exclude each other. Runs of the same ordinary account exclude each other.
- While a run as root is active, a run that an ordinary account starts later is refused as a rule.
- A run as root that starts while an ordinary account's run is active is NOT excluded.
- Runs of different ordinary accounts do NOT exclude each other.
- The lock was added in v1.25.0: an older Sinter is not detected, in either direction.
- Other tools and manual work are not excluded.";

/// The directory of root's lock. `/run` is empty after a restart.
pub const ROOT_DIR: &str = "/run/sinter-apply";

/// The longest `--host-lock-wait`.
pub const MAX_WAIT_SECS: u32 = 3600;

/// `error.code` of a refusal, and of a lock lost during the run.
pub const BUSY: &str = "host_lock_busy";
pub const UNFINISHED: &str = "host_lock_unfinished";
pub const UNAVAILABLE: &str = "host_lock_unavailable";
pub const UNSAFE: &str = "host_lock_unsafe";
pub const LOST: &str = "host_lock_lost";

/// Where the script looks. Constant outside of tests.
#[derive(Debug, Clone)]
pub struct Places {
    pub path: String,
    pub proc_dir: String,
    pub cgroup: String,
    pub machine_id: String,
    pub root_dir: String,
    /// `None`: `.sinter-apply` in the home directory of the run.
    pub account_dir: Option<String>,
}

impl Default for Places {
    fn default() -> Self {
        Places {
            path: "/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            proc_dir: "/proc".to_string(),
            cgroup: "/sys/fs/cgroup".to_string(),
            machine_id: "/etc/machine-id".to_string(),
            root_dir: ROOT_DIR.to_string(),
            account_dir: None,
        }
    }
}

/// How one apply wants its lock.
#[derive(Debug, Clone)]
pub struct Request {
    /// Named in the record and in the refusal another run gets.
    pub run_id: String,
    /// How long to wait for a run that is active; 0 does not wait.
    pub wait_secs: u32,
    /// `--allow-no-host-lock`: run without a lock where the target cannot
    /// give one. A busy, unfinished or unsafe lock is refused all the same.
    pub allow_unavailable: bool,
    pub places: Places,
}

impl Request {
    pub fn new(run_id: impl Into<String>) -> Self {
        Request {
            run_id: run_id.into(),
            wait_secs: 0,
            allow_unavailable: false,
            places: Places::default(),
        }
    }

    pub fn wait(mut self, secs: u32) -> Self {
        self.wait_secs = secs.min(MAX_WAIT_SECS);
        self
    }

    pub fn allow_unavailable(mut self, on: bool) -> Self {
        self.allow_unavailable = on;
        self
    }

    /// The command that takes and holds the lock.
    pub(crate) fn command(&self, home: &str) -> ExecRequest {
        let p = &self.places;
        let account = p
            .account_dir
            .clone()
            .unwrap_or_else(|| format!("{}/.sinter-apply", home.trim_end_matches('/')));
        let mut req = ExecRequest::new(PROGRAM).args([
            "-c",
            SCRIPT,
            "sh",
            &p.path,
            &p.proc_dir,
            &p.cgroup,
            &p.machine_id,
            &p.root_dir,
            &account,
            &self.run_id,
            &self.wait_secs.to_string(),
        ]);
        req.env = crate::resources::baseline_env(home.to_string());
        req
    }
}

/// An earlier run that was cut off and of which nothing is left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Previous {
    pub run: String,
    /// `restart`, `session-ended` or `commands-ended`.
    pub proof: String,
}

/// The run a refusal names. A field the target could not tell is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Other {
    pub run: Option<String>,
    pub pid: Option<u32>,
    /// Seconds since 1970, on the target's clock.
    pub since: Option<u64>,
}

/// What the script answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Held(Option<Previous>),
    Busy(Other),
    Unfinished(Other),
    /// An ordinary account's run, and a root run is active (`true`) or its
    /// end is not known.
    Root(bool, Other),
    Refused(String),
}

const PREFIX: &str = "SINTER-LOCK ";

/// The text after the prefix, if `line` is an answer.
pub(crate) fn answer_text(line: &str) -> Option<&str> {
    line.trim_end_matches(['\r', '\n']).strip_prefix(PREFIX)
}

fn word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn other(f: &[&str]) -> Option<Other> {
    let [run, pid, at] = f else { return None };
    if *run == "-" && *pid == "-" && *at == "-" {
        return Some(Other::default());
    }
    Some(Other {
        run: word(run).then(|| run.to_string())?.into(),
        pid: Some(pid.parse().ok()?),
        since: Some(at.parse().ok()?),
    })
}

/// Read an answer (without the prefix). `None`: not one of the script's.
pub fn parse(text: &str) -> Option<Answer> {
    let f: Vec<&str> = text.split(' ').collect();
    Some(match (f[0], &f[1..]) {
        ("HELD", []) => Answer::Held(None),
        ("HELD", [run, proof])
            if word(run) && ["restart", "session-ended", "commands-ended"].contains(proof) =>
        {
            Answer::Held(Some(Previous {
                run: run.to_string(),
                proof: proof.to_string(),
            }))
        }
        ("BUSY", rest) => Answer::Busy(other(rest)?),
        ("UNFINISHED", ["active" | "cut" | "left", rest @ ..]) => Answer::Unfinished(other(rest)?),
        ("ROOT", [state @ ("active" | "cut" | "left"), rest @ ..]) => {
            Answer::Root(*state == "active", other(rest)?)
        }
        ("REFUSED", [why]) if word(why) => Answer::Refused(why.to_string()),
        _ => return None,
    })
}

/// What happened to the lock of a run that has one, for its report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostLockReport {
    pub previous: Option<Previous>,
    /// Why the run went on without a lock (`--allow-no-host-lock`).
    pub unavailable: Option<String>,
    pub end: LockEnd,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LockEnd {
    /// Released, and no command of the run is left.
    #[default]
    Released,
    /// Released, but the end of a command is not known: the record stays.
    Kept,
    /// Lost, or its release was not confirmed.
    Lost,
}

impl HostLockReport {
    /// Whether there is anything to say about it.
    pub fn notable(&self) -> bool {
        *self != HostLockReport::default()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "state": match (&self.unavailable, self.end) {
                (Some(_), _) => "none",
                (None, LockEnd::Released) => "released",
                (None, LockEnd::Kept) => "unfinished",
                (None, LockEnd::Lost) => "lost",
            },
            "reason": self.unavailable,
            "previous": self.previous.as_ref().map(|p| serde_json::json!({
                "run": p.run,
                "proof": p.proof,
            })),
        })
    }

    /// Said before the first change.
    pub fn notes_before(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(p) = &self.previous {
            out.push(format!(
                "an earlier apply or restore on this host (run {}) was cut off; nothing of it is running any more ({}). Its result is not known: a handler it had not run yet is made up for where the host has a record of it and this recipe notifies it",
                p.run,
                match p.proof.as_str() {
                    "restart" => "the host was restarted",
                    "session-ended" => "its login session has ended",
                    _ => "its commands have ended",
                }
            ));
        }
        if let Some(why) = &self.unavailable {
            out.push(format!(
                "this run has no lock on the host ({why}; --allow-no-host-lock): nothing keeps another apply from changing the host at the same time"
            ));
        }
        out
    }

    /// Said after the run.
    pub fn notes_after(&self) -> Vec<String> {
        match self.end {
            LockEnd::Released => Vec::new(),
            LockEnd::Kept => vec![
                "how a command of this run ended is not known, so the host stays marked: the next apply is refused until nothing of this run is left there".to_string(),
            ],
            LockEnd::Lost => vec![
                "the lock on the host was lost, or its release was not confirmed: another apply may have changed the host at the same time, so the result of this run is indeterminate".to_string(),
            ],
        }
    }
}

fn describe(o: &Other) -> String {
    match (&o.run, o.pid, o.since) {
        (Some(run), Some(pid), Some(at)) => format!(
            "run {}, started {}, process {} on the target",
            run,
            crate::backup::utc_stamp(at),
            pid
        ),
        _ => "its record could not be read".to_string(),
    }
}

fn coded(code: &'static str, message: String) -> SinterError {
    let mut e = SinterError::connect(format!("{code}: {message}; nothing was changed"));
    e.code = Some(code);
    e
}

/// The `why` of an [`unavailable`] error, for the note of a run that goes on.
pub(crate) fn reason_of(e: &SinterError) -> String {
    e.message
        .split_once("a lock (")
        .and_then(|(_, r)| r.split_once("), so another apply"))
        .map_or_else(|| e.message.clone(), |(why, _)| why.to_string())
}

/// The error of a target that cannot give a lock.
pub(crate) fn unavailable(why: &str) -> SinterError {
    coded(
        UNAVAILABLE,
        format!(
            "the target cannot give this apply a lock ({why}), so another apply at the same time could not be noticed. Make the lock possible, or accept that risk for one run with --allow-no-host-lock"
        ),
    )
}

/// What the run does with an answer: hold the lock, or refuse.
pub(crate) fn decide(
    answer: Answer,
    record: &str,
) -> std::result::Result<Option<Previous>, SinterError> {
    let way = |record: &str| {
        format!("check on the target that nothing of it is running, then remove {record} there (a restart of the host also clears it), and try again")
    };
    Err(match answer {
        Answer::Held(p) => return Ok(p),
        Answer::Busy(o) => coded(
            BUSY,
            format!(
                "another apply or restore is active on this host ({}). Try again when it has ended, or wait for it with --host-lock-wait SECONDS. If its controller is gone, end that process on the target",
                describe(&o)
            ),
        ),
        Answer::Unfinished(o) => coded(
            UNFINISHED,
            format!(
                "an earlier apply or restore on this host was cut off and a command of it may still be running ({}); {}",
                describe(&o),
                way(record)
            ),
        ),
        Answer::Root(true, o) => coded(
            BUSY,
            format!(
                "an apply or restore as root is active on this host, or was cut off ({}). Try again when it has ended",
                describe(&o)
            ),
        ),
        Answer::Root(false, o) => coded(
            UNFINISHED,
            format!(
                "an apply or restore as root on this host was cut off and a command of it may still be running ({}); as root, {}",
                describe(&o),
                way(&format!("{ROOT_DIR}/apply.run"))
            ),
        ),
        Answer::Refused(why) => match why.as_str() {
            w if w.starts_with("missing-") => {
                unavailable(&format!("it has no `{}`", &w["missing-".len()..]))
            }
            "no-boot-id" => unavailable("its boot id cannot be read"),
            "no-parent-directory" => unavailable("the directory for the lock does not exist"),
            "cannot-create-directory" | "cannot-open-lock" | "cannot-write-record" => {
                unavailable("the lock cannot be written there")
            }
            "flock-failed" => unavailable("flock does not work there"),
            _ => coded(
                UNSAFE,
                format!(
                    "the lock on the target is not as Sinter makes it ({why}; {}). Its directory must be a real directory of the run's account that nobody else can write to, below one of the same kind. Look at what is there, remove it, and apply again",
                    record.rsplit_once('/').map_or(record, |(d, _)| d)
                ),
            ),
        },
    })
}

/// Where the record of a run is, for a message. The account's file name has
/// a digest only the target knows.
pub(crate) fn record_path(root: bool, home: &str) -> String {
    if root {
        format!("{ROOT_DIR}/apply.run")
    } else {
        format!("{}/.sinter-apply/apply-*.run", home.trim_end_matches('/'))
    }
}

/// The error of a change that was not made because the lock is gone.
pub(crate) fn lost() -> SinterError {
    let mut e = SinterError::indeterminate(format!(
        "{LOST}: the lock of this run on the host is gone, so another apply may be changing the host; no further change is made. Look at the host before the next apply"
    ));
    e.code = Some(LOST);
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_script_is_the_reviewed_one() {
        let hex: String = Sha256::digest(SCRIPT.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, SCRIPT_SHA256);
    }

    #[test]
    fn every_value_is_an_argument() {
        let r = Request::new("run-1").wait(99_999).command("/home/a b/");
        assert_eq!(r.args[1], SCRIPT);
        assert_eq!(
            r.args[2..],
            [
                "sh",
                "/usr/sbin:/usr/bin:/sbin:/bin",
                "/proc",
                "/sys/fs/cgroup",
                "/etc/machine-id",
                "/run/sinter-apply",
                "/home/a b/.sinter-apply",
                "run-1",
                "3600"
            ]
        );
    }

    #[test]
    fn only_the_answers_of_the_script_are_understood() {
        assert_eq!(parse("HELD"), Some(Answer::Held(None)));
        assert!(matches!(
            parse("HELD r-1 restart"),
            Some(Answer::Held(Some(_)))
        ));
        assert_eq!(parse("BUSY - - -"), Some(Answer::Busy(Other::default())));
        for bad in [
            "",
            "HELD ",
            "HELD r-1",
            "HELD r-1 luck",
            "held",
            "HELD r-1 restart x",
            "BUSY",
            "BUSY r x 1",
            "BUSY r;id 1 1",
            "UNFINISHED r 1 1",
            "ROOT gone r 1 1",
            "REFUSED",
            "REFUSED a b",
            "RELEASED",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(answer_text("SINTER-LOCK HELD\r\n"), Some("HELD"));
        assert_eq!(answer_text("Welcome\n"), None);
    }

    #[test]
    fn a_refusal_changes_nothing_and_has_a_code() {
        for (text, code) in [
            ("BUSY r-1 7 1766600000", BUSY),
            ("BUSY - - -", BUSY),
            ("UNFINISHED cut r-1 7 1766600000", UNFINISHED),
            ("ROOT active r-1 7 1766600000", BUSY),
            ("ROOT cut r-1 7 1766600000", UNFINISHED),
            ("REFUSED missing-flock", UNAVAILABLE),
            ("REFUSED no-parent-directory", UNAVAILABLE),
            ("REFUSED unsafe-directory", UNSAFE),
            ("REFUSED unsafe-record", UNSAFE),
            ("REFUSED lock-replaced", UNSAFE),
        ] {
            let e = decide(parse(text).unwrap(), "/run/sinter-apply/apply.run").unwrap_err();
            assert_eq!(e.code, Some(code), "{text}");
            assert_eq!(e.kind, ErrorKind::Connect, "{text}");
            assert!(e.message.starts_with(code), "{}", e.message);
            assert!(e.message.ends_with("nothing was changed"), "{}", e.message);
        }
        let e = lost();
        assert_eq!((e.code, e.kind), (Some(LOST), ErrorKind::Indeterminate));
    }
}
