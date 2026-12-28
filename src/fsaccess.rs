//! The fixed script that checks sudoers and sshd_config files and puts a sudoers
//! file in place (DESIGN §40.14).
//!
//! Like `fsbackup` it is a limited exception to the argv-only command contract
//! (DESIGN §20): the script is the constant [`SCRIPT`], never built at run
//! time, every varying value is an argument, and a test pins its SHA-256.

/// The shell that runs the script.
pub const PROGRAM: &str = "/bin/sh";

/// The script text (a constant of the binary).
pub const SCRIPT: &str = concat!(include_str!("ondisk.sh"), include_str!("fsaccess.sh"));

/// SHA-256 of [`SCRIPT`], pinned by a test: the script is reviewed as a whole.
pub const SCRIPT_SHA256: &str = "dda0c9dc0b4138e043ff6eb2131ae40c189e7aeef830e3f54d6e3c77e8a91567";

/// Nothing was changed.
pub const EXIT_REJECT: i32 = 3;
/// The previous file is back.
pub const EXIT_PUT_BACK: i32 = 4;
/// What is in place is said, but it is not known to be on the disk.
pub const EXIT_UNWRITTEN: i32 = 6;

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

/// What visudo of sudo-rs (Ubuntu 26.04) says in fixed words about content
/// the original sudo accepts, and what is told instead. The words of a checker
/// are never repeated, since they can quote the file; these texts are ours.
const SUDO_RS: &[(&str, &str)] = &[
    (
        "missing line terminator at end of file",
        "it needs a newline at the end of the last line",
    ),
    (
        "regular expressions are not supported",
        "it has no regular expressions",
    ),
    (
        "expected path to binary",
        "a command must be ALL, an alias or an absolute path, and it has no regular expressions",
    ),
    (
        "wildcards are not allowed in command arguments",
        "it has no wildcards in the arguments of a command, except a last argument that is only *",
    ),
    (
        "digest specifications are not supported",
        "it has no digests of commands (sha224: and so on)",
    ),
    ("netgroups are not supported", "it has no netgroups (+name)"),
    (
        "hosts cannot be specified using an IPv4 address",
        "it has no hosts named by address",
    ),
    (
        "this tag is ignored by sudo-rs",
        "it has no tags for logs and mail (LOG_INPUT, LOG_OUTPUT, MAIL and so on)",
    ),
    (
        "SELinux role based access control",
        "it has no SELinux roles and types (ROLE, TYPE)",
    ),
    (
        "is not supported by sudo-rs",
        "it has no TIMEOUT, NOTBEFORE, NOTAFTER, CHROOT and INTERCEPT",
    ),
    (
        "garbage at end of line",
        "there is something after the end of a line, for example the CR of Windows line ends",
    ),
    (
        "stream did not contain valid UTF-8",
        "the file must be UTF-8",
    ),
];

/// Settings of the original sudo (sudoers(5) of 1.9.17) that sudo-rs 0.2.13
/// does not know. Only such a name is repeated in a message.
const SUDO_ONLY_SETTINGS: &str = "admin_flag authenticate authfail_message badpass_message \
    case_insensitive_group case_insensitive_user closefrom closefrom_override cmddenial_message \
    command_timeout compress_io env_file exec_background exempt_group fast_glob fdexec group_plugin \
    ignore_audit_errors ignore_iolog_errors ignore_local_sudoers ignore_logfile_errors \
    ignore_unknown_defaults intercept intercept_allow_setid intercept_authenticate intercept_type \
    intercept_verify iolog_dir iolog_file iolog_flush iolog_group iolog_mode iolog_user \
    lecture_file lecture_status_dir listpw log_allowed log_denied log_exit_status log_format \
    log_host log_input log_output log_passwords log_server_cabundle log_server_keepalive \
    log_server_peer_cert log_server_peer_key log_server_timeout log_server_verify log_servers \
    log_stderr log_stdin log_stdout log_subcmds log_ttyin log_ttyout log_year logfile loglinelen \
    long_otp_prompt mail_all_cmnds mail_always mail_no_host mail_no_perms mail_no_user mailerflags \
    mailfrom mailsub mailto maxseq netgroup_tuple pam_acct_mgmt pam_login_service pam_rhost \
    pam_ruser pam_service pam_session pam_setcred pam_silent passprompt passprompt_override \
    passprompt_regex path_info preserve_groups requiretty restricted_env_file role root_sudo \
    runas_allow_unknown_id runas_check_shell runas_default runaspw runchroot runcwd selinux \
    set_home set_logname set_utmp shell_noargs stay_setuid sudoedit_checkdir sudoedit_follow \
    sudoers_locale syslog syslog_badpri syslog_goodpri syslog_maxlen syslog_pid timestamp_type \
    timestampdir timestampowner tty_tickets type use_loginclass use_netgroups user_command_timeouts \
    utmp_runas";

/// [`SUDO_RS`] and [`SUDO_ONLY_SETTINGS`] as the script reads them: per line
/// the words of visudo, a tab, and what is told.
pub fn hints() -> &'static str {
    static HINTS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HINTS.get_or_init(|| {
        let fixed = SUDO_RS
            .iter()
            .map(|(says, told)| format!("{says}\t{told}\n"));
        let settings = SUDO_ONLY_SETTINGS.split_ascii_whitespace().map(|s| {
            format!(
                "unknown setting: '{s}'\tit does not know the setting {s} of the original sudo\n"
            )
        });
        fixed.chain(settings).collect()
    })
}

/// Why visudo refused, when it is that of sudo-rs and the cause is a known
/// difference from the original sudo.
pub fn sudo_rs_reason(said: &str) -> Option<String> {
    hints()
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .find(|(says, _)| said.contains(says))
        .map(|(_, told)| format!("the visudo of this host is that of sudo-rs: {told}"))
}

/// The command line of one operation.
pub fn argv(op: &str, rest: &[&str]) -> Vec<String> {
    ["-c", SCRIPT, "sh", op, hints()]
        .iter()
        .chain(rest)
        .map(|s| s.to_string())
        .collect()
}

/// The arguments as the command log records them (see `fsbackup`).
pub fn loggable_arg(arg: &str) -> Option<String> {
    if arg == hints() {
        return Some("[fsaccess: what visudo of sudo-rs says]".to_string());
    }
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
    fn a_refusal_of_sudo_rs_is_explained_without_its_own_words() {
        let said =
            "visudo: x:1:10: syntax error: unknown setting: 'logfile'\nDefaults logfile=/SECRET\n";
        let told = sudo_rs_reason(said).unwrap();
        assert!(
            told.contains("sudo-rs: it does not know the setting logfile"),
            "{told}"
        );
        assert!(!told.contains("SECRET"));
        // A name that is no setting of sudo may be anything: not repeated.
        assert_eq!(
            sudo_rs_reason("syntax error: unknown setting: 'hunter2'"),
            None
        );
        assert_eq!(sudo_rs_reason("x:1:4: syntax error\nlogfile\n"), None);
        let end = sudo_rs_reason("syntax error: missing line terminator at end of file");
        assert!(end.unwrap().contains("newline at the end"));
        for l in hints().lines() {
            assert_eq!(l.matches('\t').count(), 1, "{l}");
        }
        assert!(
            argv("check", &["x"])
                .iter()
                .filter_map(|a| loggable_arg(a))
                .count()
                == 2
        );
    }

    /// What `tool` of the script says about a checker `name` that fails with
    /// `says`. The function is taken out of the script: as a whole it runs as
    /// root only.
    fn why(name: &str, says: &str) -> String {
        let from = SCRIPT.find("\ntool() {").unwrap();
        let tool = &SCRIPT[from..from + SCRIPT[from..].find("\n}\n").unwrap() + 3];
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join(name);
        std::fs::write(&program, format!("cat << 'E' >&2\n{says}\nE\nexit 1\n")).unwrap();
        // macOS has no timeout(1).
        let text = format!(
            "set -u\nhints=$1\ntimeout() {{ shift 3; sh \"$@\"; }}{tool}tool \"$2\" -x || printf %s \"$why\"\n"
        );
        let o = std::process::Command::new(PROGRAM)
            .args(["-c", &text, "sh", hints()])
            .arg(&program)
            .output()
            .unwrap();
        assert!(o.stderr.is_empty(), "{:?}", o);
        String::from_utf8(o.stdout).unwrap()
    }

    #[test]
    fn only_visudo_is_explained_with_sudo_rs() {
        for (says, told) in hints().lines().filter_map(|l| l.split_once('\t')) {
            if says.starts_with("unknown setting") && !says.contains("'logfile'") {
                continue;
            }
            let said = format!("/x: line 7: {says}");
            assert_eq!(
                why("visudo", &said),
                format!(
                    "exit status 1, line 7; the visudo of this host is that of sudo-rs: {told}"
                )
            );
            for other in ["sshd", "setpriv", "sudo"] {
                assert_eq!(why(other, &said), "exit status 1, line 7", "{other}");
            }
        }
        assert_eq!(why("visudo", "syntax error"), "exit status 1");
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
