//! Tests of named tunnel profiles (ADR 0007): loading and its file checks,
//! the cross-profile refusals, list/check/start/stop/status with a recorded
//! systemctl, the disabled and service_user refusals, init and rotate-key of
//! a named profile. No process is started except the scripted stand-in for
//! `tunnel-client doctor`; nothing contacts a network.

use super::*;
use crate::serve_profiles::{cross_check, cross_check_with, StoreFacts, Systemctl};
use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use zeroize::Zeroizing;

const KEY_MARKER: &str = "sk-SYNTHETIC-PROFILE-TEST-0123456789";

struct Env {
    d: tempfile::TempDir,
}

fn write(p: &Path, body: &str, mode: u32) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn id(n: u8) -> String {
    format!("tunnel_{:0>32}", format!("{n}abc"))
}

impl Env {
    fn new() -> Env {
        let d = tempfile::Builder::new()
            .prefix("prof-")
            .tempdir_in("/tmp")
            .unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = Env { d };
        std::fs::create_dir(e.p("tunnels")).unwrap();
        std::fs::set_permissions(e.p("tunnels"), std::fs::Permissions::from_mode(0o755)).unwrap();
        write(
            &e.p("tc"),
            "#!/bin/sh\necho 'CHECK x PASS y'\nexit 0\n",
            0o755,
        );
        write(
            &e.p("targets-a.toml"),
            "[targets.web-a]\nhost = \"a.invalid\"\nuser = \"reader\"\nknown_hosts = \"/nonexistent\"\n",
            0o644,
        );
        e
    }
    fn p(&self, n: &str) -> PathBuf {
        self.d.path().join(n)
    }
    fn dir(&self) -> ProfilesDir {
        ProfilesDir::new(Some(self.p("tunnels")))
    }
    fn key(&self, name: &str) -> PathBuf {
        let k = self.p(&format!("key-{name}"));
        if !k.exists() {
            write(&k, KEY_MARKER, 0o600);
        }
        k
    }
    /// A profile file `tunnels/<name>.toml`.
    fn profile(&self, name: &str, n: u8, extra_profile: &str, extra: &str) -> PathBuf {
        let p = self.p(&format!("tunnels/{name}.toml"));
        let body = format!(
            "[profile]\n{extra_profile}[tunnel]\nid = \"{}\"\napi_key_file = \"{}\"\nclient = \"{}\"\n[mcp]\ntargets_file = \"{}\"\n{extra}",
            id(n),
            self.key(name).display(),
            self.p("tc").display(),
            self.p("targets-a.toml").display()
        );
        write(&p, &body, 0o644);
        p
    }
}

const EXE: &str = "/usr/local/bin/sinter";

/// Records every systemctl call; answers `show` with a canned state.
#[derive(Default)]
struct RecSc {
    calls: RefCell<Vec<Vec<String>>>,
    fail: bool,
}
impl Systemctl for RecSc {
    fn run(&self, args: &[&str]) -> Result<(i32, String), SinterError> {
        self.calls
            .borrow_mut()
            .push(args.iter().map(|s| s.to_string()).collect());
        if args.first() == Some(&"show") {
            return Ok((0, "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nNRestarts=0\nExecMainStartTimestamp=Tue 2026-12-01 10:00:00 UTC\nUnitFileState=disabled\n".into()));
        }
        Ok((if self.fail { 1 } else { 0 }, String::new()))
    }
}

fn text(v: Vec<u8>) -> String {
    String::from_utf8(v).unwrap()
}

#[test]
fn several_profiles_load_and_list_without_secrets() {
    let e = Env::new();
    e.profile(
        "prod",
        1,
        "enabled = true\ndescription = \"Production\"\n",
        "",
    );
    e.profile(
        "staging",
        2,
        "enabled = true\n",
        "tools = [\"sinter_list_targets\"]\n",
    );
    e.profile("dev", 3, "", "");
    let (names, ignored) = e.dir().names().unwrap();
    assert_eq!(names, vec!["dev", "prod", "staging"]);
    assert!(ignored.is_empty());
    let p = e.dir().load("staging").unwrap();
    assert_eq!(
        p.cfg.tools.as_deref(),
        Some(&["sinter_list_targets".to_string()][..])
    );
    assert!(!e.dir().load("dev").unwrap().cfg.profile.is_enabled(true));
    let mut out = Vec::new();
    assert_eq!(list(&e.dir(), &mut out).unwrap(), 0);
    let out = text(out);
    assert!(
        out.contains("prod") && out.contains("enabled") && out.contains("-- Production"),
        "{out}"
    );
    assert!(out.contains("dev") && out.contains("disabled"), "{out}");
    assert!(
        !out.contains(KEY_MARKER) && !out.contains("key-prod"),
        "{out}"
    );
    assert!(
        !out.contains(&id(1)),
        "the full tunnel ID is shortened: {out}"
    );
}

#[test]
fn invalid_names_and_files_are_refused_or_ignored() {
    let e = Env::new();
    for bad in ["Prod", "../x", "a_b", "", "0a"] {
        assert!(
            e.dir()
                .load(bad)
                .unwrap_err()
                .message
                .contains("profile name"),
            "{bad}"
        );
    }
    write(&e.p("tunnels/Bad_Name.toml"), "x", 0o644);
    write(&e.p("tunnels/README"), "x", 0o644);
    std::fs::create_dir(e.p("tunnels/keys")).unwrap();
    let (names, ignored) = e.dir().names().unwrap();
    assert!(names.is_empty());
    assert_eq!(ignored, vec!["Bad_Name.toml"]);
    assert!(e
        .dir()
        .load("missing")
        .unwrap_err()
        .message
        .contains("no profile named missing"));
}

#[test]
fn profile_file_checks_symlink_hardlink_mode_owner_and_corruption() {
    let e = Env::new();
    let real = e.profile("prod", 1, "enabled = true\n", "");
    // A symbolic link is refused (never followed).
    std::os::unix::fs::symlink(&real, e.p("tunnels/link.toml")).unwrap();
    assert!(e
        .dir()
        .load("link")
        .unwrap_err()
        .message
        .contains("symbolic link"));
    // A second hard link is refused.
    std::fs::hard_link(&real, e.p("hard.toml")).unwrap();
    assert!(e
        .dir()
        .load("prod")
        .unwrap_err()
        .message
        .contains("hard link"));
    std::fs::remove_file(e.p("hard.toml")).unwrap();
    e.dir().load("prod").unwrap();
    // Group- or other-writable is refused.
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(e
        .dir()
        .load("prod")
        .unwrap_err()
        .message
        .contains("writable by group or others"));
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
    // The default directory rule: owned by root (this user's file is refused).
    let strict = ProfilesDir {
        path: e.p("tunnels"),
        explicit: false,
    };
    if unsafe { libc::geteuid() } != 0 {
        assert!(strict
            .load("prod")
            .unwrap_err()
            .message
            .contains("owned by root"));
    }
    // An open directory is refused, a symlinked directory too.
    std::fs::set_permissions(e.p("tunnels"), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(e
        .dir()
        .load("prod")
        .unwrap_err()
        .message
        .contains("writable by group or others"));
    std::fs::set_permissions(e.p("tunnels"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(e.p("tunnels"), e.p("tlink")).unwrap();
    assert!(ProfilesDir::new(Some(e.p("tlink")))
        .load("prod")
        .unwrap_err()
        .message
        .contains("symbolic link"));
    // Corrupt or incomplete TOML: refused, no value repeated.
    write(&real, "[tunnel]\nid = \"sk-SYNTHETIC-PASTED\nbroken", 0o644);
    let m = e.dir().load("prod").unwrap_err().message;
    assert!(!m.contains("SYNTHETIC"), "{m}");
    write(&real, "[profile]\nenabled = true\n", 0o644);
    assert!(e
        .dir()
        .load("prod")
        .unwrap_err()
        .message
        .contains("missing key \"tunnel\""));
}

fn facts(runner: &str, mcp: &str, rv: &str) -> Option<StoreFacts> {
    Some(StoreFacts {
        runner_id: Some(runner.into()),
        mcp_user: Some(mcp.into()),
        runview_group: Some(rv.into()),
        ..Default::default()
    })
}

#[test]
fn cross_profile_refusals() {
    let e = Env::new();
    e.profile(
        "prod",
        1,
        "enabled = true\nservice_user = \"tun-prod\"\n",
        "[operate]\nenabled = true\nstore = \"/var/lib/sinter-apply-prod\"\n",
    );
    e.profile(
        "staging",
        2,
        "enabled = true\nservice_user = \"tun-stg\"\n",
        "[operate]\nenabled = true\nstore = \"/var/lib/sinter-apply-staging\"\n",
    );
    let d = e.dir();
    let ps = vec![d.load("prod").unwrap(), d.load("staging").unwrap()];
    let ok = [
        facts("r1", "mcp-prod", "rv-prod"),
        facts("r2", "mcp-stg", "rv-stg"),
    ];
    assert!(cross_check(&ps, &ok).is_empty());
    // Duplicate tunnel ID.
    let mut dup = ps.clone();
    dup[1].cfg.tunnel_id = dup[0].cfg.tunnel_id.clone();
    let c = cross_check(&dup, &ok);
    assert!(c
        .iter()
        .any(|x| x.profile == "prod" && x.message.contains("same tunnel ID as profile staging")));
    assert!(c
        .iter()
        .any(|x| x.profile == "staging" && x.message.contains("same tunnel ID as profile prod")));
    // Shared key: same path, and the same file under another name.
    let mut k = ps.clone();
    k[1].cfg.api_key_file = k[0].cfg.api_key_file.clone();
    assert!(cross_check(&k, &ok)
        .iter()
        .any(|x| x.message.contains("same api_key_file")));
    std::fs::remove_file(e.p("key-staging")).unwrap();
    std::fs::hard_link(e.p("key-prod"), e.p("key-staging")).unwrap();
    assert!(cross_check(&ps, &ok)
        .iter()
        .any(|x| x.message.contains("same api_key_file")));
    std::fs::remove_file(e.p("key-staging")).unwrap();
    write(&e.p("key-staging"), KEY_MARKER, 0o600);
    // Shared store, runner_id, MCP account, runview group, service user.
    let mut st = ps.clone();
    st[1].cfg.operate_store = st[0].cfg.operate_store.clone();
    assert!(cross_check(&st, &ok)
        .iter()
        .any(|x| x.message.contains("same operate store")));
    for (f, want) in [
        (
            [facts("r1", "m1", "v1"), facts("r1", "m2", "v2")],
            "same runner_id",
        ),
        (
            [facts("r1", "m1", "v1"), facts("r2", "m1", "v2")],
            "same MCP account",
        ),
        (
            [facts("r1", "m1", "v1"), facts("r2", "m2", "v1")],
            "same runview_group",
        ),
    ] {
        assert!(
            cross_check(&ps, &f)
                .iter()
                .any(|x| x.message.contains(want)),
            "{want}"
        );
    }
    let mut su = ps.clone();
    su[1].cfg.profile.service_user = su[0].cfg.profile.service_user.clone();
    assert!(cross_check(&su, &ok)
        .iter()
        .any(|x| x.message.contains("same service_user")));
    // An unreadable executor.toml is a problem, not a silent pass.
    let unread = [
        Some(StoreFacts {
            problems: vec!["cannot read executor.toml to compare runner_id".into()],
            ..Default::default()
        }),
        facts("r2", "m2", "v2"),
    ];
    assert!(cross_check(&ps, &unread)
        .iter()
        .any(|x| x.profile == "prod" && x.message.contains("cannot read executor.toml")));
}

#[test]
fn check_all_reports_every_profile_and_one_broken_profile_hides_nothing() {
    let e = Env::new();
    e.profile("prod", 1, "enabled = true\n", "");
    e.profile("staging", 2, "enabled = true\n", "");
    write(&e.p("tunnels/broken.toml"), "[tunnel]\nnot toml", 0o644);
    let mut out = Vec::new();
    let code = check_profiles(&e.dir(), &Selection::All, Path::new(EXE), false, &mut out).unwrap();
    let out = text(out);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("profile broken: INVALID"), "{out}");
    assert!(
        out.contains("profile prod: enabled") && out.contains("profile staging: enabled"),
        "{out}"
    );
    assert_eq!(out.matches("tunnel-client doctor: OK").count(), 2, "{out}");
    assert!(!out.contains(KEY_MARKER), "{out}");
    // Duplicate tunnel IDs: both refused, both still reported.
    e.profile("staging", 1, "enabled = true\n", "");
    std::fs::remove_file(e.p("tunnels/broken.toml")).unwrap();
    let mut out = Vec::new();
    let code = check_profiles(&e.dir(), &Selection::All, Path::new(EXE), false, &mut out).unwrap();
    let out = text(out);
    assert_eq!(code, 2, "{out}");
    assert_eq!(
        out.matches("REFUSED: uses the same tunnel ID").count(),
        2,
        "{out}"
    );
    // Missing configuration file of a single profile.
    assert!(check_profiles(
        &e.dir(),
        &Selection::One("none".into()),
        Path::new(EXE),
        false,
        &mut Vec::new()
    )
    .is_err());
}

#[test]
fn start_refuses_disabled_and_cross_refused_profiles_and_never_enables() {
    let e = Env::new();
    e.profile("prod", 1, "enabled = true\n", "");
    e.profile("dev", 2, "enabled = false\n", "");
    e.profile("lab", 3, "", "");
    let sc = RecSc::default();
    let mut out = Vec::new();
    let code = start(
        &e.dir(),
        &Selection::One("dev".into()),
        Path::new(EXE),
        &sc,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, 2, "{}", text(out));
    assert!(sc.calls.borrow().is_empty(), "nothing asked of systemd");
    let mut out = Vec::new();
    let code = start(&e.dir(), &Selection::All, Path::new(EXE), &sc, &mut out).unwrap();
    let out = text(out);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        *sc.calls.borrow(),
        vec![vec![
            "start".to_string(),
            "sinter-tunnel@prod.service".into()
        ]]
    );
    assert!(
        out.contains("profile dev: skipped (disabled)")
            && out.contains("profile lab: skipped (disabled)"),
        "{out}"
    );
    assert!(!sc.calls.borrow().iter().flatten().any(|a| a == "enable"));
    // A duplicate tunnel ID: --all starts neither.
    e.profile("lab", 1, "enabled = true\n", "");
    let sc = RecSc::default();
    let mut out = Vec::new();
    assert_eq!(
        start(&e.dir(), &Selection::All, Path::new(EXE), &sc, &mut out).unwrap(),
        2
    );
    assert!(sc.calls.borrow().is_empty(), "{}", text(out));
    // systemctl failing is exit 3.
    let sc = RecSc {
        fail: true,
        ..Default::default()
    };
    assert_eq!(
        start(
            &e.dir(),
            &Selection::One("prod".into()),
            Path::new(EXE),
            &sc,
            &mut Vec::new()
        )
        .unwrap(),
        3
    );
}

#[test]
fn stop_and_status() {
    let e = Env::new();
    e.profile("prod", 1, "enabled = true\n", "");
    write(&e.p("tunnels/broken.toml"), "x = ", 0o644);
    let sc = RecSc::default();
    assert_eq!(
        stop(&Selection::One("prod".into()), &sc, &mut Vec::new()).unwrap(),
        0
    );
    // A broken or missing profile can always be stopped.
    assert_eq!(
        stop(&Selection::One("broken".into()), &sc, &mut Vec::new()).unwrap(),
        0
    );
    let mut out = Vec::new();
    assert_eq!(stop(&Selection::All, &sc, &mut out).unwrap(), 0);
    assert!(
        text(out).contains("signed"),
        "stop explains that runs need a signed cancel"
    );
    assert!(stop(&Selection::One("../x".into()), &sc, &mut Vec::new()).is_err());
    assert_eq!(
        *sc.calls.borrow(),
        vec![
            vec!["stop".to_string(), "sinter-tunnel@prod.service".into()],
            vec!["stop".to_string(), "sinter-tunnel@broken.service".into()],
            vec!["stop".to_string(), "sinter-tunnel@*.service".into()],
        ]
    );
    let sc = RecSc::default();
    let mut out = Vec::new();
    status(&e.dir(), None, &sc, &mut out).unwrap();
    let out = text(out);
    assert!(
        out.contains("profile prod: enabled")
            && out.contains("profile broken: configuration invalid"),
        "{out}"
    );
    assert_eq!(out.matches("connection: not reported").count(), 2, "{out}");
    assert!(!out.contains(KEY_MARKER));
}

#[test]
fn serve_named_refuses_disabled_root_and_another_service_user() {
    let e = Env::new();
    e.profile("dev", 1, "enabled = false\n", "");
    let err = crate::serve::serve_named(&e.dir(), "dev", None).unwrap_err();
    assert_eq!(err.kind.exit_code(), 2);
    assert!(err.message.contains("disabled"), "{}", err.message);
    e.profile("lab", 2, "", "");
    assert!(crate::serve::serve_named(&e.dir(), "lab", None)
        .unwrap_err()
        .message
        .contains("disabled"));
    // service_user names another existing account ("nobody" exists on Linux
    // and macOS): refused before anything starts.
    e.profile("prod", 3, "enabled = true\nservice_user = \"nobody\"\n", "");
    let err = crate::serve::serve_named(&e.dir(), "prod", None).unwrap_err();
    assert_eq!(err.kind.exit_code(), 2);
    if unsafe { libc::geteuid() } == 0 {
        assert!(
            err.message.contains("must not run as root"),
            "{}",
            err.message
        );
    } else {
        assert!(
            err.message.contains("runs as service_user nobody"),
            "{}",
            err.message
        );
    }
    e.profile(
        "ghost",
        4,
        "enabled = true\nservice_user = \"no-such-user-x1\"\n",
        "",
    );
    assert!(crate::serve::serve_named(&e.dir(), "ghost", None).is_err());
}

struct Tty {
    lines: Vec<String>,
    secret: Option<String>,
}
impl crate::secrets_cli::Prompter for Tty {
    fn interactive(&self) -> bool {
        true
    }
    fn read_secret(&mut self, _p: &str) -> std::io::Result<Zeroizing<String>> {
        self.secret
            .take()
            .map(Zeroizing::new)
            .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
    }
    fn read_line(&mut self, _p: &str) -> std::io::Result<String> {
        if self.lines.is_empty() {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(self.lines.remove(0))
    }
}

#[test]
fn init_and_rotate_key_of_a_named_profile() {
    if unsafe { libc::geteuid() } == 0 {
        return; // the non-root path; root needs real accounts (Linux evidence)
    }
    let e = Env::new();
    let dir = e.dir();
    let opts = InitOptions {
        config: dir.profile_path("prod"),
        key_file: None,
        client: Some(e.p("tc")),
        targets_file: Some(e.p("targets-a.toml")),
        tunnel_id: Some(id(1)),
        systemd: false,
        service_user: "sinter-tunnel".into(),
        check_online: false,
        profile: Some(("prod".into(), dir.clone())),
    };
    let mut out = Vec::new();
    let code = init(
        &opts,
        &mut Tty {
            lines: vec![],
            secret: Some(KEY_MARKER.into()),
        },
        Path::new(EXE),
        &mut out,
    )
    .unwrap();
    let out = text(out);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains(KEY_MARKER), "{out}");
    assert!(out.contains("written DISABLED"), "{out}");
    let p = dir.load("prod").unwrap();
    assert_eq!(p.cfg.profile.enabled, Some(false));
    assert_eq!(p.cfg.api_key_file, e.p("tunnels/keys/prod/runtime-key"));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    // Without a service user (this non-root path) the profile is created
    // with mode 0644 under the caller's umask, which may only take bits
    // away: 0644 under umask 022, 0600 under umask 077 (v1.18.1 P75-N03).
    // Either way it is owner-readable and -writable, has no other bit than
    // 0644 and is not group/other writable (the load check). The root path
    // sets 0644 exactly through the descriptor (`publish_new_owned`).
    let profile_mode = mode(&dir.profile_path("prod"));
    assert_eq!(profile_mode & 0o600, 0o600, "{profile_mode:o}");
    assert_eq!(profile_mode & !0o644, 0, "{profile_mode:o}");
    assert_eq!(mode(&e.p("tunnels/keys/prod/runtime-key")), 0o600);
    assert_eq!(mode(&e.p("tunnels/keys/prod")), 0o700);
    assert_eq!(mode(&e.p("tunnels/keys")), 0o755);
    assert!(!std::fs::read_to_string(dir.profile_path("prod"))
        .unwrap()
        .contains(KEY_MARKER));
    // init never replaces an existing profile.
    assert!(init(
        &opts,
        &mut Tty {
            lines: vec![],
            secret: Some(KEY_MARKER.into())
        },
        Path::new(EXE),
        &mut Vec::new()
    )
    .unwrap_err()
    .message
    .contains("already exists"));
    // rotate-key --name: replaces that profile's key only, prints no key.
    let new = "sk-SYNTHETIC-ROTATED-PROFILE-98765432";
    let mut out = Vec::new();
    let code = rotate_key_named(
        &dir,
        "prod",
        &mut Tty {
            lines: vec![],
            secret: Some(new.into()),
        },
        Path::new(EXE),
        false,
        &mut out,
    )
    .unwrap();
    let out = text(out);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(e.p("tunnels/keys/prod/runtime-key")).unwrap(),
        new
    );
    assert!(!out.contains(new) && !out.contains(KEY_MARKER), "{out}");
    // A hard-linked key is refused for a named profile.
    std::fs::hard_link(e.p("tunnels/keys/prod/runtime-key"), e.p("alias-key")).unwrap();
    assert!(rotate_key_named(
        &dir,
        "prod",
        &mut Tty {
            lines: vec![],
            secret: Some(new.into())
        },
        Path::new(EXE),
        false,
        &mut Vec::new()
    )
    .unwrap_err()
    .message
    .contains("hard link"));
}

#[test]
fn dropin_names_the_service_user_only() {
    let d = render_dropin("prod", "sinter-tun-prod").unwrap();
    assert!(
        d.contains("[Service]\nUser=sinter-tun-prod\nGroup=sinter-tun-prod\n"),
        "{d}"
    );
    assert!(!d.contains("ExecStart"), "the template carries ExecStart");
    assert!(render_dropin("Prod", "x").is_err());
    assert!(render_dropin("prod", "Bad User").is_err());
}

#[test]
fn shipped_templates_render_without_placeholders() {
    let t = render_template_unit(Path::new(EXE)).unwrap();
    assert!(
        t.contains("ExecStart=/usr/local/bin/sinter serve --name %i"),
        "{t}"
    );
    assert!(t.contains("Restart=on-failure") && t.contains("RestartPreventExitStatus=2"));
    assert!(t.contains("StartLimitIntervalSec=300") && t.contains("StartLimitBurst=5"));
    assert!(t.contains("[Install]\nWantedBy=multi-user.target"));
    assert!(!t
        .lines()
        .any(|l| !l.starts_with('#') && l.contains("<SINTER_BIN>")));
    assert!(render_template_unit(Path::new("/opt/my tools/sinter")).is_err());
    // The legacy unit is unchanged: still no [Install] section.
    assert!(!UNIT_TEMPLATE.lines().any(|l| l.trim() == "[Install]"));
}

/// Audit M-3: the rule that decides whether root may run a profile's client.
#[test]
fn root_runs_a_client_only_if_root_alone_controls_it() {
    let d = tempfile::tempdir().unwrap();
    let base = d.path().canonicalize().unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let me = unsafe { libc::geteuid() };
    let bin = base.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let tc = bin.join("tc");
    write(&tc, "#!/bin/sh\n", 0o755);
    let real = client_controlled_by(&tc, me, Some(&base)).unwrap();
    assert_eq!(real, std::fs::canonicalize(&tc).unwrap());
    // Owned by someone else (here: a uid that is not the file's owner).
    let e = client_controlled_by(&tc, me + 1, Some(&base)).unwrap_err();
    assert!(e.contains("is not owned by"), "{e}");
    // A group-writable directory on the path.
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(client_controlled_by(&tc, me, Some(&base))
        .unwrap_err()
        .contains("writable by group"));
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A group-writable file.
    std::fs::set_permissions(&tc, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(client_controlled_by(&tc, me, Some(&base)).is_err());
    std::fs::set_permissions(&tc, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A symbolic link whose target sits in an open directory.
    let open = base.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    write(&open.join("tc2"), "#!/bin/sh\n", 0o755);
    std::os::unix::fs::symlink(open.join("tc2"), bin.join("link")).unwrap();
    assert!(client_controlled_by(&bin.join("link"), me, Some(&base))
        .unwrap_err()
        .contains("writable by group or others"));
    assert!(client_controlled_by(Path::new("rel/tc"), me, None).is_err());
}

fn pin(host: &str, sha: char) -> crate::operate::hostlock::Pin {
    crate::operate::hostlock::Pin {
        store: "s".into(),
        target: "t".into(),
        host: host.into(),
        port: 22,
        host_key_sha256: sha.to_string().repeat(64),
    }
}

/// Audit M-2 and L-1: check --all refuses stores with different host lock
/// directories, one host name pinned with two keys, and (default profiles
/// directory) two profiles whose keys belong to one account.
#[test]
fn cross_check_refuses_lock_dir_pin_and_account_sharing() {
    let e = Env::new();
    e.profile("prod", 1, "enabled = true\n", "");
    e.profile("staging", 2, "enabled = true\n", "");
    let d = e.dir();
    let ps = vec![d.load("prod").unwrap(), d.load("staging").unwrap()];
    let f = |dir: &str, pins: Vec<crate::operate::hostlock::Pin>, r: &str, m: &str| {
        Some(StoreFacts {
            runner_id: Some(r.into()),
            mcp_user: Some(m.into()),
            runview_group: Some(format!("rv-{m}")),
            host_lock_dir: Some(PathBuf::from(dir)),
            pins,
            problems: vec![],
        })
    };
    let ok = [
        f("/l", vec![pin("db.example", 'a')], "r1", "m1"),
        f(
            "/l",
            vec![pin("db.example", 'a'), pin("other", 'b')],
            "r2",
            "m2",
        ),
    ];
    assert!(
        cross_check(&ps, &ok).is_empty(),
        "{:?}",
        cross_check(&ps, &ok)
    );
    let dirs = [f("/l", vec![], "r1", "m1"), f("/other", vec![], "r2", "m2")];
    let c = cross_check(&ps, &dirs);
    assert_eq!(
        c.iter()
            .filter(|x| x.message.contains("another host_lock_dir"))
            .count(),
        2,
        "{c:?}"
    );
    let pins = [
        f("/l", vec![pin("db.example", 'a')], "r1", "m1"),
        f("/l", vec![pin("db.example", 'c')], "r2", "m2"),
    ];
    let c = cross_check(&ps, &pins);
    assert!(
        c.iter().any(|x| x.profile == "prod"
            && x.message
                .contains("db.example:22 is pinned with different host keys")),
        "{c:?}"
    );
    assert!(c.iter().any(|x| x.profile == "staging"), "{c:?}");
    // Both keys are owned by this user: refused only for the default
    // (root-owned) profiles directory, where each profile has its account.
    assert!(cross_check_with(&ps, &[None, None], false).is_empty());
    let strict = cross_check_with(&ps, &[None, None], true);
    assert_eq!(
        strict
            .iter()
            .filter(|x| x.message.contains("same account"))
            .count(),
        2,
        "{strict:?}"
    );
}
