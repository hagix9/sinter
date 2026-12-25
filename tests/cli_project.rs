//! The project file, recipe search, layered variables and exclusions through the
//! real binary (DESIGN §40). No test needs a reachable host: hosts point at closed
//! ports and `ssh` is a script that records every call, so a test can tell that
//! nothing was resolved or attempted. Nothing here ever runs on the local target:
//! the phases that could are checked by what they refuse before that.
#![cfg(unix)]

mod common;
#[path = "common/exec_stub.rs"]
mod exec_stub;

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FREE: &str =
    "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /srv/a, content: x }\n";
const WEB: &str = "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: a\n    type: file\n    with: { path: /srv/a, content: x }\n";
const PHASES: [&str; 3] = ["plan", "audit", "apply"];
const CANARY: &str = "PROJECT_CANARY_DO_NOT_PRINT";

struct Fx {
    dir: tempfile::TempDir,
}

fn set_mode(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Fx {
    fn new() -> Self {
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
        };
        set_mode(f.dir.path(), 0o755);
        f.mkdir("fakebin");
        let ssh = f.path("fakebin/ssh");
        exec_stub::write_executable(
            &ssh,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'hostname 127.0.0.1\\n'\nexit 0\n",
                f.path("fakebin/ssh.log").display()
            ),
        );
        set_mode(&ssh, 0o755);
        f.mkdir("work");
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
        set_mode(&self.path(rel), 0o755);
    }

    fn write(&self, rel: &str, body: &str) -> String {
        let p = self.path(rel);
        std::fs::write(&p, body).unwrap();
        set_mode(&p, 0o644);
        p.display().to_string()
    }

    fn inventory(&self, rel: &str) -> String {
        let ports = common::ClosedPorts::reserve(2);
        self.write(
            rel,
            &format!(
                "hosts:\n  web01: {{ address: 127.0.0.1, port: {}, user: u }}\n  db01: {{ address: 127.0.0.1, port: {}, user: u }}\ngroups:\n  web:\n    hosts: [web01]\n  db:\n    hosts: [db01]\n",
                ports.port(0),
                ports.port(1)
            ),
        )
    }

    fn run_in(&self, dir: &str, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.path("fakebin").display(),
            std::env::var("PATH").unwrap()
        );
        Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(self.path(dir))
            .env("PATH", path)
            .env("NO_COLOR", "1")
            .env("SINTER_PROGRESS", "never")
            .output()
            .unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in("work", args)
    }

    fn ssh_calls(&self) -> usize {
        std::fs::read_to_string(self.path("fakebin/ssh.log"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{e}: {} / {}", text(&o.stdout), text(&o.stderr)))
}

fn code(o: &Output, want: i32, ctx: &str) {
    assert_eq!(
        o.status.code(),
        Some(want),
        "{ctx}: {} / {}",
        text(&o.stdout),
        text(&o.stderr)
    );
}

#[test]
fn without_a_project_file_nothing_is_added() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    let o = f.run(&["validate", "r.yaml", "--format", "json"]);
    code(&o, 0, "json");
    let d = json(&o);
    assert!(d.get("resolved").is_none() && d.get("skips").is_none());
    assert!(text(&o.stderr).is_empty(), "{}", text(&o.stderr));
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 0, "text");
    assert_eq!(
        text(&o.stdout),
        "ok: 1 resource(s), 0 handler(s), 0 var(s)\n"
    );
}

#[test]
fn the_project_file_of_the_current_directory_is_used_and_shown() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    let cfg = f.write("work/sinter.yaml", "version: 1\n");
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 0, "text");
    let out = text(&o.stdout);
    // Sinter shows the file it found from the working directory, whose path
    // the OS reports with symbolic links resolved (on macOS the temporary
    // directory /var/folders/... is /private/var/folders/...): expect the real
    // path of the same file (v1.19.0 L-03).
    let real = std::fs::canonicalize(&cfg).unwrap();
    assert!(
        out.contains(&format!("config: {} (auto-detected)", real.display())),
        "{out}"
    );
    assert!(out.contains("recipe: r.yaml (as given)"), "{out}");
    let o = f.run(&["validate", "r.yaml", "--format", "json"]);
    let d = json(&o);
    assert_eq!(d["resolved"]["config"]["source"], "detected");
    assert_eq!(d["resolved"]["recipe"]["via"], "given");
    assert!(
        text(&o.stderr).contains("config:"),
        "stdout stays one document"
    );
}

#[test]
fn neither_parents_nor_the_recipes_directory_are_searched() {
    let f = Fx::new();
    f.write(
        "sinter.yaml",
        "version: 1\nthis is: not valid for a project\n",
    );
    f.mkdir("elsewhere");
    f.write("elsewhere/sinter.yaml", "not: valid\n");
    let r = f.write("elsewhere/r.yaml", FREE);
    let o = f.run(&["validate", &r]);
    code(&o, 0, "a file above or next to the recipe is not looked at");
    assert!(!text(&o.stdout).contains("config:"));
}

#[test]
fn a_named_file_is_used_from_anywhere_and_its_paths_are_relative_to_it() {
    let f = Fx::new();
    f.mkdir("proj/recipes");
    f.write("proj/recipes/r.yaml", WEB);
    f.inventory("proj/hosts.yaml");
    let cfg = f.write(
        "proj/custom.yaml",
        "version: 1\nrecipe_paths: [recipes]\ninventory: hosts.yaml\n",
    );
    let o = f.run(&[
        "validate", "--config", &cfg, "r.yaml", "web01", "--format", "json",
    ]);
    code(&o, 0, "");
    let d = json(&o);
    assert_eq!(d["resolved"]["config"]["source"], "explicit");
    assert_eq!(d["resolved"]["recipe"]["via"], "recipe_paths");
    assert!(d["resolved"]["recipe"]["path"]
        .as_str()
        .unwrap()
        .ends_with("proj/recipes/r.yaml"));
    assert_eq!(d["resolved"]["inventory"]["source"], "project");
    assert_eq!(d["inventory_source"], "project");
    assert_eq!(f.ssh_calls(), 0);
    // A file that does not exist is an error, not "no project".
    let o = f.run(&["validate", "--config", "nope.yaml", "r.yaml"]);
    code(&o, 2, "");
}

#[test]
fn no_config_ignores_a_broken_file_and_excludes_config() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    f.write("work/sinter.yaml", "broken: [");
    code(
        &f.run(&["validate", "r.yaml"]),
        2,
        "a bad file never means no project",
    );
    code(&f.run(&["validate", "r.yaml", "--no-config"]), 0, "");
    code(
        &f.run(&["validate", "r.yaml", "--no-config", "--config", "x"]),
        2,
        "",
    );
}

#[test]
fn a_detected_file_is_held_to_the_detection_rules() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    let p = f.write("work/sinter.yaml", "version: 1\n");
    set_mode(Path::new(&p), 0o666);
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("writable by group or others"),
        "{}",
        text(&o.stderr)
    );
    set_mode(Path::new(&p), 0o644);
    set_mode(&f.path("work"), 0o777);
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("its directory is writable"),
        "{}",
        text(&o.stderr)
    );
    set_mode(&f.path("work"), 0o755);
    f.write("work/sinter.toml", "version = 1\n");
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("several project files"),
        "{}",
        text(&o.stderr)
    );
    std::fs::remove_file(f.path("work/sinter.toml")).unwrap();
    std::fs::remove_file(&p).unwrap();
    f.write("real.yaml", "version: 1\n");
    symlink(f.path("real.yaml"), &p).unwrap();
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("symbolic link"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn a_recipe_is_found_once_or_the_run_stops() {
    let f = Fx::new();
    f.mkdir("work/recipes");
    f.mkdir("shared");
    f.write("shared/s.yaml", FREE);
    f.write("work/recipes/r.yaml", FREE);
    f.write(
        "work/sinter.yaml",
        &format!(
            "version: 1\nrecipe_paths: [{}, ./recipes]\n",
            f.path("shared").display()
        ),
    );
    // Found in another directory than the current one.
    let o = f.run(&["validate", "s.yaml", "--format", "json"]);
    code(&o, 0, "");
    assert_eq!(json(&o)["resolved"]["recipe"]["via"], "recipe_paths");
    // In the current directory and in a search directory: not picked.
    f.write("work/r.yaml", FREE);
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "");
    assert!(text(&o.stderr).contains("ambiguous"), "{}", text(&o.stderr));
    // A path settles it, and is never searched for.
    code(&f.run(&["validate", "./r.yaml"]), 0, "");
    code(&f.run(&["validate", "recipes/r.yaml"]), 0, "");
    // Not found: no other recipe, and no extension.
    let o = f.run(&["validate", "nope.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("was not found"),
        "{}",
        text(&o.stderr)
    );
    code(&f.run(&["validate", "s"]), 2, "");
    code(
        &f.run(&["validate", "./s.yaml"]),
        2,
        "a path is not searched for",
    );
}

#[test]
fn a_shared_recipe_directory_brings_no_inventory() {
    let f = Fx::new();
    f.mkdir("shared");
    f.write("shared/r.yaml", WEB);
    f.inventory("shared/hosts.yaml");
    f.write(
        "work/sinter.yaml",
        &format!(
            "version: 1\nrecipe_paths: [{}]\n",
            f.path("shared").display()
        ),
    );
    let o = f.run(&["validate", "r.yaml", "web01"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("no inventory"),
        "{}",
        text(&o.stderr)
    );
    // The current directory is where it is looked for.
    f.inventory("work/hosts.yaml");
    let o = f.run(&["validate", "r.yaml", "web01", "--format", "json"]);
    code(&o, 0, "");
    assert_eq!(json(&o)["inventory_source"], "detected");
}

#[test]
fn the_command_line_wins_over_the_project_file() {
    let f = Fx::new();
    f.write("work/r.yaml", WEB);
    f.inventory("work/project-hosts.yaml");
    let other = f.inventory("other-hosts.yaml");
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: project-hosts.yaml\nbackup: { directory: /var/backups/p }\n",
    );
    let o = f.run(&[
        "validate",
        "r.yaml",
        "web01",
        "--inventory",
        &other,
        "--format",
        "json",
    ]);
    code(&o, 0, "");
    let d = json(&o);
    assert_eq!(d["inventory"], other);
    assert_eq!(d["inventory_source"], "explicit");
    assert_eq!(d["resolved"]["backup_directory"], "/var/backups/p");
    // There is no option to override it: the store is read in the recipe or here.
    code(
        &f.run(&["validate", "r.yaml", "--backup-dir", "/var/backups/c"]),
        2,
        "",
    );
    // --host means that host: the project's inventory is not in the way.
    let o = f.run(&["validate", "r.yaml", "--host", "h1", "--format", "json"]);
    code(&o, 0, "");
    assert!(json(&o)["resolved"]["inventory"].is_null());
}

#[test]
fn an_apply_naming_no_host_never_reaches_machines_because_of_a_project_file() {
    let f = Fx::new();
    f.write("work/r.yaml", WEB);
    f.inventory("work/hosts.yaml");
    f.write("work/sinter.yaml", "version: 1\ninventory: hosts.yaml\n");
    let o = f.run(&["apply", "r.yaml", "--no-ssh-config"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("allow_implicit_apply"),
        "{}",
        text(&o.stderr)
    );
    // Naming them is enough, and so is saying so in the file; read-only phases go on.
    code(
        &f.run(&["apply", "r.yaml", "web01", "--no-ssh-config"]),
        3,
        "",
    );
    code(
        &f.run(&["apply", "r.yaml", "--limit", "web01", "--no-ssh-config"]),
        3,
        "",
    );
    code(&f.run(&["plan", "r.yaml", "--no-ssh-config"]), 3, "");
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: hosts.yaml\nallow_implicit_apply: true\n",
    );
    code(&f.run(&["apply", "r.yaml", "--no-ssh-config"]), 3, "");
}

/// H-1: the inventory a project file names may say no more than a detected one
/// (DESIGN §39.3, §40.1). A `known_hosts` of its own would let a cloned
/// repository satisfy strict host key verification for a host of its choosing.
#[test]
fn a_project_inventory_may_not_bring_its_own_known_hosts_or_relative_keys() {
    let f = Fx::new();
    f.write("work/r.yaml", WEB);
    f.write("work/kh", "");
    f.write("work/v.yaml", "{}\n");
    let ports = common::ClosedPorts::reserve(1);
    let with = |extra: &str| {
        f.write(
            "work/hosts.yaml",
            &format!(
                "hosts:\n  web01: {{ address: 127.0.0.1, port: {}, user: u{extra} }}\ngroups:\n  web:\n    hosts: [web01]\n",
                ports.port(0)
            ),
        )
    };
    let refused = |o: &Output, what: &str, ctx: &str| {
        code(o, 2, ctx);
        let e = text(&o.stderr);
        assert!(
            e.contains("inventory named by the project file") && e.contains(what),
            "{ctx}: {e}"
        );
    };
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: hosts.yaml\nallow_implicit_apply: true\n",
    );
    for (extra, what) in [
        (", known_hosts: ./kh", "sets known_hosts"),
        (", identity_files: [keys/id]", "relative identity_files"),
    ] {
        with(extra);
        // Every way a run reads the project's inventory: a selector, --limit,
        // all the recipes' targets, and the variables gate.
        for args in [
            &["validate", "r.yaml", "web01"][..],
            &["plan", "r.yaml", "web01", "--no-ssh-config"],
            &["audit", "r.yaml", "--limit", "web01", "--no-ssh-config"],
            &["plan", "r.yaml", "--no-ssh-config"],
            &["apply", "r.yaml", "--no-ssh-config"],
            &["validate", "r.yaml", "--vars-file", "v.yaml"],
        ] {
            refused(&f.run(args), what, &format!("{extra} {args:?}"));
        }
        // A project file named with --config is held to the same rule.
        let cfg = f.write(
            "elsewhere.yaml",
            &format!(
                "version: 1\ninventory: {}\n",
                f.path("work/hosts.yaml").display()
            ),
        );
        refused(
            &f.run(&["validate", "--config", &cfg, "r.yaml", "web01"]),
            what,
            &format!("{extra} --config"),
        );
        // Named on the command line, the same file is the user's choice.
        code(
            &f.run(&[
                "validate",
                "--no-config",
                "--inventory",
                "hosts.yaml",
                "r.yaml",
                "web01",
            ]),
            0,
            &format!("{extra} --inventory"),
        );
    }
    // Without those fields the project inventory works as before.
    with("");
    code(&f.run(&["validate", "r.yaml", "web01"]), 0, "plain");
    assert_eq!(f.ssh_calls(), 0, "nothing was contacted");
}

#[test]
fn a_name_that_does_not_resolve_never_falls_back_to_the_local_target() {
    let f = Fx::new();
    f.write("work/free.yaml", FREE);
    f.write("work/web.yaml", WEB);
    f.inventory("work/hosts.yaml");
    f.write("work/sinter.yaml", "version: 1\ninventory: hosts.yaml\n");
    for phase in PHASES {
        // A selector naming nothing.
        let o = f.run(&[phase, "web.yaml", "ghost", "--no-ssh-config"]);
        code(&o, 2, phase);
        let o = f.run(&[phase, "web.yaml", "@ghost", "--no-ssh-config"]);
        code(&o, 2, phase);
        // A recipe without targets and no selector, in a project with hosts.
        let o = f.run(&[phase, "free.yaml", "--no-ssh-config"]);
        code(&o, 2, phase);
        assert!(!text(&o.stdout).contains("== free"), "{}", text(&o.stdout));
        // An unreachable host is a failed connection, not a local run.
        let o = f.run(&[
            phase,
            "web.yaml",
            "web01",
            "--no-ssh-config",
            "--format",
            "json",
        ]);
        code(&o, 3, phase);
        assert_eq!(json(&o)["executions"][0]["target"]["name"], "web01");
    }
}

#[test]
fn a_default_target_never_applies_without_being_allowed() {
    let f = Fx::new();
    f.write("work/r.yaml", WEB);
    f.inventory("work/hosts.yaml");
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: hosts.yaml\ndefault_target: \"@web\"\n",
    );
    let o = f.run(&["apply", "r.yaml"]);
    code(&o, 2, "");
    assert!(
        text(&o.stderr).contains("allow_implicit_apply"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(f.ssh_calls(), 0);
    // Read-only phases use it, and say so.
    let o = f.run(&["validate", "r.yaml", "--format", "json"]);
    code(&o, 0, "");
    let d = json(&o);
    assert_eq!(d["selector"], serde_json::json!(["@web"]));
    assert_eq!(d["resolved"]["default_target"], true);
    let o = f.run(&["plan", "r.yaml", "--no-ssh-config"]);
    code(&o, 3, "plan reaches the host of the default target");
    assert!(
        text(&o.stdout).contains("default_target of the project file"),
        "{}",
        text(&o.stdout)
    );
    // Naming the hosts is always enough.
    let o = f.run(&["apply", "r.yaml", "web01", "--no-ssh-config"]);
    code(&o, 3, "");
    // Stated in the file, apply may use it too.
    f.write(
        "work/sinter.yaml",
        "version: 1\ninventory: hosts.yaml\ndefault_target: \"@web\"\nallow_implicit_apply: true\n",
    );
    code(&f.run(&["apply", "r.yaml", "--no-ssh-config"]), 3, "");
}

#[test]
fn variables_layer_project_files_then_the_command_line() {
    let f = Fx::new();
    f.write(
        "work/r.yaml",
        "version: 1\nvars:\n  root: { value: /srv }\nresources:\n  - id: a\n    type: directory\n    with: { path: \"{{ vars.root }}/a\" }\n",
    );
    f.write("work/common.yaml", "version: 1\nvars: { root: /c }\n");
    f.write("work/more.yaml", "version: 1\nvars: { root: /d }\n");
    f.write(
        "work/sinter.yaml",
        "version: 1\nvars_files: [common.yaml]\n",
    );
    let o = f.run(&[
        "validate",
        "r.yaml",
        "--vars-file",
        "more.yaml",
        "--format",
        "json",
    ]);
    code(&o, 0, "");
    let d = json(&o);
    let files = d["resolved"]["vars_files"].as_array().unwrap();
    assert!(files[0].as_str().unwrap().ends_with("common.yaml"));
    assert_eq!(files[1], "more.yaml");
    assert_eq!(d["variables"]["files"].as_array().unwrap().len(), 2);
    assert!(d["variables"].get("file").is_none());
    // --no-config leaves only the command line's, in the established shape.
    let o = f.run(&[
        "validate",
        "r.yaml",
        "--no-config",
        "--vars-file",
        "more.yaml",
        "--format",
        "json",
    ]);
    assert_eq!(json(&o)["variables"]["file"], "more.yaml");
}

#[test]
fn unknown_variables_warn_typos_stop_and_values_stay_out() {
    let f = Fx::new();
    f.write(
        "work/r.yaml",
        "version: 1\nvars:\n  app_root: { value: /srv }\nresources:\n  - id: a\n    type: directory\n    with: { path: \"{{ vars.app_root }}/a\" }\n",
    );
    let other = f.write(
        "work/other.yaml",
        &format!("version: 1\nvars: {{ another_recipes_port: \"{CANARY}\" }}\n"),
    );
    let o = f.run(&["validate", "r.yaml", "--vars-file", &other]);
    code(&o, 0, "");
    let err = text(&o.stderr);
    assert!(
        err.contains("warning:") && err.contains("another_recipes_port"),
        "{err}"
    );
    assert!(!err.contains(CANARY) && !text(&o.stdout).contains(CANARY));
    let o = f.run(&[
        "validate",
        "r.yaml",
        "--vars-file",
        &other,
        "--format",
        "json",
    ]);
    let d = json(&o);
    assert_eq!(d["vars_warnings"].as_array().unwrap().len(), 1);
    assert!(!d.to_string().contains(CANARY));
    code(
        &f.run(&["validate", "r.yaml", "--vars-file", &other, "--strict-vars"]),
        2,
        "",
    );
    f.write("work/sinter.yaml", "version: 1\nstrict_vars: true\n");
    code(
        &f.run(&["validate", "r.yaml", "--vars-file", &other]),
        2,
        "",
    );
    std::fs::remove_file(f.path("work/sinter.yaml")).unwrap();
    // Swapped letters and a different case or separator cannot be anything else.
    for typo_name in ["app_roto", "APP_ROOT"] {
        let typo = f.write(
            "work/typo.yaml",
            &format!("version: 1\nvars: {{ {typo_name}: \"{CANARY}\" }}\n"),
        );
        let o = f.run(&["validate", "r.yaml", "--vars-file", &typo]);
        code(&o, 2, typo_name);
        let err = text(&o.stderr);
        assert!(err.contains("did you mean app_root?"), "{err}");
        assert!(!err.contains(CANARY), "{err}");
    }
    // A hyphen is not a variable name at all: refused, the value not shown.
    let hyphen = f.write(
        "work/typo.yaml",
        &format!("version: 1\nvars: {{ app-root: \"{CANARY}\" }}\n"),
    );
    let o = f.run(&["validate", "r.yaml", "--vars-file", &hyphen]);
    code(&o, 2, "hyphen");
    assert!(!text(&o.stderr).contains(CANARY));
    // One or two edits may be another recipe's real variable: a warning with the
    // hint, an error only when strict.
    let near = f.write(
        "work/near.yaml",
        &format!("version: 1\nvars: {{ app_rot: \"{CANARY}\" }}\n"),
    );
    let o = f.run(&["validate", "r.yaml", "--vars-file", &near]);
    code(&o, 0, "");
    let err = text(&o.stderr);
    assert!(
        err.contains("warning:") && err.contains("did you mean app_root?"),
        "{err}"
    );
    assert!(!err.contains(CANARY), "{err}");
    code(
        &f.run(&["validate", "r.yaml", "--vars-file", &near, "--strict-vars"]),
        2,
        "",
    );
}

#[test]
fn only_the_current_directory_is_looked_at_and_above_it_only_a_note() {
    let f = Fx::new();
    f.mkdir("work/sub");
    f.write("work/r.yaml", FREE);
    f.write("work/sub/r.yaml", FREE);
    // Each name is found, and two are never chosen between.
    for name in ["sinter.yaml", "sinter.yml"] {
        f.write(&format!("work/{name}"), "version: 1\n");
        let o = f.run(&["validate", "r.yaml"]);
        code(&o, 0, name);
        assert!(text(&o.stdout).contains(&format!("{name} (auto-detected)")));
        std::fs::remove_file(f.path(&format!("work/{name}"))).unwrap();
    }
    f.write("work/sinter.toml", "version = 1\n");
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 0, "toml");
    assert!(text(&o.stdout).contains("sinter.toml (auto-detected)"));
    f.write("work/sinter.yaml", "version: 1\n");
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 2, "two candidates");
    assert!(text(&o.stderr).contains("several project files"));
    std::fs::remove_file(f.path("work/sinter.toml")).unwrap();
    // The name RC2 used means nothing any more.
    std::fs::remove_file(f.path("work/sinter.yaml")).unwrap();
    f.write("work/sinter.project.yaml", "not: [valid\n");
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 0, "the old name");
    assert!(!text(&o.stdout).contains("config:"));
    std::fs::remove_file(f.path("work/sinter.project.yaml")).unwrap();
    // A file above is not read, however broken, and is named on stderr only.
    f.write(
        "work/sinter.yaml",
        &format!("inventory: {CANARY}: [invalid\n"),
    );
    let o = f.run_in("work/sub", &["validate", "r.yaml"]);
    code(&o, 0, "above");
    let err = text(&o.stderr);
    assert!(
        err.contains("note:") && err.contains("is not used"),
        "{err}"
    );
    assert!(
        !err.contains(CANARY) && !text(&o.stdout).contains("config:"),
        "{err}"
    );
    // JSON stays one document on stdout.
    let o = f.run_in("work/sub", &["validate", "r.yaml", "--format", "json"]);
    let _ = json(&o);
    // Told not to look, it says nothing.
    let o = f.run_in("work/sub", &["validate", "r.yaml", "--no-config"]);
    code(&o, 0, "no-config");
    assert!(!text(&o.stderr).contains("note:"));
    // An explicit file keeps any name, and its paths are relative to it.
    std::fs::remove_file(f.path("work/sinter.yaml")).unwrap();
    f.mkdir("conf");
    f.write(
        "conf/my-project.yaml",
        "version: 1\nvars_files: [./v.yaml]\n",
    );
    f.write("conf/v.yaml", "version: 1\n");
    let o = f.run_in(
        "work/sub",
        &[
            "validate",
            "r.yaml",
            "--config",
            &f.path("conf/my-project.yaml").display().to_string(),
        ],
    );
    code(&o, 0, "--config");
    assert!(text(&o.stdout).contains("v.yaml"));
}

#[test]
fn a_recipe_called_sinter_yaml_is_explained_and_can_still_run() {
    let f = Fx::new();
    f.write("work/sinter.yaml", FREE);
    for phase in ["validate", "plan", "audit", "apply"] {
        let o = f.run(&[phase, "sinter.yaml"]);
        code(&o, 2, phase);
        let err = text(&o.stderr);
        assert!(
            err.contains("Is this a recipe?") && err.contains("--no-config"),
            "{err}"
        );
    }
    assert_eq!(f.ssh_calls(), 0);
    code(&f.run(&["validate", "sinter.yaml", "--no-config"]), 0, "");
}

#[test]
fn a_shared_variables_file_works_across_the_recipes_of_a_project() {
    let f = Fx::new();
    // db.yaml uses db_host, web.yaml uses web_host and web_port; a typo of db.yaml's
    // file would have read the other names as typos before.
    std::fs::create_dir(f.path("work/recipes")).unwrap();
    set_mode(&f.path("work/recipes"), 0o755);
    f.write(
        "work/recipes/db.yaml",
        "version: 1\nvars:\n  db_host: { value: a }\nresources:\n  - id: a\n    type: directory\n    with: { path: \"/srv/{{ vars.db_host }}\", state: present }\n",
    );
    f.write(
        "work/recipes/web.yaml",
        "version: 1\nvars:\n  web_host: { value: a }\n  web_port: { value: 1 }\n  db_port: { value: 1 }\nresources: []\n",
    );
    f.write("work/recipes/broken.yaml", "a: b: c: [\n");
    let common = f.write(
        "work/common.yaml",
        &format!(
            "version: 1\nvars: {{ db_host: b, db_port: 5432, web_host: \"{CANARY}\", web_port: 80, unowned: 1 }}\n"
        ),
    );
    f.write(
        "work/sinter.yaml",
        "version: 1\nrecipe_paths: [./recipes]\n",
    );
    let o = f.run(&["validate", "db.yaml", "--vars-file", &common]);
    code(&o, 0, "");
    let err = text(&o.stderr);
    // The broken recipe costs nothing; the only warning is the name nobody declares.
    assert!(!err.contains("db_port") && !err.contains("web_"), "{err}");
    assert!(err.contains("unowned"), "{err}");
    assert!(!err.contains(CANARY), "{err}");
    // Strict: every name must be used by this run.
    code(
        &f.run(&[
            "validate",
            "db.yaml",
            "--vars-file",
            &common,
            "--strict-vars",
        ]),
        2,
        "",
    );
    // A required variable and a wrong type of a used one still stop the run.
    let wrong = f.write("work/wrong.yaml", "version: 1\nvars: { db_host: 5 }\n");
    code(
        &f.run(&["validate", "db.yaml", "--vars-file", &wrong]),
        2,
        "",
    );
}

#[test]
fn a_store_path_is_checked_on_every_phase_before_anything_runs() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    for phase in ["validate", "plan", "audit", "apply"] {
        for bad in ["rel/dir", "/a/../b", "/"] {
            f.write(
                "work/s.yaml",
                &format!(
                    "version: 1\nbackup:\n  directory: {bad}\n  paths: [/etc/x]\nresources: []\n"
                ),
            );
            let o = f.run(&[phase, "s.yaml"]);
            code(&o, 2, &format!("{phase} {bad}"));
        }
    }
    f.write(
        "work/sinter.yaml",
        "version: 1\nbackup: { directory: rel }\n",
    );
    code(&f.run(&["validate", "r.yaml"]), 2, "");
}

const BUNDLE_WEB: &str = "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: base\n    type: file\n    with: { path: /srv/b, content: x }\n  - id: conf\n    type: file\n    depends_on: [base]\n    with: { path: /srv/c, content: x }\n  - id: both\n    type: file\n    with: { path: /srv/d, content: x }\n";
const BUNDLE_DB: &str = "version: 1\ntargets:\n  groups: [db]\nresources:\n  - id: both\n    type: file\n    with: { path: /srv/e, content: x }\n";

fn bundle(f: &Fx) -> String {
    f.write("work/web.yaml", BUNDLE_WEB);
    f.write("work/db.yaml", BUNDLE_DB);
    f.inventory("work/hosts.yaml");
    f.write(
        "work/stack.yaml",
        "version: 1\nrecipes: [web.yaml, db.yaml]\n",
    )
}

#[test]
fn exclusions_are_shown_and_reported_with_their_reason() {
    let f = Fx::new();
    let b = bundle(&f);
    let o = f.run(&[
        "validate",
        &b,
        "--skip-recipe",
        "db",
        "--skip-resource",
        "web/conf",
    ]);
    code(&o, 0, "");
    let out = text(&o.stdout);
    assert!(out.contains("Included:\n  web/base\n  web/both\n"), "{out}");
    assert!(out.contains("db/*"), "{out}");
    assert!(out.contains("web/conf"), "{out}");
    assert!(out.contains("SKIPPED_BY_USER"), "{out}");
    assert!(out.contains("Blocked dependencies:\n  none\n"), "{out}");
    assert!(out.contains("PARTIAL_VALIDATE:"), "{out}");
    assert!(!out.contains('\x1b'), "NO_COLOR: {out:?}");
    let o = f.run(&["validate", &b, "--skip-recipe", "db", "--format", "json"]);
    let d = json(&o);
    assert_eq!(d["skips"]["partial"], true);
    assert_eq!(d["skips"]["excluded"][0]["reason"], "SKIPPED_BY_USER");
    assert_eq!(d["skips"]["excluded"][0]["recipe"], "db");
}

#[test]
fn what_cannot_run_stops_before_any_host_in_every_phase() {
    let f = Fx::new();
    let b = bundle(&f);
    let inv = f.path("work/hosts.yaml").display().to_string();
    let cases: &[(&[&str], &str)] = &[
        (&["--skip-recipe", "nope"], "no such recipe"),
        (&["--skip-resource", "nope"], "no recipe of this run"),
        (&["--skip-resource", "both"], "several recipes have this id"),
        (&["--skip-resource", "web/base"], "web/conf depends on base"),
        (
            &["--skip-recipe", "web", "--skip-recipe", "db"],
            "nothing to run",
        ),
    ];
    for phase in ["plan", "audit", "apply", "validate"] {
        for (extra, says) in cases {
            let mut args = vec![phase, &b, "--inventory", &inv];
            args.extend_from_slice(extra);
            let o = f.run(&args);
            code(&o, 2, &format!("{phase} {extra:?}"));
            assert!(
                text(&o.stderr).contains(says),
                "{says}: {}",
                text(&o.stderr)
            );
        }
    }
    assert_eq!(f.ssh_calls(), 0, "nothing was resolved");
    let o = f.run(&[
        "audit",
        &b,
        "--inventory",
        &inv,
        "--audit-policy",
        "strict",
        "--skip-recipe",
        "db",
    ]);
    code(&o, 2, "");
    assert!(text(&o.stderr).contains("strict"), "{}", text(&o.stderr));
}

#[test]
fn a_blocked_edge_is_shown_in_the_preview_too() {
    let f = Fx::new();
    let b = bundle(&f);
    let o = f.run(&["validate", &b, "--skip-resource", "web/base"]);
    code(&o, 2, "");
    let out = text(&o.stdout);
    assert!(out.contains("web/conf depends on base  BLOCKED"), "{out}");
}

#[test]
fn an_excluded_recipe_has_no_execution_and_its_only_host_is_not_resolved() {
    let f = Fx::new();
    let b = bundle(&f);
    let inv = f.path("work/hosts.yaml").display().to_string();
    let o = f.run(&[
        "plan",
        &b,
        "--inventory",
        &inv,
        "--skip-recipe",
        "db",
        "--format",
        "json",
    ]);
    code(&o, 3, "the web host is closed");
    let d = json(&o);
    let ex = d["executions"].as_array().unwrap();
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0]["recipe"], "web");
    assert_eq!(ex[0]["target"]["name"], "web01");
    assert_eq!(f.ssh_calls(), 1, "only web01 went through ssh -G");
    let o = f.run(&["plan", "-d", &b, "--inventory", &inv, "--skip-recipe", "db"]);
    let out = text(&o.stdout);
    assert!(out.contains("SKIPPED_BY_USER   recipe not run"), "{out}");
    assert!(out.contains("PARTIAL_PLAN:"), "{out}");
}

#[test]
fn an_excluded_recipe_is_still_validated() {
    let f = Fx::new();
    f.write("work/good.yaml", FREE);
    f.write("work/bad.yaml", "version: 1\nresources: 3\n");
    let b = f.write(
        "work/stack.yaml",
        "version: 1\nrecipes: [good.yaml, bad.yaml]\n",
    );
    code(&f.run(&["validate", &b, "--skip-recipe", "bad"]), 2, "");
}

#[test]
fn a_required_variable_stops_the_run_without_contact() {
    let f = Fx::new();
    let inv = f.inventory("work/hosts.yaml");
    f.write(
        "work/r.yaml",
        "version: 1\ntargets:\n  groups: [web]\nvars:\n  need: { value: x, required: true }\n",
    );
    let e = f.write("work/e.yaml", "version: 1\n");
    for phase in PHASES {
        let o = f.run(&[phase, "r.yaml", "--inventory", &inv, "--vars-file", &e]);
        code(&o, 2, phase);
        assert!(
            text(&o.stderr).contains("variable need is required"),
            "{}",
            text(&o.stderr)
        );
    }
    assert_eq!(f.ssh_calls(), 0);
}

// --- v1.19.0 V19-UX-02: typed defaults ---------------------------------------

fn ssh_log(f: &Fx) -> Vec<String> {
    std::fs::read_to_string(f.path("fakebin/ssh.log"))
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

#[test]
fn connection_defaults_yield_to_the_command_line_and_the_inventory() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    f.write("work/web.yaml", WEB);
    f.inventory("work/hosts.yaml");
    // Closed loopback ports: an attempted connection is refused at once.
    // The inventory's hosts use the first two; the defaults get others.
    let ports = common::ClosedPorts::reserve(4);
    let (dp, cp) = (ports.port(2).to_string(), ports.port(3).to_string());
    f.write(
        "work/sinter.yaml",
        &format!("version: 1\ndefaults:\n  user: deploy\n  port: {dp}\n"),
    );
    // A single host: the defaults are what `ssh -G` is asked about.
    let o = f.run(&["plan", "-d", "r.yaml", "--host", "127.0.0.1"]);
    let log = ssh_log(&f);
    let want = format!("-G -l deploy -p {dp} -- 127.0.0.1");
    assert!(log.contains(&want), "{log:?}");
    assert!(
        text(&o.stdout).contains(&format!(
            "defaults: user=deploy, port={dp} (defaults of the project file; an option on the command line wins, and an inventory host's own user and port)"
        )),
        "{}",
        text(&o.stdout)
    );
    // The command line wins.
    let _ = std::fs::remove_file(f.path("fakebin/ssh.log"));
    let o = f.run(&[
        "plan",
        "-d",
        "r.yaml",
        "--host",
        "127.0.0.1",
        "-u",
        "other",
        "-p",
        &cp,
    ]);
    let want = format!("-G -l other -p {cp} -- 127.0.0.1");
    assert!(ssh_log(&f).contains(&want), "{:?}", ssh_log(&f));
    assert!(
        !text(&o.stdout).contains("defaults:"),
        "{}",
        text(&o.stdout)
    );
    // An inventory host's own user and port win over the defaults.
    let _ = std::fs::remove_file(f.path("fakebin/ssh.log"));
    f.run(&["plan", "web.yaml", "web01", "--inventory", "hosts.yaml"]);
    let log = ssh_log(&f);
    let g: Vec<&String> = log.iter().filter(|l| l.starts_with("-G")).collect();
    assert_eq!(g.len(), 1, "{log:?}");
    assert!(g[0].starts_with("-G -l u -p "), "{log:?}");
    assert!(!g[0].contains(&format!("-p {dp} ")), "{log:?}");
    // --no-config drops them.
    let _ = std::fs::remove_file(f.path("fakebin/ssh.log"));
    f.run(&[
        "plan",
        "r.yaml",
        "--host",
        "127.0.0.1",
        "-p",
        &cp,
        "--no-config",
    ]);
    let log = ssh_log(&f);
    assert!(log.iter().all(|l| !l.contains("deploy")), "{log:?}");
}

#[test]
fn no_ssh_config_and_format_defaults() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    let ports = common::ClosedPorts::reserve(1);
    f.write(
        "work/sinter.yaml",
        &format!(
            "version: 1\ndefaults:\n  no_ssh_config: true\n  format: json\n  port: {}\n",
            ports.port(0)
        ),
    );
    // JSON by default; the defaults are named in `resolved` and on stderr.
    let o = f.run(&["validate", "r.yaml"]);
    code(&o, 0, "json default");
    let d = json(&o);
    assert_eq!(d["resolved"]["defaults"]["format"], "json");
    assert_eq!(d["resolved"]["defaults"]["no_ssh_config"], "true");
    assert!(
        text(&o.stderr).contains("no_ssh_config=true, format=json"),
        "{}",
        text(&o.stderr)
    );
    // An explicit --format wins, also when it names the built-in default.
    let o = f.run(&["validate", "r.yaml", "--format", "text"]);
    code(&o, 0, "explicit text");
    assert!(
        text(&o.stdout).starts_with("config: "),
        "{}",
        text(&o.stdout)
    );
    assert!(
        text(&o.stdout).contains("no_ssh_config=true (defaults"),
        "{}",
        text(&o.stdout)
    );
    // No `ssh -G` with the no_ssh_config default.
    let _ = std::fs::remove_file(f.path("fakebin/ssh.log"));
    let o = f.run(&["plan", "r.yaml", "--host", "127.0.0.1"]);
    code(&o, 3, "closed port");
    // With JSON (the default here) the resolved lines go to stderr.
    assert!(!text(&o.stdout).contains("config:"), "{}", text(&o.stdout));
    assert!(text(&o.stderr).contains("config:"), "{}", text(&o.stderr));
    assert!(
        ssh_log(&f).iter().all(|l| !l.starts_with("-G")),
        "{:?}",
        ssh_log(&f)
    );
    // An invalid --format is still refused before anything else.
    code(
        &f.run(&["plan", "r.yaml", "--format", "yaml"]),
        2,
        "bad format",
    );
}

#[test]
fn unsafe_or_unknown_defaults_stop_every_command() {
    let f = Fx::new();
    f.write("work/r.yaml", FREE);
    for (body, says) in [
        ("defaults:\n  sudo: true\n", "defaults.sudo is not allowed"),
        (
            "defaults:\n  identity: /k\n",
            "defaults.identity is not allowed",
        ),
        ("defaults:\n  colour: true\n", "unknown key colour"),
        (
            "defaults:\n  port: \"22\"\n",
            "defaults.port must be an integer",
        ),
    ] {
        f.write("work/sinter.yaml", &format!("version: 1\n{body}"));
        for phase in ["validate", "plan", "audit", "apply"] {
            let o = f.run(&[phase, "r.yaml", "--host", "127.0.0.1"]);
            code(&o, 2, body);
            assert!(
                text(&o.stderr).contains(says),
                "{body}: {}",
                text(&o.stderr)
            );
        }
        // --no-config still ignores the file.
        code(&f.run(&["validate", "r.yaml", "--no-config"]), 0, body);
    }
    assert_eq!(f.ssh_calls(), 0);
}
