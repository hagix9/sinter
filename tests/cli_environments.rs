//! v1.18.0 V1 through the real binary (DESIGN §19.5, §19.6, §40): the
//! project file's `environments`, `--env`, `--var`, a bundle's `vars`,
//! `sinter vars explain` and the resolved-variables digest. No test needs a
//! reachable host: hosts point at closed ports and `ssh` is a script that
//! records every call, so "no host was contacted" is checked as "ssh was
//! never run" (not even `ssh -G`).
#![cfg(unix)]

mod common;
#[path = "common/exec_stub.rs"]
mod exec_stub;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CANARY: &str = "V1_ENV_CANARY_DO_NOT_PRINT";

const WEB: &str = "version: 1\ntargets:\n  groups: [web]\nvars:\n  port: { value: 8080 }\n  greeting: { value: hi }\n  motd: { value: none }\n  token: { value: default-token, sensitive: true }\nresources:\n  - id: conf\n    type: file\n    with: { path: /etc/app/conf, content: \"{{ vars.greeting }}:{{ vars.port }}:{{ vars.motd }}\" }\n";
const BUNDLE: &str = "version: 1\nname: site\nvars:\n  port: 81\n  motd: from-bundle\nrecipes:\n  - recipes/web.yaml\n";
const PROJECT: &str = "version: 1\nrecipe_paths: [./recipes]\nenvironments:\n  names: [dev, prod]\n  common: common\n  bind:\n    dev: { inventory: ./inventories/dev.yaml }\n    prod: { inventory: ./inventories/prod.yaml }\n";

struct Fx {
    dir: tempfile::TempDir,
    _ports: common::ClosedPorts,
}

fn set_mode(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Fx {
    fn new() -> Self {
        let ports = common::ClosedPorts::reserve(1);
        let port = ports.port(0);
        let f = Fx {
            dir: tempfile::tempdir().unwrap(),
            _ports: ports,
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
        for d in [
            "work",
            "work/recipes",
            "work/environments",
            "work/inventories",
        ] {
            f.mkdir(d);
        }
        f.write("work/recipes/web.yaml", WEB);
        f.write("work/site.yaml", BUNDLE);
        f.write("work/sinter.yaml", PROJECT);
        f.write(
            "work/environments/common.yaml",
            "version: 1\nvars:\n  greeting: from-common\n",
        );
        f.write(
            "work/environments/dev.yaml",
            "version: 1\nvars:\n  port: 8000\n",
        );
        f.write(
            "work/environments/prod.yaml",
            "version: 1\nvars:\n  port: 443\n",
        );
        for e in ["dev", "prod"] {
            f.write(
                &format!("work/inventories/{e}.yaml"),
                &format!(
                    "hosts:\n  web-{e}: {{ address: 127.0.0.1, port: {port}, user: u }}\ngroups:\n  web:\n    hosts: [web-{e}]\n"
                ),
            );
        }
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
        set_mode(&self.path(rel), 0o755);
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.path(rel);
        std::fs::write(&p, body).unwrap();
        set_mode(&p, 0o644);
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.path("fakebin").display(),
            std::env::var("PATH").unwrap()
        );
        Command::new(env!("CARGO_BIN_EXE_sinter"))
            .args(args)
            .current_dir(self.path("work"))
            .env("PATH", path)
            .env("NO_COLOR", "1")
            .env("SINTER_PROGRESS", "never")
            .output()
            .unwrap()
    }

    fn ssh_calls(&self) -> usize {
        std::fs::read_to_string(self.path("fakebin/ssh.log"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    /// Exit 2 with `want` in the output, and no ssh run at all.
    fn refused(&self, args: &[&str], want: &str) -> String {
        let before = self.ssh_calls();
        let o = self.run(args);
        let all = all(&o);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {all}");
        assert!(all.contains(want), "{args:?}: want {want}: {all}");
        assert_eq!(self.ssh_calls(), before, "{args:?}: ssh was run");
        all
    }

    fn explain(&self, args: &[&str]) -> serde_json::Value {
        let mut full = vec!["vars", "explain"];
        full.extend_from_slice(args);
        full.extend_from_slice(&["--format", "json"]);
        let o = self.run(&full);
        assert_eq!(o.status.code(), Some(0), "{full:?}: {}", all(&o));
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", all(&o)))
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn all(o: &Output) -> String {
    format!("{}\n{}", text(&o.stdout), text(&o.stderr))
}

/// One variable of the first execution of a `vars explain` document.
fn var<'a>(doc: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    doc["executions"][0]["vars"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("{name}: {doc}"))
}

/// ENV-1: with environments, `--env` is required; an unknown name, `--env`
/// without environments (or with --no-config) are refused; nothing falls
/// back to an environment, and only the named environment's files are read.
#[test]
fn env_is_required_and_never_falls_back() {
    let f = Fx::new();
    for cmd in ["plan", "apply", "audit", "validate"] {
        f.refused(&[cmd, "web.yaml"], "environment_required");
    }
    f.refused(&["vars", "explain", "web.yaml"], "environment_required");
    f.refused(&["plan", "web.yaml", "--env", "stg"], "environment_unknown");
    f.refused(
        &["plan", "web.yaml", "--env", "PROD"],
        "environment_unknown",
    );
    f.refused(
        &["plan", "recipes/web.yaml", "--no-config", "--env", "dev"],
        "environment_not_configured",
    );
    // A broken prod file is never read for dev.
    f.write("work/environments/prod.yaml", "a: b: c: [\n");
    let doc = f.explain(&["web.yaml", "--env", "dev"]);
    assert_eq!(doc["environment"], "dev");
    assert_eq!(var(&doc, "port")["value"], 8000);
    assert_eq!(var(&doc, "environment")["value"], "dev");
    // ... and stops prod.
    f.refused(&["plan", "web.yaml", "--env", "prod"], "prod.yaml");
    // A project without environments.
    f.write(
        "work/sinter.yaml",
        "version: 1\nrecipe_paths: [./recipes]\n",
    );
    f.refused(
        &["plan", "web.yaml", "--env", "dev"],
        "environment_not_configured",
    );
}

/// ENV-2: the environment's inventory binding: another --inventory, --host,
/// a missing binding and a top-level inventory are refused before contact;
/// naming the bound inventory is accepted.
#[test]
fn env_binding_is_enforced() {
    let f = Fx::new();
    f.refused(
        &[
            "plan",
            "web.yaml",
            "--env",
            "dev",
            "--inventory",
            "inventories/prod.yaml",
        ],
        "environment_inventory_mismatch",
    );
    f.refused(
        &["plan", "web.yaml", "--env", "dev", "--host", "127.0.0.1"],
        "environment_host_refused",
    );
    let doc = f.explain(&[
        "web.yaml",
        "--env",
        "dev",
        "--inventory",
        "inventories/dev.yaml",
    ]);
    assert_eq!(doc["executions"][0]["host"], "web-dev");
    f.write(
        "work/sinter.yaml",
        &PROJECT.replace("    prod: { inventory: ./inventories/prod.yaml }\n", ""),
    );
    f.refused(&["plan", "web.yaml", "--env", "dev"], "environment_unbound");
    f.write(
        "work/sinter.yaml",
        &format!("{PROJECT}inventory: ./inventories/dev.yaml\n"),
    );
    f.refused(&["plan", "web.yaml", "--env", "dev"], "inventory");
}

/// ENV-3: `--var`: exact types, declared names only, no sensitive or reserved
/// name, once each, at most 64 options of 64 KiB; no value is ever shown.
#[test]
fn cli_var_rules_and_no_value_shown() {
    let f = Fx::new();
    let base = ["plan", "web.yaml", "--env", "dev", "--var"];
    let with = |v: &str| {
        let mut a: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        a.push(v.to_string());
        a
    };
    let cases = [
        (format!("port=\"{CANARY}\""), "declares an integer"),
        ("port=8080.0".to_string(), "declares an integer"),
        (format!("greeting={}", 7), "declares a string"),
        (format!("nope={CANARY}"), "no recipe of this run declares"),
        (format!("token={CANARY}"), "sensitive"),
        (format!("environment={CANARY}"), "environment_reserved"),
        (format!("greeting=[{CANARY}"), "YAML syntax error"),
        ("greeting=".to_string(), "may not be null or empty"),
        ("greeting=~".to_string(), "may not be null or empty"),
    ];
    for (v, want) in &cases {
        let a = with(v);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let out = f.refused(&a, want);
        assert!(!out.contains(CANARY), "{v}: {out}");
    }
    let mut a: Vec<&str> = vec!["plan", "web.yaml", "--env", "dev"];
    a.extend_from_slice(&["--var", "greeting=\"a\"", "--var", "greeting=\"b\""]);
    f.refused(&a, "given more than once");
    let many: Vec<String> = (0..65).map(|i| format!("v{i}=1")).collect();
    let mut a: Vec<&str> = vec!["plan", "web.yaml", "--env", "dev"];
    for m in &many {
        a.extend_from_slice(&["--var", m]);
    }
    f.refused(&a, "given 65 times");
    let big = format!("greeting=\"{}\"", "x".repeat(64 * 1024 - 1));
    f.refused(
        &["plan", "web.yaml", "--env", "dev", "--var", &big],
        "larger than 65536 bytes",
    );
    let exact = format!("greeting=\"{}\"", "x".repeat(64 * 1024 - 11));
    let doc = f.explain(&["web.yaml", "--env", "dev", "--var", &exact]);
    assert_eq!(var(&doc, "greeting")["layer"], "command line");
}

/// ENV-4: precedence (low to high): recipe default, bundle, environment
/// common, environment, project vars_files, --vars-file, --var; values are
/// replaced whole. (b+): a later file may not override an environment value
/// in any layer; --var may.
#[test]
fn precedence_and_environment_shadowing() {
    let f = Fx::new();
    // Bundle over recipe default; common and env over bundle.
    let doc = f.explain(&["site.yaml", "--env", "dev"]);
    assert_eq!(var(&doc, "motd")["value"], "from-bundle");
    assert_eq!(var(&doc, "motd")["layer"], "bundle site");
    assert_eq!(var(&doc, "greeting")["value"], "from-common");
    assert_eq!(var(&doc, "port")["value"], 8000);
    let over = var(&doc, "port")["overridden"].to_string();
    assert!(
        over.contains("recipe default") && over.contains("bundle site"),
        "{over}"
    );
    assert_eq!(var(&doc, "token")["value"], "<redacted>");
    // --var over the environment.
    let doc = f.explain(&["site.yaml", "--env", "dev", "--var", "port=1"]);
    assert_eq!(var(&doc, "port")["value"], 1);
    assert_eq!(var(&doc, "port")["command_line"], true);
    // A later file may set what the environment does not.
    f.write("work/extra.yaml", "version: 1\nvars:\n  motd: from-file\n");
    let doc = f.explain(&["site.yaml", "--env", "dev", "--vars-file", "extra.yaml"]);
    assert_eq!(var(&doc, "motd")["value"], "from-file");
    // ... but not override it, in the same or another layer.
    for body in [
        format!("version: 1\nvars:\n  port: 9\n  motd: {CANARY}\n"),
        "version: 1\nhosts:\n  web-dev:\n    greeting: x\n".to_string(),
    ] {
        f.write("work/extra.yaml", &body);
        let out = f.refused(
            &[
                "plan",
                "site.yaml",
                "--env",
                "dev",
                "--vars-file",
                "extra.yaml",
            ],
            "environment_value_shadowed",
        );
        assert!(!out.contains(CANARY), "{out}");
    }
    // The project's vars_files too.
    f.write(
        "work/sinter.yaml",
        &format!("{PROJECT}vars_files: [./extra.yaml]\n"),
    );
    f.write("work/extra.yaml", "version: 1\nvars:\n  greeting: x\n");
    f.refused(
        &["plan", "site.yaml", "--env", "dev"],
        "environment_value_shadowed",
    );
    // A file setting `environment` is refused.
    f.write("work/extra.yaml", "version: 1\nvars:\n  environment: x\n");
    f.refused(
        &["plan", "site.yaml", "--env", "dev"],
        "environment_reserved",
    );
}

/// ENV-5: a bundle's `vars` are defaults for names its recipes declare, of
/// the declared type, never sensitive.
#[test]
fn bundle_vars_rules() {
    let f = Fx::new();
    for (vars, want) in [
        ("  undeclared: 1\n", "undeclared"),
        ("  port: \"81\"\n", "port"),
        (&format!("  token: {CANARY}\n") as &str, "sensitive"),
    ] {
        f.write(
            "work/site.yaml",
            &format!("version: 1\nname: site\nvars:\n{vars}recipes:\n  - recipes/web.yaml\n"),
        );
        let out = f.refused(&["validate", "site.yaml", "--env", "dev"], want);
        assert!(!out.contains(CANARY), "{out}");
    }
}

/// ENV-6: the digest plan prints is the one `vars explain` prints, it changes
/// with the environment and with a value, and `--expect-vars-digest` stops a
/// different run before contact.
#[test]
fn digest_is_stable_and_checked_before_contact() {
    let f = Fx::new();
    let dev = f.explain(&["site.yaml", "--env", "dev"]);
    let digest = dev["resolved_vars_digest"].as_str().unwrap().to_string();
    assert_eq!(digest.len(), 64);
    let prod = f.explain(&["site.yaml", "--env", "prod"]);
    assert_ne!(digest, prod["resolved_vars_digest"].as_str().unwrap());
    let other = f.explain(&["site.yaml", "--env", "dev", "--var", "port=8001"]);
    assert_ne!(digest, other["resolved_vars_digest"].as_str().unwrap());
    // A comment in a file changes its SHA-256 and so the digest.
    f.write(
        "work/environments/dev.yaml",
        "version: 1\nvars:\n  port: 8000\n# reviewed\n",
    );
    let edited = f.explain(&["site.yaml", "--env", "dev"]);
    assert_ne!(digest, edited["resolved_vars_digest"].as_str().unwrap());
    f.write(
        "work/environments/dev.yaml",
        "version: 1\nvars:\n  port: 8000\n",
    );
    let out = f.refused(
        &[
            "apply",
            "site.yaml",
            "web-dev",
            "--env",
            "dev",
            "--var",
            "port=8001",
            "--expect-vars-digest",
            &digest,
        ],
        "vars_digest_mismatch",
    );
    assert!(out.contains("no host was contacted"), "{out}");
    f.refused(
        &[
            "plan",
            "site.yaml",
            "--env",
            "dev",
            "--expect-vars-digest",
            "xyz",
        ],
        "64 hex digits",
    );
    // The expected digest lets plan go on to the host (closed port: exit 3).
    let o = f.run(&[
        "plan",
        "site.yaml",
        "--env",
        "dev",
        "--expect-vars-digest",
        &digest,
    ]);
    let text = all(&o);
    assert!(!text.contains("vars_digest_mismatch"), "{text}");
    assert!(text.contains(&format!("digest sha256:{digest}")), "{text}");
    assert!(f.ssh_calls() > 0, "plan went on to the host");
}

/// ENV-7: the plan JSON's `variables` names layers and files, never values;
/// a `--var` value appears in no diagnostic.
#[test]
fn plan_json_variables_carry_no_value() {
    let f = Fx::new();
    let o = f.run(&[
        "plan",
        "site.yaml",
        "--env",
        "dev",
        "--var",
        &format!("motd={CANARY}"),
        "--format",
        "json",
    ]);
    let doc: serde_json::Value =
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", all(&o)));
    let vars = &doc["variables"];
    assert_eq!(vars["environment"], "dev", "{doc}");
    assert_eq!(vars["resolved"][0]["recipe"], "web", "{doc}");
    assert!(!vars.to_string().contains(CANARY), "{vars}");
    assert!(!vars.to_string().contains("default-token"), "{vars}");
    assert!(!text(&o.stderr).contains(CANARY), "{}", all(&o));
    assert_eq!(doc["resolved"]["environment"]["name"], "dev");
}

/// ENV-8: without environments, `--var` or `--expect-vars-digest`, nothing
/// of V1 shows: no `variables` object, no `vars: environment` line.
#[test]
fn runs_without_v1_options_are_unchanged() {
    let f = Fx::new();
    f.write(
        "work/sinter.yaml",
        "version: 1\nrecipe_paths: [./recipes]\ninventory: ./inventories/dev.yaml\n",
    );
    let o = f.run(&["plan", "site.yaml", "--format", "json"]);
    let doc: serde_json::Value =
        serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", all(&o)));
    assert!(doc.get("variables").is_none(), "{doc}");
    assert!(doc["resolved"].get("environment").is_none(), "{doc}");
    let o = f.run(&["plan", "site.yaml"]);
    assert!(!all(&o).contains("vars: environment"), "{}", all(&o));
}

/// ENV-9 (OD-V9): `environment` is reserved with or without environments:
/// no recipe declares it and no file or `--var` sets it. Without `--env`,
/// `vars.environment` is Absent: guarded it is accepted, unguarded it stops
/// the run before contact.
#[test]
fn environment_is_reserved_and_absent_without_env() {
    let f = Fx::new();
    f.write(
        "work/sinter.yaml",
        "version: 1\nrecipe_paths: [./recipes]\ninventory: ./inventories/dev.yaml\n",
    );
    f.write(
        "work/recipes/own.yaml",
        "version: 1\nvars:\n  environment: { value: mine }\nresources: []\n",
    );
    f.refused(&["validate", "own.yaml"], "reserved_variable_name");
    f.write("work/extra.yaml", "version: 1\nvars:\n  environment: x\n");
    f.refused(
        &["validate", "web.yaml", "--vars-file", "extra.yaml"],
        "environment_reserved",
    );
    f.refused(
        &["validate", "web.yaml", "--var", "environment=\"x\""],
        "environment_reserved",
    );
    f.write(
        "work/recipes/guarded.yaml",
        "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: d\n    type: directory\n    with: { path: \"/srv/{{ vars.environment ?? \\\"none\\\" }}\" }\n",
    );
    let o = f.run(&["validate", "guarded.yaml"]);
    assert_eq!(o.status.code(), Some(0), "{}", all(&o));
    f.write(
        "work/recipes/bare.yaml",
        "version: 1\ntargets:\n  groups: [web]\nresources:\n  - id: d\n    type: directory\n    with: { path: \"/srv/{{ vars.environment }}\" }\n",
    );
    f.refused(&["plan", "bare.yaml"], "absent_unguarded");
    // With an environment, both read its name.
    f.write("work/sinter.yaml", PROJECT);
    let doc = f.explain(&["guarded.yaml", "--env", "prod"]);
    assert_eq!(var(&doc, "environment")["value"], "prod");
    let doc = f.explain(&["bare.yaml", "--env", "dev"]);
    assert_eq!(var(&doc, "environment")["value"], "dev");
}

/// AUDIT-V1 M-1: with `recipe_vars` and environments, an environment file of
/// 75 000 undeclared names (under the 1 MiB file limit) is refused promptly
/// with at most 50 problems listed and the rest counted. Before the fix the
/// problems were deduplicated by scanning a list per line and the same run
/// took more than 400 s; now it takes a few seconds in a debug build. The
/// child is killed at the bound, so a regression fails the test instead of
/// hanging the suite. The bound is far from both (no timing comparison).
#[test]
fn many_undeclared_environment_names_are_refused_promptly() {
    let f = Fx::new();
    f.mkdir("work/vars");
    f.write(
        "work/sinter.yaml",
        &format!("{PROJECT}recipe_vars:\n  web:\n    - vars/web.yaml\n"),
    );
    f.write(
        "work/vars/web.yaml",
        "version: 1\nvars:\n  motd: from-recipe-vars\n",
    );
    let mut common = String::from("version: 1\nvars:\n  greeting: from-common\n");
    for i in 0..75_000 {
        common.push_str(&format!("  zq{i}: 1\n"));
    }
    assert!(common.len() < 1024 * 1024, "{}", common.len());
    f.write("work/environments/common.yaml", &common);
    let path = format!(
        "{}:{}",
        f.path("fakebin").display(),
        std::env::var("PATH").unwrap()
    );
    let out = f.path("explain.out");
    let err = f.path("explain.err");
    let mut child = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args([
            "vars",
            "explain",
            "web.yaml",
            "--env",
            "dev",
            "--strict-vars",
        ])
        .current_dir(f.path("work"))
        .env("PATH", path)
        .env("NO_COLOR", "1")
        .env("SINTER_PROGRESS", "never")
        .stdout(std::fs::File::create(&out).unwrap())
        .stderr(std::fs::File::create(&err).unwrap())
        .spawn()
        .unwrap();
    let bound = std::time::Duration::from_secs(120);
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("still running after {bound:?}: quadratic problem handling is back");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let stderr = std::fs::read_to_string(&err).unwrap();
    assert_eq!(status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("variable zq0 (in "), "{stderr}");
    assert!(
        stderr.contains("... and 74950 more problem(s) not listed"),
        "{stderr}"
    );
    assert!(stderr.lines().count() <= 52, "{}", stderr.lines().count());
    assert_eq!(f.ssh_calls(), 0);
}

/// AUDIT-V1 L-1: `validate --env` names the environment's files it checked,
/// and says "no variables file applies ... (recipe_vars)" only with
/// `recipe_vars`.
#[test]
fn validate_names_the_environment_files_it_checked() {
    let f = Fx::new();
    let o = f.run(&["validate", "web.yaml", "--env", "dev"]);
    let out = text(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{}", all(&o));
    let line = out
        .lines()
        .find(|l| l.starts_with("ok: environment dev: files "))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(
        line.contains("common.yaml, ") && line.contains("dev.yaml checked: 1 execution(s)"),
        "{line}"
    );
    assert!(!out.contains("no variables file applies"), "{out}");
    assert!(!out.contains("(recipe_vars)"), "{out}");
    // With recipe_vars that gives this recipe no file, the old line stays.
    f.write(
        "work/sinter.yaml",
        &format!("{PROJECT}recipe_vars:\n  other: []\n"),
    );
    let o = f.run(&["validate", "web.yaml", "--env", "dev"]);
    let out = text(&o.stdout);
    assert!(out.contains("ok: environment dev: files "), "{}", all(&o));
    assert!(
        out.contains("no variables file applies to the recipes of this run (recipe_vars)"),
        "{}",
        all(&o)
    );
}

/// v1.18.0 V2 (design §6): a typed recipe for the schema tests below.
const TYPED_WEB: &str = "version: 1\ntargets:\n  groups: [web]\nvars:\n  port: { type: int, min: 1, max: 9000, value: 8080 }\n  greeting: { type: string, enum: [hi, hello, from-common], value: hi }\n  motd: { type: string, value: none }\n  db: { type: string, format: fqdn, required: true }\n  flag: { type: string, optional: true }\nresources:\n  - id: conf\n    type: file\n    with: { path: /etc/app/conf, content: \"{{ vars.greeting }}:{{ vars.port }}:{{ vars.db }}:{{ vars.flag ?? 'off' }}\" }\n";

/// V2-1: the final value from every layer (environment common and
/// environment files, `--vars-file`, bundle `vars`, `--var`) is checked
/// against the schema before anything connects; no value is shown.
#[test]
fn typed_values_from_every_layer_are_checked_before_contact() {
    let f = Fx::new();
    f.write("work/recipes/web.yaml", TYPED_WEB);
    let db = "db=db.example.com";
    // Valid everywhere: explained without contact.
    let doc = f.explain(&["web.yaml", "--env", "dev", "--var", db]);
    assert_eq!(var(&doc, "port")["value"], 8000);
    assert_eq!(var(&doc, "db")["value"], "db.example.com");
    assert_eq!(f.ssh_calls(), 0);
    // An environment file.
    f.write(
        "work/environments/dev.yaml",
        "version: 1\nvars:\n  port: 9001\n",
    );
    let out = f.refused(
        &["plan", "web.yaml", "--env", "dev", "--var", db],
        "schema_range: variable port",
    );
    assert!(!out.contains("9001"), "{out}");
    f.refused(
        &["vars", "explain", "web.yaml", "--env", "dev", "--var", db],
        "schema_range",
    );
    f.write(
        "work/environments/dev.yaml",
        "version: 1\nvars:\n  port: 8000\n",
    );
    // The common environment file, with a value that must not be shown.
    f.write(
        "work/environments/common.yaml",
        &format!("version: 1\nvars:\n  greeting: {CANARY}\n"),
    );
    let out = f.refused(
        &["plan", "web.yaml", "--env", "dev", "--var", db],
        "schema_enum: variable greeting",
    );
    assert!(!out.contains(CANARY), "{out}");
    f.write(
        "work/environments/common.yaml",
        "version: 1\nvars:\n  greeting: hello\n",
    );
    // `--var`: the declared type exactly (no conversion), then the schema.
    f.refused(
        &[
            "plan", "web.yaml", "--env", "dev", "--var", db, "--var", "port=0",
        ],
        "schema_range",
    );
    f.refused(
        &[
            "plan",
            "web.yaml",
            "--env",
            "dev",
            "--var",
            db,
            "--var",
            "port=\"80\"",
        ],
        "declares an integer",
    );
    let out = f.refused(
        &[
            "plan",
            "web.yaml",
            "--env",
            "dev",
            "--var",
            &format!("db={CANARY}"),
        ],
        "schema_format: variable db",
    );
    assert!(!out.contains(CANARY), "{out}");
    // `--vars-file` (beside the environment, in another variable).
    f.write("work/extra.yaml", "version: 1\nvars:\n  db: not_an_fqdn\n");
    f.refused(
        &[
            "plan",
            "web.yaml",
            "--env",
            "dev",
            "--vars-file",
            "extra.yaml",
        ],
        "schema_format: variable db",
    );
    // A bundle default (no environment file sets the variable, so the
    // bundle's value is final).
    f.write("work/environments/common.yaml", "version: 1\n");
    f.write(
        "work/site.yaml",
        "version: 1\nname: site\nvars:\n  greeting: hey\nrecipes:\n  - recipes/web.yaml\n",
    );
    f.refused(
        &["plan", "site.yaml", "--env", "dev", "--var", db],
        "schema_enum: variable greeting",
    );
}

/// V2-2: a typed `required` variable needs a value from some layer
/// (`required_missing`); an `optional` one without a value is Absent and is
/// read through `??`; an unguarded reference is refused at load.
#[test]
fn required_and_optional_typed_variables() {
    let f = Fx::new();
    f.write("work/recipes/web.yaml", TYPED_WEB);
    f.refused(
        &["plan", "web.yaml", "--env", "dev"],
        "required_missing: variable db",
    );
    f.refused(
        &["validate", "web.yaml", "--env", "dev"],
        "required_missing",
    );
    let doc = f.explain(&["web.yaml", "--env", "dev", "--var", "db=db.example.com"]);
    let names: Vec<&str> = doc["executions"][0]["vars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"flag"), "{doc}");
    let doc = f.explain(&[
        "web.yaml",
        "--env",
        "dev",
        "--var",
        "db=db.example.com",
        "--var",
        "flag=on",
    ]);
    assert_eq!(var(&doc, "flag")["value"], "on");
    f.write(
        "work/recipes/web.yaml",
        &TYPED_WEB.replace("{{ vars.flag ?? 'off' }}", "{{ vars.flag }}"),
    );
    f.refused(
        &[
            "plan",
            "web.yaml",
            "--env",
            "dev",
            "--var",
            "db=db.example.com",
            "--var",
            "flag=on",
        ],
        "absent_unguarded",
    );
    assert_eq!(f.ssh_calls(), 0);
}
