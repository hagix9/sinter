//! CLI surface of Resource Plugins (DESIGN §38.7): `--plugin-root`, the
//! default root, and fail-closed loading. No host is contacted: every case
//! is `validate`, or a plan whose recipe is refused before connecting.

#[path = "common/exec_stub.rs"]
mod exec_stub;
use std::path::Path;
use std::process::{Command, Output};

const PLUGIN_RECIPE: &str = "version: 1\nplugins:\n  - { id: firewalld, version: 0.1.0 }\nresources:\n  - id: a\n    type: firewalld.service\n    with: { zone: public, service: http, state: present }\n";
const PLAIN_RECIPE: &str = "version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: /tmp/sinter-plugin-cli-never-written, content: x }\n";

fn sinter(args: &[&str], home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_recipe_without_plugins_ignores_the_plugin_root() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLAIN_RECIPE).unwrap();
    let missing = d.path().join("no-such-root");
    let o = sinter(
        &[
            "validate",
            r.to_str().unwrap(),
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!missing.exists());
}

#[test]
fn an_explicit_plugin_root_that_does_not_exist_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let missing = d.path().join("no-such-root");
    let o = sinter(
        &[
            "validate",
            r.to_str().unwrap(),
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("cannot resolve the plugin root"),
        "{}",
        text(&o)
    );
}

#[test]
fn the_default_root_is_under_home_and_is_refused_when_absent() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let o = sinter(&["validate", r.to_str().unwrap()], d.path());
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains(".config/sinter/plugins"), "{}", text(&o));
}

#[test]
fn a_plan_with_an_unusable_plugin_is_refused_before_connecting() {
    // The default target is localhost; nothing may run because the recipe
    // is refused while it is loaded (exit 2, no target contact).
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let missing = d.path().join("no-such-root");
    let o = sinter(
        &[
            "plan",
            r.to_str().unwrap(),
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!text(&o).contains("== Sinter PLAN =="), "{}", text(&o));
}

#[test]
fn a_root_without_the_attested_catalog_is_refused() {
    // A protected plugin root (user-owned, 0700) whose catalog is not the
    // attested first-party file and that has no trust file: the recipe is
    // refused (exit 2) before anything runs.
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("plugins");
    for sub in ["", "catalogs", "plugins"] {
        let p = root.join(sub);
        std::fs::create_dir_all(&p).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let catalog = "format = 1\nid = \"firewalld\"\nversion = \"0.1.0\"\n\n[[op]]\nid = \"state\"\nclass = \"observe\"\nprogram = \"/usr/bin/firewall-cmd\"\nargv = [\"--state\"]\ntimeout_secs = 30\nexit = { \"0\" = \"running\" }\n";
    std::fs::write(root.join("catalogs/firewalld-0.1.0.catalog.toml"), catalog).unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let o = sinter(
        &[
            "validate",
            r.to_str().unwrap(),
            "--plugin-root",
            root.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("plugin:"), "{}", text(&o));
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{:02x}", x))
        .collect()
}

/// A plugin root holding the repository's first-party files and an Owner
/// trust file that pins them, all user-owned and not writable by others.
fn first_party_root(d: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/first-party");
    let root = d.join("plugins");
    for sub in ["", "catalogs", "plugins"] {
        let p = root.join(sub);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for f in [
        "catalogs/firewalld-0.1.0.catalog.toml",
        "plugins/firewalld-0.1.0.plugin.toml",
    ] {
        std::fs::write(root.join(f), std::fs::read(repo.join(f)).unwrap()).unwrap();
        std::fs::set_permissions(root.join(f), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let trust = "format = 1\n\n[[catalog]]\nid = \"firewalld\"\nversion = \"0.1.0\"\nsha256 = \"27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff\"\nattested_observe = [\"state\", \"zone_defined\", \"service_defined\", \"query_service_runtime\", \"query_service_permanent\"]\nallowed_mutate = [\"add_service_runtime\", \"add_service_permanent\"]\n\n[[plugin]]\nid = \"firewalld\"\nversion = \"0.1.0\"\nsha256 = \"47f33f171d239103cbb97450d17b57c857ce22436620ddf809fdd2be94948544\"\n";
    std::fs::write(root.join("trust.toml"), trust).unwrap();
    std::fs::set_permissions(
        root.join("trust.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    root
}

/// Whether every ancestor of `p` is owned by root or by us and not writable
/// by group or other, unless sticky (DESIGN §38.5). Where the temporary
/// directory does not meet this, the production loader refuses any root
/// below it, and the positive case cannot be shown there.
///
/// With `SINTER_TEST_REQUIRE_TRUSTED_TMPDIR=1` an untrusted temporary
/// directory fails the test instead of letting it return early (v1.18.0 R0,
/// INFO-6): `release/test-trusted-tmpdir.sh` sets it together with a
/// trusted TMPDIR, so a run that would skip the positive cases cannot pass.
fn ancestors_trusted(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::geteuid() };
    let p = std::fs::canonicalize(p).unwrap();
    let trusted = p.ancestors().skip(1).all(|a| {
        let m = std::fs::metadata(a).unwrap();
        (m.uid() == 0 || m.uid() == me) && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0)
    });
    if !trusted && std::env::var_os("SINTER_TEST_REQUIRE_TRUSTED_TMPDIR").is_some_and(|v| v == "1")
    {
        panic!(
            "SINTER_TEST_REQUIRE_TRUSTED_TMPDIR=1 but the temporary directory ancestors of {} are not trusted",
            p.display()
        );
    }
    trusted
}

#[test]
fn the_release_binary_accepts_the_attested_first_party_files() {
    // The release registry admits the repository's catalog: `validate` of a
    // plugin recipe succeeds and contacts no host.
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root(d.path());
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let o = sinter(
        &[
            "validate",
            r.to_str().unwrap(),
            "--plugin-root",
            root.to_str().unwrap(),
        ],
        d.path(),
    );
    assert!(
        !text(&o).contains("not a reviewed first-party catalog"),
        "{}",
        text(&o)
    );
    if ancestors_trusted(&root) {
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    } else {
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        eprintln!(
            "temporary directory ancestors are not trusted here: {}",
            text(&o)
        );
    }
}

#[test]
fn the_release_binary_refuses_the_attested_files_with_one_byte_changed() {
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root(d.path());
    let c = root.join("catalogs/firewalld-0.1.0.catalog.toml");
    let mut b = std::fs::read(&c).unwrap();
    b.extend_from_slice(b"# edited\n");
    std::fs::write(&c, &b).unwrap();
    // The Owner pins the edited bytes: the release registry still refuses.
    let t = root.join("trust.toml");
    let pinned = std::fs::read_to_string(&t).unwrap().replace(
        "27741bcc6b72dfbf69d918282fb454c324e7229b764873334a5c6c0af04707ff",
        &sha256_hex(&b),
    );
    std::fs::write(&t, pinned).unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let o = sinter(
        &[
            "validate",
            r.to_str().unwrap(),
            "--plugin-root",
            root.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("plugin:"), "{}", text(&o));
    if ancestors_trusted(&root) {
        assert!(
            text(&o).contains("not a reviewed first-party catalog"),
            "{}",
            text(&o)
        );
    }
}

// ---------------------------------------------------------------------------
// `sinter plugin list` and `sinter plugin verify` (DESIGN §38.15): read-only
// reports. No host is contacted and no recipe is read.
// ---------------------------------------------------------------------------

fn json_of(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON document ({}): {}",
            e,
            String::from_utf8_lossy(&o.stdout)
        )
    })
}

#[test]
fn plugin_list_without_a_root_shows_the_embedded_plugins_as_json() {
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("no-such-root");
    let o = sinter(
        &[
            "plugin",
            "list",
            "--json",
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(o.stderr.is_empty(), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(j["root"], "absent");
    let plugins = j["plugins"].as_array().unwrap();
    let names: Vec<String> = plugins
        .iter()
        .map(|p| {
            format!(
                "{}@{}",
                p["id"].as_str().unwrap(),
                p["version"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            "apache@0.2.0",
            "firewalld@0.1.0",
            "firewalld@0.2.0",
            "firewalld@0.3.0",
            "nginx@0.1.0"
        ]
    );
    assert!(plugins
        .iter()
        .all(|p| p["available"] == true && p["installed"] == false && p["status"] == "available"));
    assert!(!missing.exists());
}

#[test]
fn plugin_list_uses_the_default_root_and_prints_a_table() {
    let d = tempfile::tempdir().unwrap();
    let o = sinter(&["plugin", "list"], d.path());
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(".config/sinter/plugins"), "{}", out);
    assert!(out.contains("ID"), "{}", out);
    assert!(out.contains("STATUS"), "{}", out);
    assert!(out.contains("firewalld"), "{}", out);
    assert!(!d.path().join(".config").exists());
}

#[test]
fn plugin_verify_with_nothing_installed_is_not_a_success() {
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("no-such-root");
    let o = sinter(
        &[
            "plugin",
            "verify",
            "--json",
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    // Nothing verified is exit 2 (DESIGN §38.15); stdout stays one JSON
    // document and the reason goes to standard error.
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(j["ok"], false);
    assert_eq!(j["nothing_verified"], "root-absent");
    assert_eq!(j["plugins"], serde_json::json!([]));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no plugin verified (root-absent)"));
    // A named plugin that is not installed fails, and stdout stays JSON.
    let o = sinter(
        &[
            "plugin",
            "verify",
            "firewalld@0.2.0",
            "--json",
            "--plugin-root",
            missing.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert_eq!(json_of(&o)["plugins"][0]["status"], "not-installed");
}

#[test]
fn plugin_verify_keeps_errors_on_stderr_and_json_on_stdout() {
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root(d.path());
    std::fs::write(
        root.join("trust.toml"),
        "format = 1\n[[plugin]]\nid = \"x\"\n",
    )
    .unwrap();
    let o = sinter(
        &[
            "plugin",
            "verify",
            "--json",
            "--plugin-root",
            root.to_str().unwrap(),
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(j["ok"], false);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("plugin:"), "{}", err);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("sinter:"));
    if ancestors_trusted(&root) {
        assert_eq!(j["trust"], "invalid");
    } else {
        assert_eq!(j["root"], "refused");
    }
}

#[test]
fn plugin_list_and_verify_accept_the_installed_first_party_files() {
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root(d.path());
    let r = root.to_str().unwrap();
    let l = sinter(&["plugin", "list", "--json", "--plugin-root", r], d.path());
    let v = sinter(
        &["plugin", "verify", "--json", "--plugin-root", r],
        d.path(),
    );
    let vt = sinter(
        &["plugin", "verify", "firewalld@0.1.0", "--plugin-root", r],
        d.path(),
    );
    if !ancestors_trusted(&root) {
        assert_eq!(l.status.code(), Some(2), "{}", text(&l));
        eprintln!(
            "temporary directory ancestors are not trusted here: {}",
            text(&l)
        );
        return;
    }
    assert_eq!(l.status.code(), Some(0), "{}", text(&l));
    let lj = json_of(&l);
    // The list is ordered by id and version; find the entries by name so a
    // newly registered first-party plugin does not shift the indexes.
    let entry = |id: &str, version: &str| {
        lj["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id && p["version"] == version)
            .unwrap_or_else(|| panic!("{id}@{version} missing: {lj}"))
            .clone()
    };
    assert_eq!(entry("firewalld", "0.1.0")["status"], "installed");
    assert_eq!(entry("firewalld", "0.1.0")["mutate_allowed"], 2);
    assert_eq!(entry("firewalld", "0.2.0")["status"], "available");
    assert_eq!(entry("apache", "0.2.0")["status"], "available");
    assert_eq!(v.status.code(), Some(0), "{}", text(&v));
    let vj = json_of(&v);
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["plugins"].as_array().unwrap().len(), 1);
    assert_eq!(vj["plugins"][0]["status"], "ok");
    assert_eq!(vt.status.code(), Some(0), "{}", text(&vt));
    let out = String::from_utf8_lossy(&vt.stdout);
    assert!(out.contains("firewalld@0.1.0: ok"), "{}", out);
    assert!(out.contains("Result: OK"), "{}", out);
}

#[test]
fn plugin_verify_refuses_a_malformed_plugin_name() {
    let d = tempfile::tempdir().unwrap();
    let o = sinter(&["plugin", "verify", "firewalld", "--json"], d.path());
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(o.stdout.is_empty(), "{}", text(&o));
    assert!(String::from_utf8_lossy(&o.stderr).contains("ID@VERSION"));
}

#[test]
fn plugin_management_is_not_an_mcp_tool() {
    assert!(
        sinter::mcp::tool_names()
            .iter()
            .all(|n| !n.contains("plugin")),
        "{:?}",
        sinter::mcp::tool_names()
    );
}

/// [`first_party_root`] with a trust file that attests every observe
/// operation of firewalld 0.1.0 and allows only `mutate`.
fn first_party_root_allowing(d: &Path, mutate: &str) -> std::path::PathBuf {
    let root = first_party_root(d);
    let trust = std::fs::read_to_string(root.join("trust.toml")).unwrap();
    let trust = trust.replace(
        "allowed_mutate = [\"add_service_runtime\", \"add_service_permanent\"]",
        &format!("allowed_mutate = {}", mutate),
    );
    assert!(trust.contains(&format!("allowed_mutate = {}", mutate)));
    std::fs::write(root.join("trust.toml"), trust).unwrap();
    root
}

const C1_GATE: &str = "plan and apply refuse it before contacting any target";

#[test]
fn plan_and_apply_refuse_an_observe_only_plugin_before_contacting_a_target() {
    // C1: the trust file allows no mutate operation. The plugin loads
    // (validate succeeds), plan and apply are refused with exit 2 before any
    // connection (the host name cannot resolve, so reaching it would be a
    // connection error, exit 3), and audit is not refused by the gate.
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root_allowing(d.path(), "[]");
    if !ancestors_trusted(&root) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return;
    }
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let rs = r.to_str().unwrap();
    let rootp = root.to_str().unwrap();
    let o = sinter(&["validate", rs, "--plugin-root", rootp], d.path());
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    for phase in ["plan", "apply"] {
        let o = sinter(
            &[
                phase,
                rs,
                "--plugin-root",
                rootp,
                "--host",
                "c1-gate-check.invalid",
                "--no-ssh-config",
            ],
            d.path(),
        );
        assert_eq!(o.status.code(), Some(2), "{}: {}", phase, text(&o));
        assert!(text(&o).contains(C1_GATE), "{}: {}", phase, text(&o));
        assert!(
            text(&o).contains("add_service_permanent, add_service_runtime"),
            "{}",
            text(&o)
        );
    }
    let o = sinter(
        &[
            "audit",
            rs,
            "--plugin-root",
            rootp,
            "--host",
            "c1-gate-check.invalid",
            "--no-ssh-config",
        ],
        d.path(),
    );
    assert!(!text(&o).contains(C1_GATE), "{}", text(&o));
    assert_ne!(o.status.code(), Some(2), "{}", text(&o));
}

#[test]
fn a_bundle_is_refused_as_a_whole_before_its_first_recipe_runs() {
    // The first recipe needs no plugin; the second could need a mutate
    // operation that is not allowed. The whole run is refused before the
    // first recipe connects (exit 2, not a connection error).
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root_allowing(d.path(), "[\"add_service_runtime\"]");
    if !ancestors_trusted(&root) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return;
    }
    std::fs::write(d.path().join("plain.yml"), PLAIN_RECIPE).unwrap();
    std::fs::write(d.path().join("fw.yml"), PLUGIN_RECIPE).unwrap();
    let b = d.path().join("b.yml");
    std::fs::write(&b, "version: 1\nrecipes: [plain.yml, fw.yml]\n").unwrap();
    let o = sinter(
        &[
            "apply",
            b.to_str().unwrap(),
            "--plugin-root",
            root.to_str().unwrap(),
            "--host",
            "c1-gate-check.invalid",
            "--no-ssh-config",
        ],
        d.path(),
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains(C1_GATE), "{}", text(&o));
    assert!(text(&o).contains("add_service_permanent"), "{}", text(&o));
    assert!(!text(&o).contains("add_service_runtime,"), "{}", text(&o));
    assert!(!Path::new("/tmp/sinter-plugin-cli-never-written").exists());
}

/// A loopback listener that only counts connections: a host pointed at it
/// shows whether anything contacted it.
struct CountingListener(std::net::TcpListener);

impl CountingListener {
    fn new() -> Self {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        CountingListener(l)
    }
    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }
    fn accepted(&self) -> usize {
        let mut n = 0;
        while self.0.accept().is_ok() {
            n += 1;
        }
        n
    }
}

/// `sinter` with a scripted `ssh` first on PATH that records every call
/// (`ssh -G` resolution) and resolves nothing.
fn sinter_recording_ssh(args: &[&str], d: &Path) -> (Output, usize) {
    use std::os::unix::fs::PermissionsExt;
    let bin = d.join("fakebin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = d.join("ssh.log");
    let ssh = bin.join("ssh");
    exec_stub::write_executable(
        &ssh,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf 'hostname 127.0.0.1\\n'\n",
            log.display()
        ),
    );
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
        .args(args)
        .current_dir(d)
        .env("HOME", d)
        .env_remove("XDG_CONFIG_HOME")
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .unwrap();
    let calls = std::fs::read_to_string(&log)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    (o, calls)
}

fn two_host_inventory(d: &Path, port: u16) -> String {
    let kh = d.join("known_hosts");
    std::fs::write(&kh, "").unwrap();
    let p = d.join("hosts.yaml");
    std::fs::write(
        &p,
        format!(
            "hosts:\n  web01:\n    address: 127.0.0.1\n    port: {port}\n    user: u\n    known_hosts: {kh}\n  web02:\n    address: 127.0.0.1\n    port: {port}\n    user: u\n    known_hosts: {kh}\ngroups:\n  web:\n    hosts: [web01, web02]\n",
            kh = kh.display()
        ),
    )
    .unwrap();
    p.display().to_string()
}

#[test]
fn an_inventory_run_is_refused_before_resolving_or_contacting_any_host() {
    // Two hosts, observe-only trust: plan and apply stop with exit 2 before
    // `ssh -G` runs for any host and before anything connects.
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root_allowing(d.path(), "[]");
    if !ancestors_trusted(&root) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return;
    }
    let listener = CountingListener::new();
    let inv = two_host_inventory(d.path(), listener.port());
    let r = d.path().join("r.yml");
    std::fs::write(
        &r,
        "version: 1\ntargets:\n  groups: [web]\nplugins:\n  - { id: firewalld, version: 0.1.0 }\nresources:\n  - id: a\n    type: firewalld.service\n    with: { zone: public, service: http, state: present }\n",
    )
    .unwrap();
    for phase in ["plan", "apply"] {
        let (o, calls) = sinter_recording_ssh(
            &[
                phase,
                r.to_str().unwrap(),
                "--inventory",
                &inv,
                "--plugin-root",
                root.to_str().unwrap(),
            ],
            d.path(),
        );
        assert_eq!(o.status.code(), Some(2), "{}: {}", phase, text(&o));
        assert!(text(&o).contains(C1_GATE), "{}: {}", phase, text(&o));
        assert_eq!(calls, 0, "{}: ssh -G ran", phase);
        assert_eq!(listener.accepted(), 0, "{}: a host was contacted", phase);
    }
}

#[test]
fn a_variables_file_run_checks_every_host_model_before_contacting_any() {
    // The wanted state comes from a variable, so every value of the field
    // counts: with only the add operations allowed, the run is refused for
    // both hosts before anything is resolved or contacted.
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root_allowing(d.path(), "[\"add_service_runtime\"]");
    if !ancestors_trusted(&root) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return;
    }
    let listener = CountingListener::new();
    let inv = two_host_inventory(d.path(), listener.port());
    let r = d.path().join("r.yml");
    std::fs::write(
        &r,
        "version: 1\ntargets:\n  groups: [web]\nvars:\n  svc: { value: http }\nplugins:\n  - { id: firewalld, version: 0.1.0 }\nresources:\n  - id: a\n    type: firewalld.service\n    with: { zone: public, service: \"{{ vars.svc }}\", state: present }\n",
    )
    .unwrap();
    let v = d.path().join("v.yaml");
    std::fs::write(
        &v,
        "version: 1\nhosts:\n  web01: { svc: http }\n  web02: { svc: https }\n",
    )
    .unwrap();
    for phase in ["plan", "apply"] {
        let (o, calls) = sinter_recording_ssh(
            &[
                phase,
                r.to_str().unwrap(),
                "--inventory",
                &inv,
                "--vars-file",
                v.to_str().unwrap(),
                "--plugin-root",
                root.to_str().unwrap(),
            ],
            d.path(),
        );
        assert_eq!(o.status.code(), Some(2), "{}: {}", phase, text(&o));
        assert!(text(&o).contains(C1_GATE), "{}: {}", phase, text(&o));
        assert!(text(&o).contains("add_service_permanent"), "{}", text(&o));
        assert_eq!(calls, 0, "{}: ssh -G ran", phase);
        assert_eq!(listener.accepted(), 0, "{}: a host was contacted", phase);
    }
}

#[test]
fn a_limited_or_selected_run_is_refused_before_resolving_or_contacting_any_host() {
    // `--limit` and a selector argument take their own static path
    // (`limit_source`); the gate stops plan and apply there too, before
    // `ssh -G` and before anything connects.
    let d = tempfile::tempdir().unwrap();
    let root = first_party_root_allowing(d.path(), "[]");
    if !ancestors_trusted(&root) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return;
    }
    let listener = CountingListener::new();
    let inv = two_host_inventory(d.path(), listener.port());
    let r = d.path().join("r.yml");
    std::fs::write(
        &r,
        "version: 1\ntargets:\n  groups: [web]\nplugins:\n  - { id: firewalld, version: 0.1.0 }\nresources:\n  - id: a\n    type: firewalld.service\n    with: { zone: public, service: http, state: present }\n",
    )
    .unwrap();
    let rs = r.to_str().unwrap();
    let rootp = root.to_str().unwrap();
    for phase in ["plan", "apply"] {
        for args in [
            vec![
                phase,
                rs,
                "--inventory",
                &inv,
                "--limit",
                "web01",
                "--plugin-root",
                rootp,
            ],
            vec![
                phase,
                rs,
                "web01,web02",
                "--inventory",
                &inv,
                "--plugin-root",
                rootp,
            ],
        ] {
            let (o, calls) = sinter_recording_ssh(&args, d.path());
            assert_eq!(o.status.code(), Some(2), "{:?}: {}", args, text(&o));
            assert!(text(&o).contains(C1_GATE), "{:?}: {}", args, text(&o));
            assert_eq!(calls, 0, "{:?}: ssh -G ran", args);
            assert_eq!(listener.accepted(), 0, "{:?}: a host was contacted", args);
        }
    }
}

// ---------------------------------------------------------------------------
// PM-3: `sinter plugin install` and `sinter plugin remove` (DESIGN §38.16)
// ---------------------------------------------------------------------------

/// `sinter` with HOME at `home`, stdin closed (no terminal), optionally under
/// a shell `umask`.
fn sinter_home(args: &[&str], home: &Path, umask: Option<&str>) -> Output {
    let mut c = match umask {
        Some(u) => {
            let mut c = Command::new("/bin/sh");
            c.arg("-c")
                .arg(format!("umask {} && exec \"$0\" \"$@\"", u))
                .arg(env!("CARGO_BIN_EXE_sinter"));
            c
        }
        None => Command::new(env!("CARGO_BIN_EXE_sinter")),
    };
    c.args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

/// A HOME whose ancestors pass the plugin root checks, or `None` (the test
/// then says why and checks nothing; it is not counted as verified).
fn trusted_home() -> Option<tempfile::TempDir> {
    let d = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    if !ancestors_trusted(d.path()) {
        eprintln!("temporary directory ancestors are not trusted here; skipped");
        return None;
    }
    Some(d)
}

#[test]
fn install_and_remove_through_the_cli() {
    let Some(d) = trusted_home() else { return };
    let home = d.path();
    let root = home.join(".config/sinter/plugins");

    // dry run: nothing is created
    let o = sinter_home(
        &["plugin", "install", "firewalld@0.2.0", "--dry-run"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        text(&o).contains("Residual risk (DESIGN §38.13)"),
        "{}",
        text(&o)
    );
    assert!(
        text(&o).contains("Mutate operations allowed: none"),
        "{}",
        text(&o)
    );
    assert!(!home.join(".config").exists());

    // no terminal, no --yes: refused, nothing created
    let o = sinter_home(&["plugin", "install", "firewalld@0.2.0"], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("confirmation needed"), "{}", text(&o));
    assert!(!home.join(".config").exists());

    // --yes under umask 000: exact private modes, JSON report
    let o = sinter_home(
        &["plugin", "install", "firewalld@0.2.0", "--yes", "--json"],
        home,
        Some("000"),
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(j["result"], "installed");
    assert_eq!(j["verify"], "ok");
    assert_eq!(j["allowed_mutate"], serde_json::json!([]));
    for p in [
        home.join(".config"),
        home.join(".config/sinter"),
        root.clone(),
        root.join("catalogs"),
        root.join("plugins"),
    ] {
        assert_eq!(mode_of(&p), 0o700, "{}", p.display());
    }
    for p in [
        root.join("trust.toml"),
        root.join(".lock"),
        root.join("catalogs/firewalld-0.2.0.catalog.toml"),
        root.join("plugins/firewalld-0.2.0.plugin.toml"),
    ] {
        assert_eq!(mode_of(&p), 0o600, "{}", p.display());
    }

    // list and verify read it back
    let o = sinter_home(
        &["plugin", "verify", "firewalld@0.2.0", "--json"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json_of(&o)["plugins"][0]["status"], "ok");

    // --yes never allows a mutate operation; explicit names do
    let o = sinter_home(
        &[
            "plugin",
            "install",
            "firewalld@0.1.0",
            "--yes",
            "--allow-mutate",
            "add_service_runtime,add_service_permanent",
            "--json",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(
        json_of(&o)["allowed_mutate"],
        serde_json::json!(["add_service_runtime", "add_service_permanent"])
    );

    // again: nothing to do
    let o = sinter_home(
        &["plugin", "install", "firewalld@0.2.0", "--yes"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("Result: nothing-to-do"), "{}", text(&o));

    // remove without --yes: refused; with --yes: removed, 0.1.0 untouched
    let o = sinter_home(&["plugin", "remove", "firewalld@0.2.0"], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(root.join("plugins/firewalld-0.2.0.plugin.toml").exists());
    let o = sinter_home(
        &["plugin", "remove", "firewalld@0.2.0", "--yes", "--json"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(
        (j["result"].as_str(), j["trust"].as_str()),
        (Some("removed"), Some("rewritten"))
    );
    assert!(!root.join("plugins/firewalld-0.2.0.plugin.toml").exists());
    assert!(root.join("trust.toml.prev").exists());
    let o = sinter_home(&["plugin", "verify", "firewalld@0.1.0"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

#[test]
fn install_and_remove_refuse_bad_names_and_unknown_plugins_with_exit_2() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        vec!["plugin", "install", "../etc@1.0.0", "--yes"],
        vec!["plugin", "install", "firewalld", "--yes"],
        vec!["plugin", "install", "firewalld@9.9.9", "--yes"],
        vec!["plugin", "remove", "firewalld@9.9.9", "--yes"],
        vec![
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--allow-mutate",
            "query_port_runtime",
        ],
        vec![
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--allow-mutate-for",
            "firewalld.zone",
        ],
    ] {
        let o = sinter_home(&args, d.path(), None);
        assert_eq!(o.status.code(), Some(2), "{:?}: {}", args, text(&o));
        assert!(!d.path().join(".config").exists(), "{:?}", args);
    }
}

#[test]
fn install_and_remove_are_not_mcp_tools() {
    for n in sinter::mcp::tool_names() {
        assert!(
            !n.contains("install")
                && !n.contains("remove")
                && !n.contains("plugin")
                && !n.contains("publisher")
                && !n.contains("permit"),
            "{}",
            n
        );
    }
}

/// Linux: a default ACL on the parent that would give new files group and
/// other write access. install sets the modes on the new descriptors, so the
/// ACL mask follows them and the loader accepts the result (DESIGN §38.5).
#[cfg(target_os = "linux")]
#[test]
fn install_under_a_default_acl_still_gives_private_modes() {
    let Some(d) = trusted_home() else { return };
    let home = d.path();
    let ok = Command::new("setfacl")
        .args(["-d", "-m", "g::rwx,o::rwx,m::rwx"])
        .arg(home)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("setfacl is not available here; skipped");
        return;
    }
    let o = sinter_home(
        &["plugin", "install", "firewalld@0.2.0", "--yes"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let root = home.join(".config/sinter/plugins");
    assert_eq!(mode_of(&root) & 0o077, 0);
    assert_eq!(mode_of(&root.join("trust.toml")) & 0o077, 0);
    let o = sinter_home(&["plugin", "verify", "firewalld@0.2.0"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

// ---------------------------------------------------------------------------
// v1.19.0 G PIN-4 / PIN-5 (G-IMPL-PLAN-R4 §3): the CLI surface of the
// planned third-party tier does not exist yet.
// ---------------------------------------------------------------------------

/// PIN-4, changed at stage S5 (intended): a local archive path
/// (`./x.tar.gz`) and a bare archive name (`x.tar`) are now package
/// arguments; a file that is not a valid archive is refused by the package
/// reader. A `github:` source and a URL stay refused, now with the offline
/// install message. In every case: exit 2, no root created, the archive not
/// changed, nothing extracted next to it.
#[test]
fn g_pin4_install_refuses_bad_archives_github_and_url_sources_with_exit_2() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let work = d.path().join("work");
    std::fs::create_dir(&work).unwrap();
    let archive = b"not a real archive\n";
    std::fs::write(work.join("x.tar.gz"), archive).unwrap();
    std::fs::write(work.join("x.tar"), archive).unwrap();
    let root = d.path().join("root");
    for (src, want) in [
        ("./x.tar.gz", "plugin"),
        ("x.tar", "plugin"),
        ("github:o/r@1.0.0", "offline install"),
        ("https://example.invalid/r@1.0.0", "offline install"),
    ] {
        for extra in [&[][..], &["--plugin-root", root.to_str().unwrap()][..]] {
            let mut args = vec!["plugin", "install", src, "--yes"];
            args.extend_from_slice(extra);
            let o = Command::new(env!("CARGO_BIN_EXE_sinter"))
                .args(&args)
                .current_dir(&work)
                .env("HOME", &home)
                .env_remove("XDG_CONFIG_HOME")
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert_eq!(o.status.code(), Some(2), "{:?}: {}", args, text(&o));
            assert!(text(&o).contains(want), "{:?}: {}", args, text(&o));
            assert!(!home.join(".config").exists(), "{:?}", args);
            assert!(!root.exists(), "{:?}", args);
        }
    }
    assert_eq!(std::fs::read(work.join("x.tar.gz")).unwrap(), archive);
    assert_eq!(std::fs::read(work.join("x.tar")).unwrap(), archive);
    let mut left: Vec<_> = std::fs::read_dir(&work)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["x.tar", "x.tar.gz"]);
}

/// v1.19.0 G-1 S4: `--dev-plugins` is an option of validate, plan, apply
/// and audit only; it prints the fixed "not an OS sandbox" warning on
/// stderr and still refuses a recipe whose plugin no store pins.
#[test]
fn g_s4_dev_plugins_is_an_option_of_the_loading_commands() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("r.yml");
    std::fs::write(&r, PLUGIN_RECIPE).unwrap();
    let r = r.to_str().unwrap();
    for args in [
        vec!["validate", r, "--dev-plugins"],
        vec!["plan", r, "--host", "h.invalid", "--dev-plugins"],
        vec!["apply", r, "--host", "h.invalid", "--dev-plugins"],
        vec!["audit", r, "--host", "h.invalid", "--dev-plugins"],
    ] {
        let o = sinter_home(&args, d.path(), None);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("unexpected argument"), "{:?}: {}", args, err);
        assert!(err.contains("is not an OS sandbox"), "{:?}: {}", args, err);
        assert_ne!(o.status.code(), Some(0), "{:?}: {}", args, text(&o));
    }
    let o = sinter_home(&["validate", "--help"], d.path(), None);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("not an OS sandbox"),
        "{}",
        text(&o)
    );
}

/// PIN-5, changed at stages S4-S6 (intended): `--dev-plugins` exists on
/// validate, plan, apply and audit (S4) and on `plugin list` / `plugin
/// verify` (S5); `install --unsigned` (S5), `plugin update` with
/// `--keep-mutate`, `permit`, `unpermit` and `publisher` (S6) exist. What
/// stays refused by the argument parser, unchanged: `--dev-plugins` on
/// `serve`, `runner` and `mcp`, on `plugin install` and `plugin remove`
/// (they take `--unsigned` and `--dev`), and `--keep-mutate` on `install`.
#[test]
fn g_pin5_dev_plugins_stays_refused_where_it_does_not_belong() {
    let d = tempfile::tempdir().unwrap();
    let cases: Vec<Vec<&str>> = vec![
        vec![
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--dev-plugins",
        ],
        vec![
            "plugin",
            "remove",
            "firewalld@0.2.0",
            "--yes",
            "--dev-plugins",
        ],
        vec![
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--keep-mutate",
        ],
        vec!["serve", "--dev-plugins"],
        vec!["runner", "--dev-plugins"],
        vec!["mcp", "--dev-plugins"],
    ];
    for args in cases {
        let o = sinter_home(&args, d.path(), None);
        assert_eq!(o.status.code(), Some(2), "{:?}: {}", args, text(&o));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("unexpected argument") || err.contains("unrecognized subcommand"),
            "{:?}: {}",
            args,
            err
        );
        assert!(o.stdout.is_empty(), "{:?}", args);
        assert!(!d.path().join(".config").exists(), "{:?}", args);
    }
    // The new arguments parse (each refused for its own reason, exit 2,
    // nothing created: no package, no installed plugin, no terminal).
    for args in [
        vec!["plugin", "list", "--dev-plugins", "--json"],
        vec!["plugin", "verify", "--dev-plugins"],
        vec![
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--unsigned",
        ],
        vec![
            "plugin",
            "update",
            "./missing-package",
            "--yes",
            "--keep-mutate",
        ],
        vec!["plugin", "permit", "x_y@0.1.0", "--allow-mutate", "op"],
        vec!["plugin", "unpermit", "x_y@0.1.0", "op"],
        vec!["plugin", "publisher", "list"],
    ] {
        let o = sinter_home(&args, d.path(), None);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            !err.contains("unexpected argument") && !err.contains("unrecognized subcommand"),
            "{:?}: {}",
            args,
            err
        );
        assert!(!d.path().join(".config").exists(), "{:?}", args);
    }
    // a first-party ID@VERSION takes none of the package options
    let o = sinter_home(
        &[
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--yes",
            "--unsigned",
        ],
        d.path(),
        None,
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o).contains("option for a local package"),
        "{}",
        text(&o)
    );
}

// ---------------------------------------------------------------------------
// v1.19.0 G-1 S5-S6: third-party and development packages through the CLI
// ---------------------------------------------------------------------------

const SAMPLE_CAT: &str = include_str!(
    "../docs/design/v1.19.0/third-party-plugin-sample/catalogs/example_sebool-0.1.0.catalog.toml"
);
const SAMPLE_PLG: &str = include_str!(
    "../docs/design/v1.19.0/third-party-plugin-sample/plugins/example_sebool-0.1.0.plugin.toml"
);
const SEBOOL_RECIPE: &str = "version: 1\nplugins:\n  - { id: example_sebool, version: 0.1.0 }\nresources:\n  - id: b\n    type: example_sebool.boolean\n    with: { boolean: httpd_can_network_connect, value: \"on\" }\n";

/// A package directory of the design sample; signed with `key` when given
/// (`ssh-keygen -Y sign`, namespace sinter-plugin@v1).
fn sample_package(dir: &Path, key: Option<&Path>) -> std::path::PathBuf {
    let p = dir.join("example_sebool-0.1.0");
    std::fs::create_dir_all(p.join("catalogs")).unwrap();
    std::fs::create_dir_all(p.join("plugins")).unwrap();
    let manifest = format!(
        "format = 1\n\n[package]\nid = \"example_sebool\"\nversion = \"0.1.0\"\npublisher = \"example-dev\"\nsummary = {{ en = \"SELinux booleans (sample)\" }}\nlicense = \"Apache-2.0\"\n\n[compat]\nsinter = \">=1.18.0, <2.0.0\"\nplugin_format = 1\n\n[[file]]\npath = \"catalogs/example_sebool-0.1.0.catalog.toml\"\nsha256 = \"{}\"\n\n[[file]]\npath = \"plugins/example_sebool-0.1.0.plugin.toml\"\nsha256 = \"{}\"\n\n[permissions]\nobserve = [\"selinux_enabled\", \"boolean_value\"]\nmutate = [\"set_on_persistent\", \"set_off_persistent\"]\n",
        sha256_hex(SAMPLE_CAT.as_bytes()),
        sha256_hex(SAMPLE_PLG.as_bytes())
    );
    std::fs::write(p.join("sinter-plugin.toml"), &manifest).unwrap();
    std::fs::write(
        p.join("catalogs/example_sebool-0.1.0.catalog.toml"),
        SAMPLE_CAT,
    )
    .unwrap();
    std::fs::write(
        p.join("plugins/example_sebool-0.1.0.plugin.toml"),
        SAMPLE_PLG,
    )
    .unwrap();
    if let Some(k) = key {
        let o = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", "sinter-plugin@v1", "-f"])
            .arg(k)
            .arg(p.join("sinter-plugin.toml"))
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
    }
    p
}

/// An Ed25519 key in a private 0700 directory (KEY-1: removed with it).
fn test_key() -> (tempfile::TempDir, std::path::PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let k = d.path().join("k");
    let o = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
        .arg(&k)
        .output()
        .unwrap();
    assert!(o.status.success());
    let o = Command::new("/usr/bin/ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(k.with_extension("pub"))
        .output()
        .unwrap();
    let fp = String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();
    (d, k, fp)
}

#[test]
fn g_s5_a_signed_package_through_the_cli() {
    let Some(d) = trusted_home() else { return };
    let home = d.path();
    let root = home.join(".config/sinter/plugins");
    let (_kd, key, fp) = test_key();
    let work = tempfile::tempdir().unwrap();
    let pkg = sample_package(work.path(), Some(&key));
    let pkg = pkg.to_str().unwrap();
    let pubf = key.with_extension("pub");
    let pubf = pubf.to_str().unwrap();

    // publisher add: --yes needs --fingerprint
    let o = sinter_home(
        &["plugin", "publisher", "add", "example-dev", pubf, "--yes"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("--fingerprint"), "{}", text(&o));
    let o = sinter_home(
        &[
            "plugin",
            "publisher",
            "add",
            "example-dev",
            pubf,
            "--yes",
            "--fingerprint",
            &fp,
            "--json",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json_of(&o)["result"], "added");
    assert_eq!(mode_of(&root.join("third-party.toml")), 0o600);

    // install: dry run shows the plan; --yes needs --catalog-sha256
    let o = sinter_home(&["plugin", "install", pkg, "--dry-run"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    for want in [
        "THIRD-PARTY",
        &fp,
        "A valid signature shows who published these files",
        "/usr/sbin/setsebool   NEW",
    ] {
        assert!(text(&o).contains(want), "{}: {}", want, text(&o));
    }
    assert!(!root.join("third-party").exists());
    let o = sinter_home(&["plugin", "install", pkg, "--yes"], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("--catalog-sha256"), "{}", text(&o));
    let csha = sha256_hex(SAMPLE_CAT.as_bytes());
    let o = sinter_home(
        &[
            "plugin",
            "install",
            pkg,
            "--yes",
            "--catalog-sha256",
            &csha,
            "--json",
        ],
        home,
        Some("000"),
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(
        (
            j["result"].as_str(),
            j["verify"].as_str(),
            j["tier"].as_str()
        ),
        (Some("installed"), Some("ok"), Some("third-party"))
    );
    assert_eq!(j["allowed_mutate"], serde_json::json!([]));
    assert_eq!(
        mode_of(&root.join("third-party/catalogs/example_sebool-0.1.0.catalog.toml")),
        0o600
    );
    assert_eq!(mode_of(&root.join("third-party/catalogs")), 0o700);

    // list and verify show it; a recipe loads it (validate)
    let o = sinter_home(&["plugin", "list", "--json"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let j = json_of(&o);
    assert_eq!(j["stores"]["plugins"][0]["id"], "example_sebool");
    assert_eq!(j["stores"]["plugins"][0]["status"], "installed");
    // TG-21-b: the dates of installation, approval and key state
    for f in ["installed_at", "approved_at", "key_state_changed_at"] {
        assert!(j["stores"]["plugins"][0][f].is_string(), "{}: {}", f, j);
    }
    assert_eq!(j["stores"]["plugins"][0]["key_state"], "active");
    let o = sinter_home(&["plugin", "verify", "--json"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json_of(&o)["ok"], true);
    let o = sinter_home(&["plugin", "verify", "example_sebool@0.1.0"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let r = work.path().join("r.yml");
    std::fs::write(&r, SEBOOL_RECIPE).unwrap();
    let o = sinter_home(&["validate", r.to_str().unwrap()], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));

    // permit / unpermit, publisher list
    let o = sinter_home(
        &[
            "plugin",
            "permit",
            "example_sebool@0.1.0",
            "--allow-mutate",
            "set_on_persistent",
            "--yes",
            "--json",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(
        json_of(&o)["allowed_mutate"],
        serde_json::json!(["set_on_persistent"])
    );
    let o = sinter_home(
        &[
            "plugin",
            "unpermit",
            "example_sebool@0.1.0",
            "--all",
            "--yes",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = sinter_home(&["plugin", "publisher", "list", "--json"], home, None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json_of(&o)["keys"][0]["key"]["fingerprint"], fp);

    // revoke: the plugin stops loading from the next run
    let o = sinter_home(
        &["plugin", "publisher", "revoke", "example-dev", "--yes"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = sinter_home(&["validate", r.to_str().unwrap()], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("revoked"), "{}", text(&o));
    let o = sinter_home(&["plugin", "verify"], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("revoked-key"), "{}", text(&o));

    // remove: files go, a tombstone stays
    let o = sinter_home(
        &[
            "plugin",
            "remove",
            "example_sebool@0.1.0",
            "--yes",
            "--json",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json_of(&o)["result"], "removed");
    assert!(!root
        .join("third-party/catalogs/example_sebool-0.1.0.catalog.toml")
        .exists());
}

#[test]
fn g_s5_an_unsigned_package_goes_to_a_development_root_only() {
    let Some(d) = trusted_home() else { return };
    let home = d.path();
    let work = tempfile::tempdir().unwrap();
    let pkg = sample_package(work.path(), None);
    let pkg = pkg.to_str().unwrap();
    // without --unsigned: refused (not signed)
    let o = sinter_home(&["plugin", "install", pkg, "--yes"], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // into the default root, which then holds trust.toml: refused (R4-D4)
    let o = sinter_home(
        &["plugin", "install", "firewalld@0.2.0", "--yes"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let csha = sha256_hex(SAMPLE_CAT.as_bytes());
    let o = sinter_home(
        &[
            "plugin",
            "install",
            pkg,
            "--unsigned",
            "--yes",
            "--catalog-sha256",
            &csha,
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("root of its own"), "{}", text(&o));
    // a dedicated development root
    let dev = home.join("dev-root");
    let devs = dev.to_str().unwrap();
    let o = sinter_home(
        &[
            "plugin",
            "install",
            pkg,
            "--unsigned",
            "--plugin-root",
            devs,
            "--dry-run",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("is not an OS sandbox"), "{}", text(&o));
    let o = sinter_home(
        &[
            "plugin",
            "install",
            pkg,
            "--unsigned",
            "--plugin-root",
            devs,
            "--yes",
            "--catalog-sha256",
            &csha,
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(dev.join("dev/dev.toml").exists());
    // loaded only with --dev-plugins; list hides it without
    let r = work.path().join("r.yml");
    std::fs::write(&r, SEBOOL_RECIPE).unwrap();
    let rs = r.to_str().unwrap();
    let o = sinter_home(&["validate", rs, "--plugin-root", devs], home, None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = sinter_home(
        &["validate", rs, "--plugin-root", devs, "--dev-plugins"],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("is not an OS sandbox"), "{}", text(&o));
    let o = sinter_home(
        &["plugin", "list", "--plugin-root", devs, "--json"],
        home,
        None,
    );
    assert_eq!(json_of(&o)["stores"]["development_hidden"], 1);
    let o = sinter_home(
        &["plugin", "list", "--plugin-root", devs, "--dev-plugins"],
        home,
        None,
    );
    assert!(text(&o).contains("unsigned-dev"), "{}", text(&o));
    // first-party into the development root: refused (R4-D4)
    let o = sinter_home(
        &[
            "plugin",
            "install",
            "firewalld@0.2.0",
            "--plugin-root",
            devs,
            "--yes",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("development store"), "{}", text(&o));
    // remove --dev
    let o = sinter_home(
        &[
            "plugin",
            "remove",
            "example_sebool@0.1.0",
            "--dev",
            "--plugin-root",
            devs,
            "--yes",
        ],
        home,
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

/// S7: the local acceptance script of the sample third-party plugin
/// (`examples/third-party-plugin/e2e-local-acceptance.sh`) against this
/// build. On Linux it also runs plan, apply and audit on the local target;
/// elsewhere it reports those steps as SKIP. Its log must not contain key
/// material.
#[test]
fn g_s7_the_local_acceptance_script_passes() {
    let Some(d) = trusted_home() else { return };
    if !Path::new("/usr/bin/ssh-keygen").exists() {
        eprintln!("no /usr/bin/ssh-keygen; skipped");
        return;
    }
    let log = d.path().join("e2e.log");
    let o = Command::new("/bin/sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/third-party-plugin/e2e-local-acceptance.sh"
        ))
        .args(["--work-base", d.path().to_str().unwrap(), "--log"])
        .arg(&log)
        .arg(env!("CARGO_BIN_EXE_sinter"))
        .env("TMPDIR", d.path())
        .output()
        .unwrap();
    let log = std::fs::read_to_string(&log).unwrap();
    assert_eq!(o.status.code(), Some(0), "{}\n{}", text(&o), log);
    assert!(
        log.contains("RESULT: ") && log.contains(" 0 failed"),
        "{}",
        log
    );
    for bad in ["PRIVATE KEY", "ssh-ed25519 AAAA", "BEGIN SSH SIGNATURE"] {
        assert!(!log.contains(bad), "{}", bad);
    }
    // only the log is left below the base: the work directory is removed
    let left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from("e2e.log")]);
}
