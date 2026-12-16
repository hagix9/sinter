//! Test fixtures for the third-party tiers (v1.19.0 G-1 S4-S6): a protected
//! plugin root below a temporary boundary, Ed25519 keys made by `ssh-keygen`
//! in a private 0700 directory (KEY-1: removed with the test, never printed
//! or written elsewhere), the design sample's files, and store builders.

#![allow(dead_code)] // shared by the S4-S6 test modules

use super::package;
use super::protect::sha256_hex;
use super::tpstore::*;
use super::verify;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const KEYGEN: &str = "/usr/bin/ssh-keygen";
pub(crate) const CAT: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/catalogs/example_sebool-0.1.0.catalog.toml"
);
pub(crate) const PLG: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/plugins/example_sebool-0.1.0.plugin.toml"
);
/// The sample third-party plugin of `examples/third-party-plugin/` (S7).
pub(crate) const MARKER_CAT: &str = include_str!(
    "../../examples/third-party-plugin/example_marker/catalogs/example_marker-0.1.0.catalog.toml"
);
pub(crate) const MARKER_PLG: &str = include_str!(
    "../../examples/third-party-plugin/example_marker/plugins/example_marker-0.1.0.plugin.toml"
);
pub(crate) const MARKER_MANIFEST_IN: &str =
    include_str!("../../examples/third-party-plugin/example_marker/sinter-plugin.toml.in");
pub(crate) const T: &str = "2026-12-16T00:00:00Z";

pub(crate) fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

pub(crate) struct Key {
    _dir: tempfile::TempDir,
    pub private: PathBuf,
    pub public_file: PathBuf,
    pub pubkey: String,
    pub blob: Vec<u8>,
    pub fp: String,
}

/// A fresh Ed25519 key in its own 0700 directory (KEY-1).
pub(crate) fn key(comment: &str) -> Key {
    let dir = tempfile::Builder::new()
        .prefix("sinter-g1-key-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let private = dir.path().join("k");
    let out = Command::new(KEYGEN)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(&private)
        .output()
        .unwrap();
    assert!(out.status.success());
    let public_file = private.with_extension("pub");
    let text = std::fs::read_to_string(&public_file).unwrap();
    let mut f = text.split_whitespace();
    let pubkey = format!("{} {}", f.next().unwrap(), f.next().unwrap());
    let blob = package::parse_public_key(&pubkey).unwrap().blob;
    let fp = sha256_hex(&blob);
    Key {
        _dir: dir,
        private,
        public_file,
        pubkey,
        blob,
        fp,
    }
}

impl Key {
    pub(crate) fn openssh(&self) -> String {
        openssh_fingerprint(&self.blob)
    }
    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        crate::sshsig::keygen_sign(Path::new(KEYGEN), &self.private, package::NAMESPACE, msg)
            .unwrap()
    }
}

/// The manifest of a package holding `catalog` and `plugin` (id and version
/// from the plugin text).
pub(crate) fn manifest_for(
    id: &str,
    version: &str,
    publisher: &str,
    catalog: &str,
    plugin: &str,
    extra: &str,
) -> String {
    let c: super::format::CatalogFile = verify::parse(catalog.as_bytes(), "c").unwrap();
    let q = |v: Vec<String>| {
        v.iter()
            .map(|s| format!("\"{}\"", s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let obs = q(c
        .op
        .iter()
        .filter(|o| o.class == "observe")
        .map(|o| o.id.clone())
        .collect());
    let mutate = q(c
        .op
        .iter()
        .filter(|o| o.class == "mutate")
        .map(|o| o.id.clone())
        .collect());
    format!(
        "format = 1\n\n[package]\nid = \"{id}\"\nversion = \"{version}\"\npublisher = \"{publisher}\"\nsummary = {{ en = \"SELinux booleans (sample)\" }}\nlicense = \"Apache-2.0\"\n\n[compat]\nsinter = \">=1.18.0, <2.0.0\"\nplugin_format = 1\n\n[[file]]\npath = \"catalogs/{id}-{version}.catalog.toml\"\nsha256 = \"{}\"\n\n[[file]]\npath = \"plugins/{id}-{version}.plugin.toml\"\nsha256 = \"{}\"\n\n[permissions]\nobserve = [{obs}]\nmutate = [{mutate}]\n{extra}",
        sha256_hex(catalog.as_bytes()),
        sha256_hex(plugin.as_bytes()),
    )
}

/// Write a package directory; signed by `k` when given. Returns its path.
pub(crate) fn write_package(
    dir: &Path,
    manifest: &str,
    catalog: &str,
    plugin: &str,
    id: &str,
    version: &str,
    k: Option<&Key>,
) -> PathBuf {
    let p = dir.join(format!("{}-{}", id, version));
    std::fs::create_dir_all(p.join("catalogs")).unwrap();
    std::fs::create_dir_all(p.join("plugins")).unwrap();
    std::fs::write(p.join("sinter-plugin.toml"), manifest).unwrap();
    std::fs::write(
        p.join(format!("catalogs/{}-{}.catalog.toml", id, version)),
        catalog,
    )
    .unwrap();
    std::fs::write(
        p.join(format!("plugins/{}-{}.plugin.toml", id, version)),
        plugin,
    )
    .unwrap();
    if let Some(k) = k {
        std::fs::write(
            p.join("sinter-plugin.toml.sig"),
            k.sign(manifest.as_bytes()),
        )
        .unwrap();
    }
    p
}

/// The sample at another version (same operations).
pub(crate) fn sample_at(version: &str) -> (String, String) {
    (
        CAT.replace("version = \"0.1.0\"", &format!("version = \"{}\"", version)),
        PLG.replace("\"0.1.0\"", &format!("\"{}\"", version)),
    )
}

pub(crate) struct Root {
    _tmp: tempfile::TempDir,
    pub boundary: PathBuf,
    pub root: PathBuf,
}

pub(crate) fn root() -> Root {
    let tmp = tempfile::tempdir().unwrap();
    let boundary = tmp.path().to_path_buf();
    let root = boundary.join("root");
    std::fs::create_dir(&root).unwrap();
    mode(&root, 0o700);
    Root {
        _tmp: tmp,
        boundary,
        root,
    }
}

impl Root {
    pub(crate) fn put(&self, rel: &str, body: &[u8]) {
        let p = self.root.join(rel);
        if let Some(d) = p.parent() {
            if !d.exists() {
                std::fs::create_dir_all(d).unwrap();
                let mut a = d.to_path_buf();
                while a != self.root {
                    mode(&a, 0o700);
                    a = a.parent().unwrap().to_path_buf();
                }
            }
        }
        std::fs::write(&p, body).unwrap();
        mode(&p, 0o600);
    }
    pub(crate) fn bytes(&self, rel: &str) -> Option<Vec<u8>> {
        std::fs::read(self.root.join(rel)).ok()
    }
    pub(crate) fn store(&self) -> Store {
        parse(&self.bytes(STORE).unwrap(), Kind::ThirdParty).unwrap()
    }
    pub(crate) fn dev_store(&self) -> Store {
        parse(&self.bytes("dev/dev.toml").unwrap(), Kind::Dev).unwrap()
    }
}

pub(crate) fn pk(publisher: &str, k: &Key, state: KeyState) -> PublisherKey {
    PublisherKey {
        publisher: publisher.into(),
        key: k.fp.clone(),
        pubkey: k.pubkey.clone(),
        state,
        added_at: T.into(),
        state_changed_at: T.into(),
    }
}

/// Pin, L2 and (when `mutate` is not empty) L3 for `catalog`/`plugin` under
/// `key` (a fingerprint, or `unsigned`).
pub(crate) fn records(
    catalog: &str,
    plugin: &str,
    publisher: &str,
    key: &str,
    mutate: &[&str],
) -> (Pin, CatalogApproval, Option<MutateGrant>) {
    let c: super::format::CatalogFile = verify::parse(catalog.as_bytes(), "c").unwrap();
    let csha = sha256_hex(catalog.as_bytes());
    let dev = key == UNSIGNED;
    let pin = Pin {
        id: c.id.clone(),
        version: c.version.clone(),
        publisher: publisher.into(),
        key: key.into(),
        manifest_sha256: sha256_hex(b"manifest"),
        signature_sha256: (!dev).then(|| sha256_hex(b"sig")),
        catalog_sha256: csha.clone(),
        plugin_sha256: sha256_hex(plugin.as_bytes()),
        plugin_format: 1,
        installed_at: T.into(),
    };
    let l2 = CatalogApproval {
        id: c.id.clone(),
        version: c.version.clone(),
        catalog_sha256: csha.clone(),
        key: key.into(),
        attested_observe: c
            .op
            .iter()
            .filter(|o| o.class == "observe")
            .map(|o| o.id.clone())
            .collect(),
        programs: programs_of(&c),
        approved_at: T.into(),
    };
    let l3 = (!mutate.is_empty()).then(|| MutateGrant {
        id: c.id.clone(),
        version: c.version.clone(),
        catalog_sha256: csha,
        key: key.into(),
        ops: mutate
            .iter()
            .map(|m| GrantedOp {
                op: m.to_string(),
                def_sha256: def_sha256(c.op.iter().find(|o| o.id == *m).unwrap()),
            })
            .collect(),
        granted_at: T.into(),
        granted_by: GrantedBy::Install,
    });
    (pin, l2, l3)
}

/// A root with the sample installed by hand in the signed store under `k`.
pub(crate) fn signed_root(k: &Key, mutate: &[&str]) -> Root {
    let r = root();
    let (pin, l2, l3) = records(CAT, PLG, "example-dev", &k.fp, mutate);
    let s = Store {
        generation: 1,
        publisher_key: vec![pk("example-dev", k, KeyState::Active)],
        package: vec![pin],
        catalog_approval: vec![l2],
        mutate_grant: l3.into_iter().collect(),
        ..Store::default()
    };
    r.put(STORE, &to_bytes(&s, Kind::ThirdParty).unwrap());
    r.put(
        "third-party/catalogs/example_sebool-0.1.0.catalog.toml",
        CAT.as_bytes(),
    );
    r.put(
        "third-party/plugins/example_sebool-0.1.0.plugin.toml",
        PLG.as_bytes(),
    );
    r
}

/// A root with `catalog`/`plugin` (one id, version 0.1.0) installed by
/// hand in the signed store under `k`.
pub(crate) fn signed_root_with(k: &Key, catalog: &str, plugin: &str, mutate: &[&str]) -> Root {
    let r = root();
    let (pin, l2, l3) = records(catalog, plugin, "example-dev", &k.fp, mutate);
    let (id, v) = (pin.id.clone(), pin.version.clone());
    let s = Store {
        generation: 1,
        publisher_key: vec![pk("example-dev", k, KeyState::Active)],
        package: vec![pin],
        catalog_approval: vec![l2],
        mutate_grant: l3.into_iter().collect(),
        ..Store::default()
    };
    r.put(STORE, &to_bytes(&s, Kind::ThirdParty).unwrap());
    r.put(
        &format!("third-party/catalogs/{}-{}.catalog.toml", id, v),
        catalog.as_bytes(),
    );
    r.put(
        &format!("third-party/plugins/{}-{}.plugin.toml", id, v),
        plugin.as_bytes(),
    );
    r
}

/// Write a store as it is (tests that break it on purpose).
pub(crate) fn write_store(r: &Root, s: &Store) {
    r.put(STORE, &to_bytes(s, Kind::ThirdParty).unwrap());
}
