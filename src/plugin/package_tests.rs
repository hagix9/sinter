//! v1.19.0 G-1 S2: the third-party package reader (ADR 0011 §9, OD-G4,
//! OD-G6, OD-G7). The TG numbers are those of ADR 0011 §5 and the R3/R4 test
//! design (TG-03-b, TG-09-b, TG-11-a…g, TG-13-d, TG-14-b, TG-16-a,
//! TG-22-a…c). Archives are built byte by byte here so that every malformed
//! case can be made; one test also reads an archive made by the system `tar`.

use super::package::*;
use super::protect::sha256_hex;
use std::io::Write;

const CAT: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/catalogs/example_sebool-0.1.0.catalog.toml"
);
const PLG: &str = include_str!(
    "../../docs/design/v1.19.0/third-party-plugin-sample/plugins/example_sebool-0.1.0.plugin.toml"
);
const CAT_PATH: &str = "catalogs/example_sebool-0.1.0.catalog.toml";
const PLG_PATH: &str = "plugins/example_sebool-0.1.0.plugin.toml";
const PREFIX: &str = "example_sebool-0.1.0";
/// A syntactically valid armored signature body is not needed by the
/// reader (it only carries it); any small text will do.
const SIG: &[u8] = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";

fn manifest_with(cat: &[u8], plg: &[u8], extra: &str) -> String {
    format!(
        "format = 1\n\n[package]\nid = \"example_sebool\"\nversion = \"0.1.0\"\npublisher = \"example-dev\"\nsummary = {{ en = \"SELinux booleans\", ja = \"SELinux boolean\" }}\nlicense = \"Apache-2.0\"\nhomepage = \"https://example.invalid/x\"\n\n[compat]\nsinter = \">=1.19.0, <2.0.0\"\nplugin_format = 1\nos = [\"el9\", \"el10\"]\n\n[[file]]\npath = \"{}\"\nsha256 = \"{}\"\n\n[[file]]\npath = \"{}\"\nsha256 = \"{}\"\n{}\n[permissions]\nobserve = [\"selinux_enabled\", \"boolean_value\"]\nmutate = [\"set_on_persistent\", \"set_off_persistent\"]\n",
        CAT_PATH,
        sha256_hex(cat),
        PLG_PATH,
        sha256_hex(plg),
        extra
    )
}

fn manifest() -> String {
    manifest_with(CAT.as_bytes(), PLG.as_bytes(), "")
}

/// The members of the good package, without a directory prefix.
fn good() -> Vec<(String, Vec<u8>)> {
    vec![
        ("sinter-plugin.toml".into(), manifest().into_bytes()),
        ("sinter-plugin.toml.sig".into(), SIG.to_vec()),
        (CAT_PATH.into(), CAT.as_bytes().to_vec()),
        (PLG_PATH.into(), PLG.as_bytes().to_vec()),
    ]
}

fn with_prefix(p: &str, m: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    m.into_iter()
        .map(|(n, b)| (format!("{}/{}", p, n), b))
        .collect()
}

// --- ustar builder --------------------------------------------------------

#[derive(Clone, Copy)]
enum Magic {
    Posix,
    Gnu,
    None,
}

fn header(name: &[u8], typeflag: u8, size: usize, magic: Magic) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", size).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = typeflag;
    match magic {
        Magic::Posix => {
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
        }
        Magic::Gnu => {
            h[257..263].copy_from_slice(b"ustar ");
            h[263..265].copy_from_slice(b" \0");
        }
        Magic::None => {}
    }
    checksum(&mut h);
    h
}

fn checksum(h: &mut [u8; 512]) {
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
}

#[derive(Default)]
struct Tar {
    out: Vec<u8>,
}

impl Tar {
    fn raw(&mut self, h: [u8; 512], data: &[u8]) -> &mut Self {
        self.out.extend_from_slice(&h);
        self.out.extend_from_slice(data);
        let pad = data.len().div_ceil(512) * 512 - data.len();
        self.out.extend(std::iter::repeat_n(0u8, pad));
        self
    }
    fn file(&mut self, name: &str, data: &[u8]) -> &mut Self {
        self.raw(
            header(name.as_bytes(), b'0', data.len(), Magic::Posix),
            data,
        )
    }
    fn dir(&mut self, name: &str) -> &mut Self {
        self.raw(header(name.as_bytes(), b'5', 0, Magic::Posix), &[])
    }
    fn files(&mut self, m: &[(String, Vec<u8>)]) -> &mut Self {
        for (n, b) in m {
            self.file(n, b);
        }
        self
    }
    /// Two zero blocks, padded to a 10240-byte record like tar does.
    fn finish(&self) -> Vec<u8> {
        let mut out = self.out.clone();
        out.extend(std::iter::repeat_n(0u8, 1024));
        let rec = out.len().div_ceil(10240) * 10240;
        out.resize(rec, 0);
        out
    }
}

fn tar_of(m: &[(String, Vec<u8>)]) -> Vec<u8> {
    Tar::default().files(m).finish()
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

fn tar(bytes: &[u8]) -> crate::error::Result<Package> {
    from_archive_bytes(Container::Tar, bytes)
}

fn refused(r: crate::error::Result<Package>, want: &str) {
    match r {
        Ok(_) => panic!("accepted, expected a refusal containing {:?}", want),
        Err(e) => {
            assert_eq!(e.kind, crate::error::ErrorKind::Schema);
            assert!(
                e.message.starts_with("plugin package: ") || e.message.starts_with("plugin: "),
                "{}",
                e.message
            );
            assert!(e.message.contains(want), "{:?} lacks {:?}", e.message, want);
        }
    }
}

// --- accepted -------------------------------------------------------------

#[test]
fn a_well_formed_package_is_read_in_every_container() {
    let m = good();
    let p = tar(&tar_of(&m)).unwrap();
    assert_eq!(p.container, Container::Tar);
    assert_eq!(p.prefix, None);
    assert_eq!((p.id(), p.version()), ("example_sebool", "0.1.0"));
    assert_eq!(p.catalog, CAT.as_bytes());
    assert_eq!(p.plugin, PLG.as_bytes());
    assert_eq!(p.catalog_sha256, sha256_hex(CAT.as_bytes()));
    assert_eq!(p.plugin_sha256, sha256_hex(PLG.as_bytes()));
    assert_eq!(p.manifest_sha256, sha256_hex(manifest().as_bytes()));
    assert_eq!(p.signature.as_deref(), Some(SIG));
    assert_eq!(p.signature_sha256, Some(sha256_hex(SIG)));
    assert!(p.extras.is_empty());

    let gzp = from_archive_bytes(Container::TarGz, &gz(&tar_of(&m))).unwrap();
    assert_eq!(gzp.container, Container::TarGz);
    assert_eq!(gzp.manifest_sha256, p.manifest_sha256);

    // TG-11-b: one `<id>-<version>/` directory and `./` are accepted, with
    // the directory entries a tool writes.
    let mut t = Tar::default();
    t.dir("./")
        .dir(&format!("./{}/", PREFIX))
        .dir(&format!("./{}/catalogs/", PREFIX))
        .dir(&format!("./{}/plugins/", PREFIX));
    for (n, b) in with_prefix(PREFIX, good()) {
        t.file(&format!("./{}", n), &b);
    }
    let p = tar(&t.finish()).unwrap();
    assert_eq!(p.prefix.as_deref(), Some(PREFIX));

    // GNU magic (`ustar  \0`, GNU tar's default format).
    let mut t = Tar::default();
    for (n, b) in good() {
        t.raw(header(n.as_bytes(), b'0', b.len(), Magic::Gnu), &b);
    }
    tar(&t.finish()).unwrap();

    // Unsigned packages are read too (whether they may be installed is the
    // install command's decision): no signature member.
    let unsigned: Vec<_> = good()
        .into_iter()
        .filter(|(n, _)| n != "sinter-plugin.toml.sig")
        .collect();
    let p = tar(&tar_of(&unsigned)).unwrap();
    assert!(p.signature.is_none() && p.signature_sha256.is_none());
}

#[test]
fn readme_and_license_are_kept_only_when_listed() {
    let readme = b"# example\n".to_vec();
    let lic = b"Apache-2.0 text\n".to_vec();
    let extra = format!(
        "\n[[file]]\npath = \"README.md\"\nsha256 = \"{}\"\n\n[[file]]\npath = \"LICENSE\"\nsha256 = \"{}\"\n",
        sha256_hex(&readme),
        sha256_hex(&lic)
    );
    let mut m = good();
    m[0].1 = manifest_with(CAT.as_bytes(), PLG.as_bytes(), &extra).into_bytes();
    m.push(("README.md".into(), readme.clone()));
    m.push(("LICENSE".into(), lic));
    let p = tar(&tar_of(&m)).unwrap();
    let names: Vec<_> = p.extras.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["README.md", "LICENSE"]);
    assert_eq!(p.extras[0].bytes, readme);
    // Not listed: refused (TG-11-g).
    let mut m = good();
    m.push(("README.md".into(), readme));
    refused(
        tar(&tar_of(&m)),
        "\"README.md\" is not listed in the manifest",
    );
}

// --- TG-11-a/b: names -------------------------------------------------------

#[test]
fn tg11a_traversal_absolute_backslash_nul_and_deep_names_are_refused() {
    for bad in [
        "../x",
        "/etc/x",
        "a/../../x",
        "catalogs\\x",
        "catalogs/./x",
        "catalogs//x",
        "a\u{1b}b",
    ] {
        let mut m = good();
        m.push((bad.to_string(), b"x".to_vec()));
        refused(tar(&tar_of(&m)), "is refused");
    }
    // Text after the NUL of a name field.
    let mut t = Tar::default();
    t.files(&good());
    t.raw(header(b"LICENSE\0evil", b'0', 1, Magic::Posix), b"x");
    refused(tar(&t.finish()), "data after NUL");
    // Two directory levels above the manifest.
    refused(
        tar(&tar_of(&with_prefix("a/b", good()))),
        "nested more than one directory deep",
    );
    // A member outside the package directory.
    let mut m = with_prefix(PREFIX, good());
    m.push((PLG_PATH.into(), PLG.as_bytes().to_vec()));
    refused(tar(&tar_of(&m)), "outside the package directory");
    // A file below catalogs/ deeper than one level.
    let mut m = good();
    m.push(("catalogs/x/y.toml".into(), b"x".to_vec()));
    refused(tar(&tar_of(&m)), "not at a package location");
    // A file at an unknown directory.
    let mut m = good();
    m.push(("hooks/post-install".into(), b"x".to_vec()));
    refused(tar(&tar_of(&m)), "not at a package location");
}

#[test]
fn tg11b_the_directory_prefix_must_name_the_package() {
    refused(
        tar(&tar_of(&with_prefix("example_sebool-0.2.0", good()))),
        "does not match the package example_sebool@0.1.0",
    );
    refused(
        tar(&tar_of(&with_prefix("other", good()))),
        "expected example_sebool-0.1.0/",
    );
    let mut t = Tar::default();
    t.dir("other/");
    t.files(&good());
    refused(tar(&t.finish()), "not one of the package directories");
}

// --- TG-11-c/d: entry types and header fields -----------------------------

#[test]
fn tg11c_links_are_refused() {
    for (flag, what) in [(b'1', "a hard link"), (b'2', "a symbolic link")] {
        let mut t = Tar::default();
        t.files(&good());
        let mut h = header(b"LICENSE", flag, 0, Magic::Posix);
        h[157..170].copy_from_slice(b"/etc/shadow\0\0");
        checksum(&mut h);
        t.raw(h, &[]);
        refused(tar(&t.finish()), what);
    }
}

#[test]
fn tg11d_devices_fifos_pax_long_names_prefix_base256_and_checksums_are_refused() {
    for (flag, what) in [
        (b'3', "a device file"),
        (b'4', "a device file"),
        (b'6', "a FIFO"),
        (b'7', "a contiguous file"),
        (b'x', "a PAX extended header"),
        (b'g', "a PAX extended header"),
        (b'L', "a GNU long-name record"),
        (b'K', "a GNU long-name record"),
        (b'S', "an unsupported entry type"),
    ] {
        let mut t = Tar::default();
        t.raw(header(b"x", flag, 0, Magic::Posix), &[]);
        t.files(&good());
        refused(tar(&t.finish()), what);
    }
    // Non-empty ustar prefix field.
    let mut t = Tar::default();
    let mut h = header(b"sinter-plugin.toml", b'0', 1, Magic::Posix);
    h[345..352].copy_from_slice(b"catalog");
    checksum(&mut h);
    t.raw(h, b"x");
    refused(tar(&t.finish()), "prefix field");
    // Base-256 size.
    let mut t = Tar::default();
    let mut h = header(b"sinter-plugin.toml", b'0', 1, Magic::Posix);
    h[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    checksum(&mut h);
    t.raw(h, b"x");
    refused(tar(&t.finish()), "invalid size field");
    // Non-octal size.
    let mut t = Tar::default();
    let mut h = header(b"sinter-plugin.toml", b'0', 1, Magic::Posix);
    h[124..136].copy_from_slice(b"0000000000x\0");
    checksum(&mut h);
    t.raw(h, b"x");
    refused(tar(&t.finish()), "invalid size field");
    // Bad checksum.
    let mut t = Tar::default();
    let mut h = header(b"sinter-plugin.toml", b'0', 1, Magic::Posix);
    h[0] = b'S';
    t.raw(h, b"x");
    refused(tar(&t.finish()), "checksum does not match");
    // Old v7 header (no ustar magic).
    let mut t = Tar::default();
    t.raw(header(b"sinter-plugin.toml", b'0', 1, Magic::None), b"x");
    refused(tar(&t.finish()), "not a ustar archive");
    // A link name on a regular file.
    let mut t = Tar::default();
    let mut h = header(b"sinter-plugin.toml", b'0', 1, Magic::Posix);
    h[157] = b'x';
    checksum(&mut h);
    t.raw(h, b"x");
    refused(tar(&t.finish()), "link name");
    // A directory entry with data, a file named like a directory.
    let mut t = Tar::default();
    t.raw(header(b"catalogs/", b'5', 1, Magic::Posix), b"x");
    refused(tar(&t.finish()), "directory entry has data");
    let mut t = Tar::default();
    t.file("catalogs/", b"x");
    refused(tar(&t.finish()), "file with a directory name");
}

// --- TG-11-e: sizes and counts --------------------------------------------

#[test]
fn tg11e_size_and_count_limits_are_enforced() {
    // gzip bomb: decompresses far beyond the limit; reading stops there.
    let bomb = gz(&vec![0u8; MAX_UNPACKED_BYTES * 4]);
    assert!(bomb.len() < 16 * 1024);
    refused(
        from_archive_bytes(Container::TarGz, &bomb),
        "decompresses to more than 524288 bytes",
    );
    // Input over 1 MiB.
    refused(
        tar(&vec![0u8; MAX_INPUT_BYTES + 1]),
        "larger than the 1048576 byte limit",
    );
    // Nine file members.
    let mut m = good();
    for i in 0..5 {
        m.push((format!("x{}", i), b"x".to_vec()));
    }
    refused(tar(&tar_of(&m)), "more than 8 files");
    // Five directory entries.
    let mut t = Tar::default();
    for _ in 0..5 {
        t.dir("catalogs/");
    }
    refused(tar(&t.finish()), "more than 4 directory entries");
    // A TOML member of 64 KiB + 1.
    let mut m = good();
    m[2].1 = vec![b'#'; MAX_TOML_BYTES + 1];
    refused(tar(&tar_of(&m)), "larger than its 65536 byte limit");
    // A signature over 16 KiB.
    let mut m = good();
    m[1].1 = vec![b'A'; MAX_SIG_BYTES + 1];
    refused(tar(&tar_of(&m)), "larger than its 16384 byte limit");
    // More than 256 KiB in all (four more files of 64 KiB each).
    let mut m = good();
    for n in ["README.md", "LICENSE", "a", "b", "c"] {
        m.push((n.to_string(), vec![b'x'; 64 * 1024]));
    }
    m.truncate(8);
    refused(tar(&tar_of(&m)), "larger than 262144 bytes");
}

// --- TG-11-f: structure of the streams --------------------------------------

#[test]
fn tg11f_gzip_members_trailing_data_and_truncation_are_refused() {
    let t = tar_of(&good());
    let one = gz(&t);
    // Two gzip members.
    let mut two = one.clone();
    two.extend_from_slice(&gz(b""));
    refused(
        from_archive_bytes(Container::TarGz, &two),
        "data after the gzip member",
    );
    // Trailing bytes after the gzip member.
    let mut junk = one.clone();
    junk.extend_from_slice(b"junk");
    refused(
        from_archive_bytes(Container::TarGz, &junk),
        "data after the gzip member",
    );
    // Corrupt CRC (last 8 bytes are CRC32 and ISIZE).
    let mut crc = one.clone();
    let n = crc.len();
    crc[n - 8] ^= 0xff;
    refused(
        from_archive_bytes(Container::TarGz, &crc),
        "not a valid gzip stream",
    );
    // Truncated gzip, and a plain tar named .tar.gz.
    refused(
        from_archive_bytes(Container::TarGz, &one[..one.len() / 2]),
        "not a valid gzip stream",
    );
    refused(
        from_archive_bytes(Container::TarGz, &t),
        "not a valid gzip stream",
    );
    // Non-zero data after the end-of-archive marker.
    let mut after = t.clone();
    let n = after.len();
    after[n - 1] = 1;
    refused(tar(&after), "data after the end-of-archive marker");
    // No end marker / one zero block only / cut inside a member.
    let mut raw = Tar::default();
    raw.files(&good());
    refused(tar(&raw.out), "no end-of-archive marker");
    let mut one_zero = raw.out.clone();
    one_zero.extend_from_slice(&[0u8; 512]);
    refused(tar(&one_zero), "one zero block instead of two");
    let cut = &raw.out[..512 + 10];
    refused(tar(cut), "truncated");
    refused(tar(&[]), "no end-of-archive marker");
}

// --- TG-11-g, TG-09-b, TG-03-b: membership and digests -----------------------

#[test]
fn tg11g_duplicates_unlisted_and_missing_members_are_refused() {
    let mut m = good();
    m.push(m[2].clone());
    refused(tar(&tar_of(&m)), "appears more than once");
    // The same member once with and once without `./`.
    let mut m = good();
    m.push((format!("./{}", CAT_PATH), CAT.as_bytes().to_vec()));
    refused(tar(&tar_of(&m)), "appears more than once");
    let mut m = good();
    m.push((".DS_Store".into(), b"x".to_vec()));
    refused(
        tar(&tar_of(&m)),
        "\".DS_Store\" is not listed in the manifest",
    );
    let mut m = good();
    m.push(("._sinter-plugin.toml".into(), b"x".to_vec()));
    refused(tar(&tar_of(&m)), "COPYFILE_DISABLE=1");
    let m: Vec<_> = good().into_iter().filter(|(n, _)| n != PLG_PATH).collect();
    refused(tar(&tar_of(&m)), "listed in the manifest but missing");
    let m: Vec<_> = good()
        .into_iter()
        .filter(|(n, _)| n != "sinter-plugin.toml")
        .collect();
    refused(tar(&tar_of(&m)), "sinter-plugin.toml is missing");
    let mut m = good();
    m.push(("x/sinter-plugin.toml".into(), manifest().into_bytes()));
    refused(tar(&tar_of(&m)), "more than one sinter-plugin.toml");
}

#[test]
fn tg09b_scripts_native_code_and_hooks_are_not_package_members() {
    for n in ["install.sh", "libx.so", "x.wasm", "publisher.pub"] {
        let mut m = good();
        m.push((n.to_string(), b"\x7fELF".to_vec()));
        refused(tar(&tar_of(&m)), "is not listed in the manifest");
    }
    // Not listable either: the manifest names only the fixed files.
    let extra = "\n[[file]]\npath = \"install.sh\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
    let mut m = good();
    m[0].1 = manifest_with(CAT.as_bytes(), PLG.as_bytes(), extra).into_bytes();
    refused(tar(&tar_of(&m)), "is not a file a package may contain");
}

#[test]
fn tg03b_a_file_that_does_not_match_its_manifest_digest_is_refused() {
    let mut m = good();
    m[3].1.push(b'\n');
    refused(
        tar(&tar_of(&m)),
        "plugins/example_sebool-0.1.0.plugin.toml: SHA-256 does not match the manifest",
    );
}

// --- manifest rules (TG-22, OD-G6, OD-G7, TG-16-a, TG-14-b) ------------------

fn with_manifest(text: &str) -> crate::error::Result<Package> {
    let mut m = good();
    m[0].1 = text.as_bytes().to_vec();
    tar(&tar_of(&m))
}

#[test]
fn tg22_display_text_is_bounded_and_free_of_control_and_bidi_characters() {
    // TOML escapes put the characters into the parsed value (raw control
    // characters are already refused by the TOML parser).
    for bad in [
        "a\\u001b[2Jb",
        "a\\rb",
        "a\u{202e}b",
        "a\\u202Eb",
        "a\\u2066b",
        "a\\u200Fb",
    ] {
        let t = manifest().replace("SELinux booleans", bad);
        refused(with_manifest(&t), "control or bidirectional");
    }
    let t = manifest().replace("SELinux booleans", &"x".repeat(121));
    refused(with_manifest(&t), "package.summary.en must be 1 to 120");
    let t = manifest().replace("SELinux booleans", &"é".repeat(120));
    with_manifest(&t).unwrap();
    let t = manifest().replace("Apache-2.0", &"x".repeat(201));
    refused(with_manifest(&t), "package.license must be 1 to 200");
    // TG-22-c: the declared permissions must equal the catalog's.
    let t = manifest().replace(
        "mutate = [\"set_on_persistent\", \"set_off_persistent\"]",
        "mutate = [\"set_on_persistent\"]",
    );
    refused(
        with_manifest(&t),
        "[permissions] does not match the catalog",
    );
    let t = manifest().replace(
        "observe = [\"selinux_enabled\", \"boolean_value\"]",
        "observe = [\"selinux_enabled\", \"boolean_value\", \"set_on_persistent\"]",
    );
    refused(
        with_manifest(&t),
        "[permissions] does not match the catalog",
    );
    let t = manifest().replace(
        "observe = [\"selinux_enabled\", \"boolean_value\"]",
        "observe = [\"selinux_enabled\", \"selinux_enabled\", \"boolean_value\"]",
    );
    refused(with_manifest(&t), "distinct operation ids");
}

#[test]
fn manifest_identity_format_and_unknown_keys_are_checked() {
    refused(
        with_manifest(&manifest().replacen("format = 1", "format = 2", 1)),
        "needs a newer Sinter",
    );
    refused(
        with_manifest(&manifest().replacen("format = 1", "format = 0", 1)),
        "manifest format 0 is not supported",
    );
    refused(
        with_manifest(&manifest().replace("[compat]", "[compat]\nextra = 1")),
        "invalid format",
    );
    refused(
        with_manifest(&format!("{}\n[install]\nscript = \"x\"\n", manifest())),
        "invalid format",
    );
    refused(
        with_manifest(&manifest().replace("publisher = \"example-dev\"", "publisher = \"-x\"")),
        "package.publisher",
    );
    refused(
        with_manifest(&manifest().replace("id = \"example_sebool\"", "id = \"Example\"")),
        "package.id",
    );
    refused(
        with_manifest(&manifest().replace("version = \"0.1.0\"", "version = \"0.01.0\"")),
        "package.version",
    );
    refused(
        with_manifest(&manifest().replace("plugin_format = 1", "plugin_format = 2")),
        "third-party plugins are format 1 only",
    );
    refused(
        with_manifest(&manifest().replace(">=1.19.0, <2.0.0", "^1.19")),
        "is not a version range",
    );
    refused(
        with_manifest(&manifest().replace("\"el9\"", "\"EL 9\"")),
        "compat.os",
    );
    // A different id or version than the files say.
    let t = manifest()
        .replace("version = \"0.1.0\"", "version = \"0.2.0\"")
        .replace("-0.1.0.", "-0.2.0.");
    let mut m = good();
    m[0].1 = t.into_bytes();
    m[2].0 = "catalogs/example_sebool-0.2.0.catalog.toml".into();
    m[3].0 = "plugins/example_sebool-0.2.0.plugin.toml".into();
    refused(tar(&tar_of(&m)), "the catalog says example_sebool@0.1.0");
}

/// Replace the catalog (and the manifest digest for it).
fn with_catalog(
    cat: &str,
    plg: &str,
    perms: Option<(&str, &str)>,
) -> crate::error::Result<Package> {
    let mut man = manifest_with(cat.as_bytes(), plg.as_bytes(), "");
    if let Some((o, m)) = perms {
        man = man
            .replace(
                "observe = [\"selinux_enabled\", \"boolean_value\"]",
                &format!("observe = {}", o),
            )
            .replace(
                "mutate = [\"set_on_persistent\", \"set_off_persistent\"]",
                &format!("mutate = {}", m),
            );
    }
    let mut m = good();
    m[0].1 = man.into_bytes();
    m[2].1 = cat.as_bytes().to_vec();
    m[3].1 = plg.as_bytes().to_vec();
    tar(&tar_of(&m))
}

#[test]
fn od_g6_g7_validators_format_2_and_foreign_catalogs_are_refused() {
    // TG-16-a: a validator operation.
    let cat = CAT.replacen("class = \"mutate\"", "class = \"validator\"", 1);
    refused(
        with_catalog(&cat, PLG, None),
        "third-party catalogs may not have validators",
    );
    // A format-2 plugin file.
    let plg = PLG.replacen("format = 1", "format = 2", 1);
    refused(with_catalog(CAT, &plg, None), "first-party only");
    // A plugin that uses a first-party catalog (OD-G7, own catalog required).
    let plg = PLG.replace(
        "catalog = { id = \"example_sebool\", version = \"0.1.0\" }",
        "catalog = { id = \"firewalld\", version = \"0.2.0\" }",
    );
    assert_ne!(plg, PLG, "the sample names its catalog inline");
    refused(
        with_catalog(CAT, &plg, None),
        "must use its own catalog example_sebool@0.1.0, not firewalld@0.2.0",
    );
    // TG-14-b: an unknown slot attribute (e.g. sensitive) is refused.
    let cat = CAT.replacen(
        "{ class = \"ident\", max_len = 64 }",
        "{ class = \"ident\", max_len = 64, sensitive = true }",
        1,
    );
    assert_ne!(cat, CAT);
    refused(with_catalog(&cat, PLG, None), "invalid format");
    // A catalog of another id.
    let cat = CAT.replacen("id = \"example_sebool\"", "id = \"other\"", 1);
    refused(
        with_catalog(&cat, PLG, None),
        "the catalog says other@0.1.0",
    );
    // A plugin of another version.
    let plg = PLG.replacen("version = \"0.1.0\"", "version = \"0.1.1\"", 1);
    refused(
        with_catalog(CAT, &plg, None),
        "the plugin says example_sebool@0.1.1",
    );
}

#[test]
fn compat_ranges_compare_numerically() {
    assert!(compat_allows(">=1.19.0, <2.0.0", "1.19.0").unwrap());
    assert!(compat_allows(">=1.19.0, <2.0.0", "1.100.3").unwrap());
    assert!(!compat_allows(">=1.19.0, <2.0.0", "1.18.1").unwrap());
    assert!(!compat_allows(">=1.19.0, <2.0.0", "2.0.0").unwrap());
    assert!(compat_allows("=1.19.0", "1.19.0").unwrap());
    assert!(compat_allows(">1.9.0", "1.10.0").unwrap());
    assert!(compat_allows("<=1.19.0", "1.19.0").unwrap());
    for bad in [
        "",
        "1.19.0",
        ">= ",
        "~1.19",
        ">=1.19",
        ">=1.19.0,",
        ">=1,<2,>3,<4,=5",
    ] {
        assert!(compat_allows(bad, "1.19.0").is_err(), "{:?}", bad);
    }
}

/// An Ed25519 public key line built from a fixed 32-byte value (not a real
/// key of anybody; the reader checks only its form).
fn ed25519_line(fill: u8) -> String {
    let mut blob = Vec::new();
    for part in [b"ssh-ed25519".to_vec(), vec![fill; 32]] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(&part);
    }
    format!("ssh-ed25519 {} next-key", b64(&blob))
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in b.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= ch.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn the_rotation_key_must_be_an_accepted_key_type() {
    let line = ed25519_line(7);
    let t = format!("{}\n[rotation]\nnext_key = \"{}\"\n", manifest(), line);
    let p = with_manifest(&t).unwrap();
    let k = p.rotation_key().unwrap();
    assert_eq!(k.key_type, "ssh-ed25519");
    assert_eq!(k.fingerprint(), sha256_hex(&k.blob));
    let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== x";
    let t = format!("{}\n[rotation]\nnext_key = \"{}\"\n", manifest(), rsa);
    refused(
        with_manifest(&t),
        "manifest: rotation.next_key: public key refused: key type ssh-rsa is not accepted",
    );
    let t = format!(
        "{}\n[rotation]\nnext_key = \"ssh-ed25519 !!!\"\n",
        manifest()
    );
    refused(with_manifest(&t), "invalid base64 key");
}

// --- directory packages ----------------------------------------------------

fn write_dir(dir: &std::path::Path, m: &[(String, Vec<u8>)]) {
    for (n, b) in m {
        let p = dir.join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
}

#[test]
fn a_directory_package_reads_only_its_named_files_without_links() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join("pkg");
    write_dir(&d, &good());
    // Entries the manifest does not list are not read in a directory.
    std::fs::write(d.join(".DS_Store"), b"x").unwrap();
    assert_eq!(container_of(&d).unwrap(), Container::Directory);
    let p = read_package(&d).unwrap();
    assert_eq!(p.container, Container::Directory);
    assert_eq!(p.catalog, CAT.as_bytes());
    // TG-13-d: the package holds the bytes it checked; a later change of
    // the directory does not change them.
    std::fs::write(d.join(PLG_PATH), b"changed").unwrap();
    assert_eq!(p.plugin, PLG.as_bytes());
    assert_eq!(p.plugin_sha256, sha256_hex(PLG.as_bytes()));
    refused(read_package(&d), "SHA-256 does not match the manifest");

    // A symbolic link as a member, and as the catalogs directory (TG-11-c).
    let d2 = tmp.path().join("pkg2");
    write_dir(&d2, &good());
    std::fs::remove_file(d2.join(PLG_PATH)).unwrap();
    std::os::unix::fs::symlink(d.join(PLG_PATH), d2.join(PLG_PATH)).unwrap();
    refused(read_package(&d2), "a symbolic link");
    let d3 = tmp.path().join("pkg3");
    write_dir(&d3, &good());
    std::fs::remove_dir_all(d3.join("catalogs")).unwrap();
    std::os::unix::fs::symlink(d.join("catalogs"), d3.join("catalogs")).unwrap();
    refused(read_package(&d3), "a symbolic link or not a directory");
    // A FIFO where a file is listed.
    let d4 = tmp.path().join("pkg4");
    write_dir(&d4, &good());
    std::fs::remove_file(d4.join(PLG_PATH)).unwrap();
    let c = std::ffi::CString::new(d4.join(PLG_PATH).to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    refused(read_package(&d4), "not a regular file");
    // A missing listed file.
    let d5 = tmp.path().join("pkg5");
    write_dir(&d5, &good());
    std::fs::remove_file(d5.join(CAT_PATH)).unwrap();
    refused(read_package(&d5), "listed in the manifest but missing");
}

#[test]
fn package_files_are_chosen_by_name_and_read_once() {
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().join("p.tar");
    std::fs::write(&t, tar_of(&good())).unwrap();
    assert_eq!(container_of(&t).unwrap(), Container::Tar);
    read_package(&t).unwrap();
    let g = tmp.path().join("p.tgz");
    std::fs::write(&g, gz(&tar_of(&good()))).unwrap();
    assert_eq!(container_of(&g).unwrap(), Container::TarGz);
    read_package(&g).unwrap();
    let z = tmp.path().join("p.zip");
    std::fs::write(&z, b"PK").unwrap();
    refused(read_package(&z), "not a package");
    let big = tmp.path().join("big.tar");
    std::fs::write(&big, vec![0u8; MAX_INPUT_BYTES + 1]).unwrap();
    refused(read_package(&big), "larger than the 1048576 byte limit");
    // A FIFO named like a package is not read (it would block).
    let fifo = tmp.path().join("f.tar");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(container_of(&fifo).unwrap(), Container::Tar);
    refused(read_package(&fifo), "not a regular file");
}

#[test]
fn an_archive_made_by_the_system_tar_is_accepted() {
    let tar_bin = ["/usr/bin/tar", "/bin/tar"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .expect("a system tar");
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().join(PREFIX);
    write_dir(&d, &good());
    let out = tmp.path().join("pkg.tar.gz");
    let st = std::process::Command::new(tar_bin)
        .env("COPYFILE_DISABLE", "1")
        .current_dir(tmp.path())
        .args(["--format", "ustar", "-czf"])
        .arg(&out)
        .arg(PREFIX)
        .status()
        .unwrap();
    assert!(st.success());
    let p = read_package(&out).unwrap();
    assert_eq!(p.prefix.as_deref(), Some(PREFIX));
    assert_eq!(p.catalog, CAT.as_bytes());
}
