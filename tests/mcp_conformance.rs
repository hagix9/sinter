//! MCP conformance as client programs (ADR 0004 §3.1, Phase 1 exit criterion
//! NV-1). Each test drives the real `sinter mcp` process over stdio the way
//! a client of one era would: a legacy (`2025-03-26`, `initialize`) client,
//! a modern (`2026-07-28`, per-request `_meta`) client, and a dual-era
//! probing client that follows the stdio backward-compatibility rules of
//! the 2026-07-28 specification (probe with `server/discover`; a recognised
//! modern error means "modern, retry with a supported version"; any other
//! error means "legacy, fall back to `initialize`").
//!
//! The expected values come from the specification text of the targeted
//! revisions and the Skills extension (summarised in
//! `docs/design/v1.17.0/mcp-conformance.md`). This is Sinter's own
//! conformance suite, not the official MCP conformance tooling.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-03-26";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const SKILLS_EXT: &str = "io.modelcontextprotocol/skills";

struct Server {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    _registry: tempfile::TempDir,
}

impl Server {
    /// `sinter mcp [args]` with an empty, private registry location so the
    /// served Skills are exactly the built-in ones.
    fn start(args: &[&str]) -> Self {
        let registry = tempfile::tempdir().expect("tempdir");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sinter"));
        cmd.arg("mcp")
            .args(args)
            .env("SINTER_SKILLS_REGISTRY", registry.path().join("absent"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn sinter mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            _registry: registry,
        }
    }

    fn send_line(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "server closed stdout");
        serde_json::from_str(&line).expect("every stdout line is one JSON-RPC message")
    }

    fn call(&mut self, msg: &Value) -> Value {
        self.send_line(&serde_json::to_string(msg).unwrap());
        self.recv()
    }

    /// Send something that must not be answered, then prove it with a
    /// following legacy `ping`: its reply must be the next line.
    fn expect_silence(&mut self, line: &str) {
        self.send_line(line);
        let r = self.call(&json!({"jsonrpc":"2.0","id":"after-silence","method":"ping"}));
        assert_eq!(r["id"], "after-silence", "{line} must produce no frame");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn meta_with(version: &str) -> Value {
    json!({
        META_VERSION: version,
        META_CAPS: {},
        "io.modelcontextprotocol/clientInfo": { "name": "conformance", "version": "0" }
    })
}

/// A 2026-07-28 request with the required `_meta`.
fn modern(id: Value, method: &str, mut params: Value, version: &str) -> Value {
    if !params.is_object() {
        params = json!({});
    }
    params["_meta"] = meta_with(version);
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn legacy(id: Value, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn code(r: &Value) -> i64 {
    r["error"]["code"]
        .as_i64()
        .unwrap_or_else(|| panic!("expected an error, got {r}"))
}

fn assert_complete_cached(result: &Value) {
    assert_eq!(result["resultType"], "complete", "{result}");
    assert!(result["ttlMs"].is_u64(), "{result}");
    assert!(
        matches!(result["cacheScope"].as_str(), Some("public" | "private")),
        "{result}"
    );
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "sinter-mcp"
    );
}

const EIGHT_TOOLS: [&str; 8] = [
    "sinter_audit_host",
    "sinter_classify_platform",
    "sinter_get_version",
    "sinter_inspect_manifest",
    "sinter_list_targets",
    "sinter_plan",
    "sinter_plan_host",
    "sinter_validate_manifest",
];

fn tool_names(result: &Value) -> Vec<String> {
    let mut v: Vec<String> = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// Legacy client (2025-03-26)
// ---------------------------------------------------------------------------

#[test]
fn legacy_client_initialize_negotiates_2025_03_26_for_any_requested_version() {
    // 2025-03-26 lifecycle: the server answers the requested version when it
    // supports it, otherwise another version it supports. Sinter supports
    // exactly 2025-03-26 on the legacy path.
    for requested in [
        json!(LEGACY),
        json!("2024-11-05"),
        json!("2025-06-18"),
        json!("2025-11-25"),
        json!(MODERN),
        json!("1900-01-01"),
        Value::Null,
    ] {
        for skills in [&[][..], &["--skills", "local"][..]] {
            let mut s = Server::start(skills);
            let mut params =
                json!({ "capabilities": {}, "clientInfo": {"name":"c","version":"0"} });
            if !requested.is_null() {
                params["protocolVersion"] = requested.clone();
            }
            let r = s.call(&legacy(json!(1), "initialize", params));
            assert_eq!(r["result"]["protocolVersion"], LEGACY, "{requested}");
            // Capability negotiation: tools only; a legacy client never sees
            // resources or the Skills extension, even with --skills.
            assert_eq!(
                r["result"]["capabilities"],
                json!({ "tools": { "listChanged": false } }),
                "{requested} {skills:?}"
            );
            assert_eq!(r["result"]["serverInfo"]["name"], "sinter-mcp");
            assert!(r["result"].get("resultType").is_none());
        }
    }
}

#[test]
fn legacy_client_session() {
    let mut s = Server::start(&["--skills", "local"]);
    let init = s.call(&legacy(
        json!(1),
        "initialize",
        json!({ "protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name":"c","version":"0"} }),
    ));
    assert_eq!(init["id"], 1);
    s.expect_silence(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let tl = s.call(&legacy(json!("t"), "tools/list", json!({})));
    assert_eq!(tl["id"], "t");
    assert_eq!(tool_names(&tl["result"]), EIGHT_TOOLS);
    assert!(tl["result"].get("nextCursor").is_none());
    assert!(tl["result"].get("resultType").is_none());
    for t in tl["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["inputSchema"]["type"], "object");
    }
    let call = s.call(&legacy(
        json!(3),
        "tools/call",
        json!({"name":"sinter_get_version","arguments":{}}),
    ));
    assert_eq!(call["result"]["isError"], false);
    assert!(call["result"].get("structuredContent").is_none());
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        s.call(&legacy(json!(4), "ping", json!({})))["result"],
        json!({})
    );
    // JSON-RPC batch (required by 2025-03-26).
    let b = s.call(&json!([
        legacy(json!(5), "ping", json!({})),
        {"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}},
        legacy(json!(6), "tools/list", json!({}))
    ]));
    let arr = b.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], 5);
    assert_eq!(arr[1]["id"], 6);
}

// ---------------------------------------------------------------------------
// Modern client (2026-07-28)
// ---------------------------------------------------------------------------

#[test]
fn modern_client_discover_tools_and_capabilities() {
    let mut s = Server::start(&[]);
    let d = s.call(&modern(json!("d"), "server/discover", json!({}), MODERN));
    let res = &d["result"];
    assert_complete_cached(res);
    // discover and tools/list are immediately stale and per authorization
    // context, so a client re-fetches them (spec: caching, ttlMs 0).
    assert_eq!(res["ttlMs"], 0, "{res}");
    assert_eq!(res["cacheScope"], "private", "{res}");
    assert_eq!(res["supportedVersions"], json!([MODERN]));
    assert_eq!(
        res["capabilities"],
        json!({ "tools": { "listChanged": false } })
    );
    assert!(res["instructions"].as_str().unwrap().contains("read-only"));

    let tl = s.call(&modern(json!(2), "tools/list", json!({}), MODERN));
    assert_complete_cached(&tl["result"]);
    assert_eq!(tl["result"]["ttlMs"], 0);
    assert_eq!(tl["result"]["cacheScope"], "private");
    assert_eq!(tool_names(&tl["result"]), EIGHT_TOOLS);
    assert!(
        tl["result"].get("nextCursor").is_none(),
        "one page: no nextCursor"
    );
    // Pagination: this server issues no tools/list cursor, so any cursor is
    // invalid params (-32602).
    for c in [json!(""), json!("o:50"), json!("garbage"), json!(7)] {
        let r = s.call(&modern(
            json!(3),
            "tools/list",
            json!({ "cursor": c }),
            MODERN,
        ));
        assert_eq!(code(&r), -32602, "cursor {c}");
    }
    let call = s.call(&modern(
        json!(4),
        "tools/call",
        json!({"name":"sinter_get_version","arguments":{}}),
        MODERN,
    ));
    let r = &call["result"];
    assert_eq!(r["resultType"], "complete");
    assert_eq!(r["isError"], false);
    let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, r["structuredContent"]);

    // A tool-level failure is a result with isError, not a JSON-RPC error.
    let bad = s.call(&modern(
        json!(5),
        "tools/call",
        json!({"name":"sinter_validate_manifest","arguments":{}}),
        MODERN,
    ));
    assert_eq!(bad["result"]["isError"], true, "{bad}");
    assert!(bad["result"]["structuredContent"].is_object());

    // Coarse progress on the request's own stream, before the result.
    let mut req = modern(
        json!(6),
        "tools/call",
        json!({"name":"sinter_get_version","arguments":{}}),
        MODERN,
    );
    req["params"]["_meta"]["progressToken"] = json!(42);
    s.send_line(&serde_json::to_string(&req).unwrap());
    let p0 = s.recv();
    let p1 = s.recv();
    let res = s.recv();
    assert_eq!(p0["method"], "notifications/progress");
    assert_eq!(p0["params"]["progressToken"], 42);
    assert_eq!(p1["params"]["progress"], 1);
    assert_eq!(res["id"], 6);
    // Cancellation of a finished request: accepted silently.
    s.expect_silence(&format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":6,"_meta":{}}}}}"#,
        meta_with(MODERN)
    ));
}

#[test]
fn probing_client_follows_the_stdio_backward_compatibility_rules() {
    let mut s = Server::start(&[]);
    // 1. Probe with a version the server does not implement: a recognised
    //    modern error (-32022) with the supported list. Do not fall back.
    let probe = s.call(&modern(
        json!(1),
        "server/discover",
        json!({}),
        "2099-01-01",
    ));
    assert_eq!(code(&probe), -32022);
    assert_eq!(probe["error"]["data"]["requested"], "2099-01-01");
    let supported: Vec<String> = probe["error"]["data"]["supported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(supported, vec![MODERN.to_string()]);
    // 2. Retry with a mutually supported version.
    let chosen = &supported[0];
    let d = s.call(&modern(json!(2), "server/discover", json!({}), chosen));
    assert_eq!(d["result"]["supportedVersions"], json!([MODERN]));
    // Any request, not only discover, negotiates the same way.
    let r = s.call(&modern(json!(3), "tools/list", json!({}), "2025-11-25"));
    assert_eq!(code(&r), -32022, "a legacy version in _meta is not modern");

    // 3. A client that probes without modern _meta (or a legacy-only
    //    server's view of the probe) gets a non-modern error, and its
    //    fallback to initialize works on the same process.
    let legacy_probe = s.call(&legacy(json!(4), "server/discover", json!({})));
    assert_eq!(code(&legacy_probe), -32601);
    let init = s.call(&legacy(
        json!(5),
        "initialize",
        json!({"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name":"c","version":"0"}}),
    ));
    assert_eq!(init["result"]["protocolVersion"], LEGACY);
    // Both eras are served concurrently by one process (the specification
    // allows it): a modern request after initialize is still modern.
    let d = s.call(&modern(json!(6), "server/discover", json!({}), MODERN));
    assert_eq!(d["result"]["resultType"], "complete");
    // An initialize carrying modern _meta selects legacy semantics.
    let mut init_meta = legacy(json!(7), "initialize", json!({"protocolVersion": LEGACY}));
    init_meta["params"]["_meta"] = meta_with(MODERN);
    assert_eq!(s.call(&init_meta)["result"]["protocolVersion"], LEGACY);
}

// ---------------------------------------------------------------------------
// Skills extension (Beta) as a client uses it
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn decode_base64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64"),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Follow `nextCursor` until the end; every page must be a complete result.
fn all_pages(s: &mut Server, method: &str, params: Value, key: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut cursor: Option<Value> = None;
    for page in 0..100 {
        let mut p = params.clone();
        if let Some(c) = &cursor {
            p["cursor"] = c.clone();
        }
        let r = s.call(&modern(json!(1000 + page), method, p, MODERN));
        let res = &r["result"];
        assert_complete_cached(res);
        items.extend(res[key].as_array().unwrap().iter().cloned());
        match res.get("nextCursor") {
            Some(c) => cursor = Some(c.clone()),
            None => return items,
        }
    }
    panic!("{method}: pagination did not end");
}

#[test]
fn skills_client_discovers_lists_verifies_and_reads() {
    let mut s = Server::start(&["--skills", "local"]);
    let d = s.call(&modern(json!(1), "server/discover", json!({}), MODERN));
    let caps = &d["result"]["capabilities"];
    assert_eq!(caps["resources"], json!({}));
    assert_eq!(
        caps["extensions"][SKILLS_EXT],
        json!({ "directoryRead": true })
    );
    assert_eq!(caps["tools"], json!({ "listChanged": false }));

    let skills = all_pages(&mut s, "skills/list", json!({}), "skills");
    let uris: BTreeSet<String> = skills
        .iter()
        .map(|e| e["uri"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(uris.len(), skills.len(), "no duplicate entries");
    assert_eq!(
        skills.len(),
        13,
        "built-in Skills only with an empty registry"
    );

    let mut files = 0;
    for entry in &skills {
        let uri = entry["uri"].as_str().unwrap();
        let name = entry["frontmatter"]["name"].as_str().unwrap();
        assert_eq!(uri, format!("skill://sinter/{name}/SKILL.md"));
        assert!(entry["frontmatter"]["description"].is_string());
        // Atomic entry with a complete manifest that includes SKILL.md.
        let manifest = entry["resources"].as_array().expect("not dynamic");
        assert!(manifest.iter().any(|f| f["uri"] == uri));
        // skills/get returns the same entry.
        let g = s.call(&modern(
            json!(2),
            "skills/get",
            json!({ "uri": uri }),
            MODERN,
        ));
        assert_complete_cached(&g["result"]);
        assert_eq!(&g["result"]["skill"], entry);
        // Verify every file as a host must: raw size and SHA-256 digest.
        for f in manifest {
            let furi = f["uri"].as_str().unwrap();
            let r = s.call(&modern(
                json!(3),
                "resources/read",
                json!({ "uri": furi }),
                MODERN,
            ));
            assert_complete_cached(&r["result"]);
            let c = &r["result"]["contents"][0];
            assert_eq!(c["uri"], furi);
            assert!(c["mimeType"].is_string());
            let bytes = match (c.get("text"), c.get("blob")) {
                (Some(t), None) => t.as_str().unwrap().as_bytes().to_vec(),
                (None, Some(b)) => decode_base64(b.as_str().unwrap()),
                _ => panic!("exactly one of text/blob: {c}"),
            };
            assert_eq!(bytes.len() as u64, f["size"].as_u64().unwrap(), "{furi}");
            assert_eq!(
                f["digest"].as_str().unwrap(),
                format!("sha256:{}", sha256_hex(&bytes)),
                "{furi}"
            );
            if furi == uri {
                let text = String::from_utf8(bytes).unwrap();
                assert!(text.starts_with("---\n"));
                assert!(text.contains(&format!("\nname: {name}\n")));
            }
            files += 1;
        }
    }
    assert!(files > skills.len());

    // resources/list: one resource per skill (its SKILL.md), paginated.
    let resources = all_pages(&mut s, "resources/list", json!({}), "resources");
    let listed: BTreeSet<String> = resources
        .iter()
        .map(|r| r["uri"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, uris);

    // resources/directory/read: direct children, no trailing slash,
    // directories as inode/directory.
    let children = all_pages(
        &mut s,
        "resources/directory/read",
        json!({ "uri": "skill://sinter/sinter-overview" }),
        "resources",
    );
    let names: BTreeSet<&str> = children
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains("SKILL.md") && names.contains("references"),
        "{names:?}"
    );
    let refs = children.iter().find(|c| c["name"] == "references").unwrap();
    assert_eq!(refs["mimeType"], "inode/directory");
    assert!(!refs["uri"].as_str().unwrap().ends_with('/'));

    // Unknown skill, file or directory, and an invalid cursor: -32602.
    for (m, p) in [
        (
            "skills/get",
            json!({ "uri": "skill://sinter/nope/SKILL.md" }),
        ),
        ("skills/get", json!({})),
        (
            "resources/read",
            json!({ "uri": "skill://sinter/sinter-overview/nope.md" }),
        ),
        ("resources/read", json!({ "uri": "file:///etc/passwd" })),
        (
            "resources/directory/read",
            json!({ "uri": "skill://sinter/nope" }),
        ),
        ("skills/list", json!({ "cursor": "o:1" })),
        ("skills/list", json!({ "cursor": "garbage" })),
        ("resources/list", json!({ "cursor": 3 })),
    ] {
        let r = s.call(&modern(json!(9), m, p.clone(), MODERN));
        assert_eq!(code(&r), -32602, "{m} {p}");
    }
}

/// More skills than one page (50): the registry is filled through the
/// administrator CLI, then a modern client pages through `skills/list`.
#[test]
fn skills_list_pagination_across_pages_through_the_cli() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("LICENSE"), "MIT License (synthetic test source)\n").unwrap();
    for i in 0..61 {
        let name = format!("conf-{i:03}");
        let dir = src.join(&name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: Synthetic skill {i}.\nlicense: MIT\n---\n# {name}\n"),
        )
        .unwrap();
    }
    let registry = work.path().join("registry");
    let sk = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sinter"))
            .arg("skills")
            .arg("--registry")
            .arg(&registry)
            .args(args)
            .output()
            .expect("run sinter skills")
    };
    let out = sk(&["add", "site", "--dir", path_str(&src)]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && stderr.contains("an ancestor of the plugin root is writable") {
        // The registry refuses a location whose ancestors other users can
        // write (by design). Run this test with a TMPDIR that has private
        // ancestors (for example the macOS per-user temporary directory).
        eprintln!("SKIPPED: TMPDIR has group- or world-writable ancestors: {stderr}");
        return;
    }
    assert!(out.status.success(), "sinter skills add: {stderr}");
    for args in [&["enable", "site"][..], &["scope", "site", "local"][..]] {
        let out = sk(args);
        assert!(
            out.status.success(),
            "sinter skills {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for (audience, expected) in [("local", 13 + 61), ("tunnel", 13)] {
        let mut s = Server::start(&[
            "--skills",
            audience,
            "--skills-registry",
            path_str(&registry),
        ]);
        let entries = all_pages(&mut s, "skills/list", json!({}), "skills");
        assert_eq!(entries.len(), expected, "audience {audience}");
        let uris: BTreeSet<&str> = entries.iter().map(|e| e["uri"].as_str().unwrap()).collect();
        assert_eq!(uris.len(), expected, "pages do not overlap");
        if audience == "local" {
            let r = s.call(&modern(json!(1), "skills/list", json!({}), MODERN));
            assert_eq!(r["result"]["skills"].as_array().unwrap().len(), 50);
            assert_eq!(r["result"]["cacheScope"], "private");
            assert!(r["result"]["nextCursor"].is_string());
        }
    }
}

fn path_str(p: &Path) -> &str {
    p.to_str().expect("UTF-8 temp path")
}

// ---------------------------------------------------------------------------
// Error codes and the supported-method boundary, both eras
// ---------------------------------------------------------------------------

#[test]
fn json_rpc_error_codes_are_consistent_between_eras() {
    let mut s = Server::start(&["--skills", "local"]);
    // -32700 parse error (no id can be read): id null.
    s.send_line("{not json");
    let r = s.recv();
    assert_eq!(code(&r), -32700);
    assert!(r["id"].is_null());
    // -32600 invalid request: not an object, or no string method.
    for line in ["42", "\"x\"", "null", "true"] {
        s.send_line(line);
        let r = s.recv();
        assert_eq!(code(&r), -32600, "{line}");
        assert!(r["id"].is_null());
    }
    let r = s.call(&json!({"jsonrpc":"2.0","id":11}));
    assert_eq!((code(&r), r["id"].clone()), (-32600, json!(11)));
    let r = s.call(&json!({"jsonrpc":"2.0","id":"m","method":5}));
    assert_eq!((code(&r), r["id"].clone()), (-32600, json!("m")));
    let mut no_method = modern(json!(12), "x", json!({}), MODERN);
    no_method.as_object_mut().unwrap().remove("method");
    assert_eq!(code(&s.call(&no_method)), -32600);
    s.expect_silence(r#"{"jsonrpc":"2.0"}"#);
    // Empty batch; a modern request inside a batch; malformed batch members.
    assert_eq!(code(&s.call(&json!([]))), -32600);
    let b = s.call(&json!([
        modern(json!(13), "tools/list", json!({}), MODERN),
        42,
        {"jsonrpc":"2.0","id":14},
        legacy(json!(15), "ping", json!({}))
    ]));
    let arr = b.as_array().unwrap();
    assert_eq!(arr.len(), 4);
    assert_eq!((code(&arr[0]), arr[0]["id"].clone()), (-32600, json!(13)));
    assert_eq!(code(&arr[1]), -32600);
    assert_eq!((code(&arr[2]), arr[2]["id"].clone()), (-32600, json!(14)));
    assert_eq!(arr[3]["result"], json!({}));

    // The same failures give the same codes on both eras.
    let cases: [(&str, Value, i64); 4] = [
        ("no/such/method", json!({}), -32601),
        (
            "tools/call",
            json!({"name":"sinter_apply","arguments":{}}),
            -32602,
        ),
        ("tools/call", json!({"arguments":{}}), -32602),
        (
            "tools/call",
            json!({"name":"sinter_get_version","arguments":"x"}),
            -32602,
        ),
    ];
    for (m, p, want) in cases {
        let l = s.call(&legacy(json!(20), m, p.clone()));
        let n = s.call(&modern(json!(21), m, p.clone(), MODERN));
        assert_eq!(code(&l), want, "legacy {m} {p}");
        assert_eq!(code(&n), want, "modern {m} {p}");
        assert_eq!(l["id"], 20);
        assert_eq!(n["id"], 21);
    }

    // Modern-only request metadata errors.
    let mut no_caps = modern(json!(30), "tools/list", json!({}), MODERN);
    no_caps["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove(META_CAPS);
    assert_eq!(
        code(&s.call(&no_caps)),
        -32602,
        "missing clientCapabilities"
    );
    let mut caps_not_object = modern(json!(31), "tools/list", json!({}), MODERN);
    caps_not_object["params"]["_meta"][META_CAPS] = json!("all");
    assert_eq!(code(&s.call(&caps_not_object)), -32602);
    let mut version_number = modern(json!(32), "tools/list", json!({}), MODERN);
    version_number["params"]["_meta"][META_VERSION] = json!(20260728);
    assert_eq!(code(&s.call(&version_number)), -32602);
    let r = s.call(&modern(json!(33), "tools/list", json!({}), "2026-07-29"));
    assert_eq!(code(&r), -32022);
    // 2026-07-28: a request id must not be null.
    let r = s.call(&modern(Value::Null, "tools/list", json!({}), MODERN));
    assert_eq!(code(&r), -32600);
    // Removed code: -32002 is never emitted (unknown resource is -32602).
    let r = s.call(&modern(
        json!(34),
        "resources/read",
        json!({"uri":"skill://x/y/SKILL.md"}),
        MODERN,
    ));
    assert_eq!(code(&r), -32602);
}

#[test]
fn supported_and_unsupported_methods_per_era() {
    // Methods never offered by Sinter (or removed in 2026-07-28): -32601 on
    // both eras, with and without Skills.
    const NEVER: [&str; 16] = [
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
        "resources/templates/list",
        "subscriptions/listen",
        "sampling/createMessage",
        "roots/list",
        "elicitation/create",
        "tasks/get",
        "tasks/list",
        "tasks/cancel",
        "tools/apply",
        "sinter_get_version",
    ];
    const SKILLS: [&str; 5] = [
        "skills/list",
        "skills/get",
        "resources/list",
        "resources/read",
        "resources/directory/read",
    ];
    for with_skills in [false, true] {
        let args: &[&str] = if with_skills {
            &["--skills", "local"]
        } else {
            &[]
        };
        let mut s = Server::start(args);
        for m in NEVER {
            assert_eq!(
                code(&s.call(&legacy(json!(1), m, json!({})))),
                -32601,
                "legacy {m}"
            );
            assert_eq!(
                code(&s.call(&modern(json!(2), m, json!({}), MODERN))),
                -32601,
                "modern {m}"
            );
        }
        // Legacy-only and modern-only methods.
        assert_eq!(
            code(&s.call(&modern(json!(3), "ping", json!({}), MODERN))),
            -32601
        );
        assert_eq!(
            code(&s.call(&legacy(json!(4), "server/discover", json!({})))),
            -32601
        );
        for m in SKILLS {
            // Never on the legacy path.
            assert_eq!(
                code(&s.call(&legacy(json!(5), m, json!({})))),
                -32601,
                "legacy {m}"
            );
            let r = s.call(&modern(json!(6), m, json!({}), MODERN));
            if with_skills {
                // Offered: missing parameters are invalid params, list
                // methods succeed.
                match m {
                    "skills/list" | "resources/list" => {
                        assert_eq!(r["result"]["resultType"], "complete", "{m}")
                    }
                    _ => assert_eq!(code(&r), -32602, "{m}"),
                }
            } else {
                assert_eq!(code(&r), -32601, "{m} without --skills");
            }
        }
        // Unknown notifications are never answered, on either era.
        s.expect_silence(r#"{"jsonrpc":"2.0","method":"notifications/whatever"}"#);
        s.expect_silence(&format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/whatever","params":{{"_meta":{}}}}}"#,
            meta_with(MODERN)
        ));
        // The operate tools are absent without --profile operate.
        let tl = s.call(&modern(json!(7), "tools/list", json!({}), MODERN));
        assert_eq!(tool_names(&tl["result"]), EIGHT_TOOLS);
    }
}
