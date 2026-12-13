//! Dual-era protocol tests (ADR 0004 §3.1): the legacy path is unchanged,
//! the 2026-07-28 path follows the specified shapes and errors, and the
//! Skills extension is served only when enabled.

use super::modern::{ServerState, MODERN_VERSION};
use super::process_frame;
use crate::skills::{build_skill, Catalog, RawFile, Scope, ScriptsPolicy};
use crate::targets::TargetRegistry;
use serde_json::{json, Value};

fn state(skills: Option<Catalog>) -> ServerState {
    ServerState {
        targets: TargetRegistry::default(),
        skills,
        operate: None,
        allowed_tools: None,
    }
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" }
    })
}

fn modern(id: i64, method: &str, mut params: Value) -> Value {
    if !params.is_object() {
        params = json!({});
    }
    let mut m = meta();
    if let Some(extra) = params.get("_meta").and_then(Value::as_object) {
        for (k, v) in extra {
            m[k] = v.clone();
        }
    }
    params["_meta"] = m;
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn one(frames: Vec<Value>) -> Value {
    assert_eq!(frames.len(), 1, "{frames:?}");
    frames.into_iter().next().unwrap()
}

fn md(name: &str) -> String {
    format!("---\nname: {name}\ndescription: Skill {name}.\nlicense: MIT\n---\n# {name}\n")
}

fn catalog(n: usize) -> Catalog {
    let skills = (0..n)
        .map(|i| {
            let name = format!("s{i:03}");
            build_skill(
                "site",
                &name,
                vec![
                    RawFile {
                        rel: "SKILL.md".into(),
                        bytes: md(&name).into_bytes(),
                        executable: false,
                    },
                    RawFile {
                        rel: "references/a.md".into(),
                        bytes: b"A\n".to_vec(),
                        executable: false,
                    },
                    RawFile {
                        rel: "assets/p.png".into(),
                        bytes: b"\x89PNG\r\n\x1a\nxx".to_vec(),
                        executable: false,
                    },
                ],
                Scope::Local,
                "test",
                ScriptsPolicy::Withhold,
                1024,
            )
            .unwrap()
        })
        .collect();
    Catalog::new(skills).unwrap()
}

#[test]
fn legacy_initialize_is_byte_identical() {
    let r = one(process_frame(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        &state(Some(catalog(1))),
    ));
    assert_eq!(
        serde_json::to_string(&r).unwrap(),
        format!(
            "{{\"id\":1,\"jsonrpc\":\"2.0\",\"result\":{{\"capabilities\":{{\"tools\":{{\"listChanged\":false}}}},\"protocolVersion\":\"2025-03-26\",\"serverInfo\":{{\"name\":\"sinter-mcp\",\"version\":\"{}\"}}}}}}",
            env!("CARGO_PKG_VERSION")
        )
    );
}

#[test]
fn initialize_with_modern_meta_stays_legacy() {
    let msg = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta": meta()}});
    let r = one(process_frame(msg, &state(None)));
    assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
}

#[test]
fn legacy_methods_unchanged() {
    let s = state(Some(catalog(1)));
    assert_eq!(
        one(process_frame(
            json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
            &s
        ))["result"],
        json!({})
    );
    let tl = one(process_frame(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        &s,
    ));
    assert_eq!(tl["result"]["tools"].as_array().unwrap().len(), 8);
    assert!(
        tl["result"].get("resultType").is_none(),
        "no modern fields on the legacy path"
    );
    for m in ["server/discover", "skills/list", "resources/read"] {
        let r = one(process_frame(
            json!({"jsonrpc":"2.0","id":4,"method":m,"params":{}}),
            &s,
        ));
        assert_eq!(r["error"]["code"], -32601, "{m} on legacy path");
    }
    // Legacy batches still work.
    let b = one(process_frame(
        json!([{"jsonrpc":"2.0","id":5,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]),
        &s,
    ));
    assert_eq!(b.as_array().unwrap().len(), 1);
}

#[test]
fn discover_without_and_with_skills() {
    let r = one(process_frame(
        modern(1, "server/discover", json!({})),
        &state(None),
    ));
    let res = &r["result"];
    assert_eq!(res["supportedVersions"], json!([MODERN_VERSION]));
    assert_eq!(res["resultType"], "complete");
    assert_eq!(res["ttlMs"], 0);
    assert_eq!(res["cacheScope"], "private");
    assert_eq!(
        res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "sinter-mcp"
    );
    assert!(res["capabilities"].get("resources").is_none());
    assert!(res["capabilities"].get("extensions").is_none());
    let r = one(process_frame(
        modern(1, "server/discover", json!({})),
        &state(Some(catalog(1))),
    ));
    let caps = &r["result"]["capabilities"];
    assert_eq!(caps["resources"], json!({}));
    assert_eq!(
        caps["extensions"]["io.modelcontextprotocol/skills"]["directoryRead"],
        true
    );
}

/// `instructions` match the profile: without operate the server says it is
/// read-only (served unchanged); with operate it must not claim that, since
/// its request tools record requests (readOnlyHint false), and it must say
/// that nothing is applied from MCP.
#[test]
fn discover_instructions_match_the_profile() {
    let r = one(process_frame(
        modern(1, "server/discover", json!({})),
        &state(None),
    ));
    let served = r["result"]["instructions"].as_str().unwrap();
    assert_eq!(served, super::modern::instructions_for(false));
    assert!(served.contains("read-only; there is no apply tool"));

    let op = super::modern::instructions_for(true);
    assert_ne!(op, served);
    assert!(!op.contains("there is no apply tool"), "{op}");
    assert!(op.contains("operate profile"), "{op}");
    assert!(
        op.contains("only record a request, a withdrawal or a cancellation wish"),
        "{op}"
    );
    assert!(op.contains("nothing is applied from MCP"), "{op}");
    assert!(op.contains("approve nothing"), "{op}");
    // ChatGPT reads the first 512 characters of `instructions` on their own.
    assert!(op.len() <= 512, "{}", op.len());
    // The operate tools that record something are exactly the ones the
    // wording calls request tools.
    let recording: Vec<String> = crate::operate::tools::definitions()
        .into_iter()
        .filter(|t| t["annotations"]["readOnlyHint"] == false)
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        recording,
        [
            "sinter_request_apply",
            "sinter_withdraw_request",
            "sinter_request_cancel"
        ]
    );
}

#[test]
fn modern_meta_errors() {
    let s = state(None);
    let mut bad_version = modern(1, "server/discover", json!({}));
    bad_version["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2099-01-01");
    let r = one(process_frame(bad_version, &s));
    assert_eq!(r["error"]["code"], -32022);
    assert_eq!(r["error"]["data"]["supported"], json!([MODERN_VERSION]));
    assert_eq!(r["error"]["data"]["requested"], "2099-01-01");

    let mut no_caps = modern(2, "server/discover", json!({}));
    no_caps["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove("io.modelcontextprotocol/clientCapabilities");
    assert_eq!(one(process_frame(no_caps, &s))["error"]["code"], -32602);

    let mut non_string = modern(3, "tools/list", json!({}));
    non_string["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!(1);
    assert_eq!(one(process_frame(non_string, &s))["error"]["code"], -32602);

    assert_eq!(
        one(process_frame(modern(4, "ping", json!({})), &s))["error"]["code"],
        -32601,
        "ping removed in 2026-07-28"
    );
    assert_eq!(
        one(process_frame(modern(5, "logging/setLevel", json!({})), &s))["error"]["code"],
        -32601
    );
}

#[test]
fn modern_tools_same_surface_with_structured_content() {
    let s = state(None);
    let tl = one(process_frame(modern(1, "tools/list", json!({})), &s));
    let names: Vec<&str> = tl["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, super::tool_names());
    for t in tl["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
    }
    assert_eq!(tl["result"]["resultType"], "complete");
    let call = one(process_frame(
        modern(
            2,
            "tools/call",
            json!({"name":"sinter_get_version","arguments":{}}),
        ),
        &s,
    ));
    let res = &call["result"];
    assert_eq!(res["resultType"], "complete");
    assert_eq!(res["isError"], false);
    assert!(res["structuredContent"].is_object());
    let text: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, res["structuredContent"]);
    let unknown = one(process_frame(
        modern(
            3,
            "tools/call",
            json!({"name":"sinter_apply","arguments":{}}),
        ),
        &s,
    ));
    assert_eq!(
        unknown["error"]["code"], -32602,
        "no apply tool exists on the modern path either"
    );
}

#[test]
fn progress_notifications_precede_the_result() {
    let mut req = modern(
        7,
        "tools/call",
        json!({"name":"sinter_get_version","arguments":{}}),
    );
    req["params"]["_meta"]["progressToken"] = json!("tok-1");
    let frames = process_frame(req, &state(None));
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["method"], "notifications/progress");
    assert_eq!(frames[0]["params"]["progressToken"], "tok-1");
    assert_eq!(frames[1]["params"]["progress"], 1);
    assert_eq!(frames[2]["id"], 7);
}

#[test]
fn cancellation_notification_has_no_response() {
    let n = json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"_meta": meta(), "requestId": 1}});
    assert!(process_frame(n, &state(None)).is_empty());
}

#[test]
fn modern_request_in_batch_is_refused() {
    let b = one(process_frame(
        json!([modern(1, "tools/list", json!({})), {"jsonrpc":"2.0","id":2,"method":"ping"}]),
        &state(None),
    ));
    let arr = b.as_array().unwrap();
    assert_eq!(arr[0]["error"]["code"], -32600);
    assert_eq!(arr[1]["result"], json!({}));
}

#[test]
fn skills_methods_absent_unless_enabled() {
    let s = state(None);
    for m in [
        "skills/list",
        "skills/get",
        "resources/read",
        "resources/list",
        "resources/directory/read",
    ] {
        assert_eq!(
            one(process_frame(modern(1, m, json!({})), &s))["error"]["code"],
            -32601,
            "{m}"
        );
    }
}

#[test]
fn skills_list_paginates_and_rejects_bad_cursors() {
    let s = state(Some(catalog(60)));
    let p1 = one(process_frame(modern(1, "skills/list", json!({})), &s));
    let r1 = &p1["result"];
    assert_eq!(r1["skills"].as_array().unwrap().len(), 50);
    assert_eq!(r1["resultType"], "complete");
    assert_eq!(r1["cacheScope"], "private");
    let next = r1["nextCursor"].as_str().unwrap().to_string();
    let p2 = one(process_frame(
        modern(2, "skills/list", json!({"cursor": next})),
        &s,
    ));
    assert_eq!(p2["result"]["skills"].as_array().unwrap().len(), 10);
    assert!(p2["result"].get("nextCursor").is_none());
    assert_eq!(
        one(process_frame(
            modern(3, "skills/list", json!({"cursor":"bogus"})),
            &s
        ))["error"]["code"],
        -32602
    );
}

#[test]
fn skills_get_read_and_directories() {
    let s = state(Some(catalog(1)));
    let g = one(process_frame(
        modern(1, "skills/get", json!({"uri":"skill://site/s000/SKILL.md"})),
        &s,
    ));
    let entry = &g["result"]["skill"];
    assert_eq!(entry["frontmatter"]["name"], "s000");
    let resources = entry["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 3);
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "skill://site/s000/SKILL.md"),
        "manifest includes SKILL.md"
    );

    // resources/read returns the exact bytes the manifest describes.
    for r in resources {
        let rd = one(process_frame(
            modern(2, "resources/read", json!({"uri": r["uri"]})),
            &s,
        ));
        let c = &rd["result"]["contents"][0];
        let bytes = match c.get("text") {
            Some(t) => t.as_str().unwrap().as_bytes().to_vec(),
            None => {
                assert!(c["blob"].is_string());
                assert_eq!(c["mimeType"], "image/png");
                b"\x89PNG\r\n\x1a\nxx".to_vec()
            }
        };
        assert_eq!(r["size"], bytes.len());
        assert_eq!(
            r["digest"],
            format!("sha256:{}", crate::skills::sha256_hex(&bytes))
        );
    }
    for bad in [
        "skill://site/s000/missing.md",
        "skill://site/s000/../s000/SKILL.md",
        "file:///etc/passwd",
        "",
    ] {
        let rd = one(process_frame(
            modern(3, "resources/read", json!({"uri": bad})),
            &s,
        ));
        assert_eq!(rd["error"]["code"], -32602, "{bad}");
    }
    assert_eq!(
        one(process_frame(
            modern(4, "skills/get", json!({"uri":"skill://site/nope/SKILL.md"})),
            &s
        ))["error"]["code"],
        -32602
    );

    let d = one(process_frame(
        modern(
            5,
            "resources/directory/read",
            json!({"uri":"skill://site/s000"}),
        ),
        &s,
    ));
    let kids = d["result"]["resources"].as_array().unwrap();
    let kinds: Vec<(&str, &str)> = kids
        .iter()
        .map(|k| (k["name"].as_str().unwrap(), k["mimeType"].as_str().unwrap()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("SKILL.md", "text/markdown"),
            ("assets", "inode/directory"),
            ("references", "inode/directory")
        ]
    );
    assert_eq!(
        one(process_frame(
            modern(
                6,
                "resources/directory/read",
                json!({"uri":"skill://site/s000/"})
            ),
            &s
        ))["error"]["code"],
        -32602
    );

    let l = one(process_frame(modern(7, "resources/list", json!({})), &s));
    assert_eq!(
        l["result"]["resources"][0]["uri"],
        "skill://site/s000/SKILL.md"
    );
}

#[test]
fn tool_surface_is_still_eight_read_only_tools() {
    assert_eq!(super::tool_names().len(), 8);
}

// ---------------------------------------------------------------------------
// P1-01: hostile pagination cursors and message size limits.

#[test]
fn hostile_cursors_are_rejected_without_overflow() {
    let s = state(Some(catalog(60)));
    let max = usize::MAX.to_string();
    let near = (usize::MAX - 10).to_string();
    for c in [
        format!("o:{max}"),
        format!("o:{near}"),
        "o:9999999999".to_string(),
        "o:18446744073709551615".to_string(),
        "o:49".to_string(),  // not a page boundary
        "o:60".to_string(),  // == len
        "o:100".to_string(), // beyond len
        "o:+50".to_string(),
        "o:".to_string(),
        "o:-1".to_string(),
        "o:5 0".to_string(),
        "50".to_string(),
    ] {
        for m in ["skills/list", "resources/list"] {
            let r = one(process_frame(modern(1, m, json!({ "cursor": c })), &s));
            assert_eq!(r["error"]["code"], -32602, "{m} cursor {c:?}");
        }
        let r = one(process_frame(
            modern(
                1,
                "resources/directory/read",
                json!({ "uri": "skill://site/s000", "cursor": c }),
            ),
            &s,
        ));
        assert_eq!(r["error"]["code"], -32602, "directory cursor {c:?}");
    }
    // Valid boundary still works, and the server keeps answering afterwards.
    let ok = one(process_frame(
        modern(2, "skills/list", json!({ "cursor": "o:50" })),
        &s,
    ));
    assert_eq!(ok["result"]["skills"].as_array().unwrap().len(), 10);
    let r = one(process_frame(
        modern(3, "skills/list", json!({ "cursor": 5 })),
        &s,
    ));
    assert_eq!(r["error"]["code"], -32602);
}

#[test]
fn empty_catalog_and_exact_page_boundaries() {
    let empty = state(Some(Catalog::new(Vec::new()).unwrap()));
    let r = one(process_frame(modern(1, "skills/list", json!({})), &empty));
    assert_eq!(r["result"]["skills"], json!([]));
    assert!(r["result"].get("nextCursor").is_none());
    let r = one(process_frame(
        modern(2, "skills/list", json!({ "cursor": "o:0" })),
        &empty,
    ));
    assert_eq!(r["result"]["skills"], json!([]));
    let fifty = state(Some(catalog(50)));
    let r = one(process_frame(modern(3, "skills/list", json!({})), &fifty));
    assert_eq!(r["result"]["skills"].as_array().unwrap().len(), 50);
    assert!(
        r["result"].get("nextCursor").is_none(),
        "exactly one full page has no next cursor"
    );
    let r = one(process_frame(
        modern(4, "skills/list", json!({ "cursor": "o:50" })),
        &fifty,
    ));
    assert_eq!(r["error"]["code"], -32602);
}

#[test]
fn bounded_line_reader() {
    use super::{read_bounded_line, BoundedLine};
    use std::io::Cursor;
    let mut r = Cursor::new(b"abc\n{\"a\":1}\r\n".to_vec());
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::Line("abc".into()))
    );
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::Line("{\"a\":1}".into()))
    );
    assert_eq!(read_bounded_line(&mut r, 16).unwrap(), None);
    // Too large: discarded up to the newline; the next line is still read.
    let mut big = vec![b'x'; 100];
    big.extend_from_slice(b"\nok\n");
    let mut r = Cursor::new(big);
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::TooLarge)
    );
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::Line("ok".into()))
    );
    // Exactly at the cap is accepted; last line without newline is accepted.
    let mut r = Cursor::new(b"0123456789abcdef\nlast".to_vec());
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::Line("0123456789abcdef".into()))
    );
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::Line("last".into()))
    );
    let mut r = Cursor::new(vec![0xff, b'\n']);
    assert_eq!(
        read_bounded_line(&mut r, 16).unwrap(),
        Some(BoundedLine::NotUtf8)
    );
}

// ---------------------------------------------------------------------------
// ADR 0007: the per-profile tool allowlist, on list AND call, both eras
// ---------------------------------------------------------------------------

fn allow(names: &[&str]) -> ServerState {
    let mut st = state(None);
    st.allowed_tools = Some(
        super::parse_allowlist(&names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap(),
    );
    st
}

fn listed(frames: Vec<Value>) -> Vec<String> {
    let r = one(frames);
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn tool_allowlist_narrows_tools_list_on_both_eras() {
    let st = allow(&["sinter_get_version", "sinter_list_targets"]);
    let legacy = listed(process_frame(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        &st,
    ));
    assert_eq!(legacy, vec!["sinter_get_version", "sinter_list_targets"]);
    let m = listed(process_frame(modern(2, "tools/list", json!({})), &st));
    assert_eq!(m, legacy);
    // Without an allowlist: the eight tools, exactly as before.
    assert_eq!(
        listed(process_frame(
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            &state(None)
        ))
        .len(),
        8
    );
}

#[test]
fn tool_allowlist_is_enforced_at_call_time_on_both_eras_and_in_batches() {
    let st = allow(&["sinter_get_version"]);
    let unknown = |frames: Vec<Value>| {
        let r = one(frames);
        assert_eq!(r["error"]["code"], -32602, "{r}");
        assert_eq!(
            r["error"]["message"],
            "invalid params: unknown or missing tool name"
        );
        r
    };
    // A real tool outside the list is answered exactly like a tool that does
    // not exist (nothing about other profiles or the list is revealed).
    let a = unknown(process_frame(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sinter_list_targets", "arguments": {}}}),
        &st,
    ));
    let b = unknown(process_frame(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sinter_no_such_tool", "arguments": {}}}),
        &st,
    ));
    assert_eq!(a, b);
    unknown(process_frame(
        modern(
            3,
            "tools/call",
            json!({"name": "sinter_plan", "arguments": {}}),
        ),
        &st,
    ));
    let batch = process_frame(
        json!([{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "sinter_list_targets", "arguments": {}}}]),
        &st,
    );
    assert_eq!(batch[0][0]["error"]["code"], -32602, "{batch:?}");
    // The allowed tool works on both eras.
    let ok = one(process_frame(
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "sinter_get_version", "arguments": {}}}),
        &st,
    ));
    assert_eq!(ok["result"]["isError"], false, "{ok}");
    let ok = one(process_frame(
        modern(
            6,
            "tools/call",
            json!({"name": "sinter_get_version", "arguments": {}}),
        ),
        &st,
    ));
    assert_eq!(ok["result"]["isError"], false, "{ok}");
}

#[test]
fn tool_allowlist_parsing_fails_closed() {
    let p =
        |v: &[&str]| super::parse_allowlist(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(p(&[]).is_err());
    assert!(p(&[""]).is_err());
    assert!(p(&["sinter_apply"]).is_err(), "no such tool");
    assert!(p(&["sinter_plan", "sinter_plan"]).is_err());
    assert!(
        p(&["sinter_request_apply"]).is_ok(),
        "operate tools may be named"
    );
}

/// No MCP argument can name a host, an address, a user or a profile: the
/// host tools take an opaque target name of the administrator's targets
/// file, and every unexpected argument is refused.
#[test]
fn no_mcp_argument_can_name_an_arbitrary_host_or_profile() {
    let st = state(None);
    for target in [
        "192.0.2.10",
        "203.0.113.5:22",
        "user@host.invalid",
        "host.invalid",
        "[::1]",
        "../etc/passwd",
        "web-b",
    ] {
        for tool in ["sinter_plan_host", "sinter_audit_host"] {
            let r = one(process_frame(
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {"manifest": "version: 1\nresources: []\n", "target": target}}}),
                &st,
            ));
            assert_eq!(r["result"]["isError"], true, "{target}: {r}");
            let t = r["result"]["content"][0]["text"].as_str().unwrap();
            assert!(
                t.contains("unknown target") || t.contains("invalid target name"),
                "{t}"
            );
        }
    }
    for extra in [
        "host",
        "port",
        "user",
        "profile",
        "tunnel_profile",
        "identity_file",
        "known_hosts",
    ] {
        let mut args = json!({"manifest": "version: 1\nresources: []\n", "target": "web"});
        args[extra] = json!("x");
        let r = one(process_frame(
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "sinter_plan_host", "arguments": args}}),
            &st,
        ));
        assert_eq!(r["result"]["isError"], true, "{extra}: {r}");
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("unexpected parameter"),
            "{extra}"
        );
    }
}

#[test]
fn c1_discover_and_tools_list_are_stale_and_private_other_hints_unchanged() {
    // Without and with the Skills extension: server/discover and tools/list
    // carry ttlMs 0 and cacheScope private; the Skills results keep theirs.
    for skills in [None, Some(catalog(2))] {
        let s = state(skills);
        for m in ["server/discover", "tools/list"] {
            let r = one(process_frame(modern(1, m, json!({})), &s));
            assert_eq!(r["result"]["ttlMs"], 0, "{m}: {r}");
            assert_eq!(r["result"]["cacheScope"], "private", "{m}: {r}");
            assert_eq!(r["result"]["resultType"], "complete", "{m}");
        }
    }
    let s = state(Some(catalog(2)));
    let sl = one(process_frame(modern(2, "skills/list", json!({})), &s));
    assert_eq!(sl["result"]["ttlMs"], 3_600_000);
    assert_eq!(sl["result"]["cacheScope"], "private");
    // The legacy era carries no cache fields at all.
    let init = one(process_frame(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
        &s,
    ));
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    let tl = one(process_frame(
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        &s,
    ));
    assert!(tl["result"].get("ttlMs").is_none(), "{tl}");
    assert!(tl["result"].get("cacheScope").is_none(), "{tl}");
}
