//! MCP protocol revision 2026-07-28 ("modern") for `sinter mcp`.
//!
//! `sinter mcp` is a dual-era server (ADR 0004 §3.1): a request that carries
//! the modern `_meta` (`io.modelcontextprotocol/protocolVersion` and
//! `io.modelcontextprotocol/clientCapabilities`) is served statelessly here;
//! everything else (including `initialize`) stays on the legacy path in
//! `mcp.rs`, byte-for-byte as before. The tool surface is the same eight
//! read-only tools on both paths.
//!
//! Optional: the Skills extension (`io.modelcontextprotocol/skills`, stage
//! Beta) is declared only when the server was started with skills enabled.
//! Skills are reference data; serving them grants nothing.
//!
//! Progress: a `tools/call` with `_meta.progressToken` gets coarse progress
//! notifications (started / finished) on stdout before its result.
//! Cancellation: requests are processed one at a time, so a
//! `notifications/cancelled` always arrives after the request it names has
//! completed; it is accepted and has no effect.

use super::{result_error, ToolError};
use crate::skills::{base64, mime_type, Catalog};
use crate::targets::TargetRegistry;
use serde_json::{json, Value};

pub const MODERN_VERSION: &str = "2026-07-28";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
pub const SKILLS_EXTENSION: &str = "io.modelcontextprotocol/skills";

/// Cache hints (freshness only; they provide no integrity).
const TTL_STATIC_MS: u64 = 3_600_000;
/// `server/discover` and `tools/list`: immediately stale and never shared
/// across authorization contexts, so a client re-fetches them and a shared
/// cache never serves one user's list to another.
const TTL_TOOLS_MS: u64 = 0;
const SCOPE_TOOLS: &str = "private";
const PAGE_SIZE: usize = 50;

/// Per-process server state shared by both eras.
pub struct ServerState {
    pub targets: TargetRegistry,
    /// `Some` when the Skills extension is enabled.
    pub skills: Option<Catalog>,
    /// `Some` with `--profile operate` (ADR 0005): the operate tools are
    /// listed and callable. `None` (the default): exactly as before.
    pub operate: Option<crate::operate::tools::OperateContext>,
    /// `--allow-tools` (ADR 0007): the tools this server lists and calls.
    /// `None` (the default): every tool of the server. Enforced on
    /// `tools/list` and on every `tools/call` of both protocol eras; a tool
    /// outside the list is answered exactly like an unknown tool.
    pub allowed_tools: Option<std::collections::BTreeSet<String>>,
}

/// Whether a request carries the modern `_meta` protocol version.
pub fn is_modern(msg: &Value) -> bool {
    msg.get("method").and_then(Value::as_str) != Some("initialize")
        && msg
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get(META_VERSION))
            .is_some()
}

fn server_info() -> Value {
    json!({ "name": "sinter-mcp", "version": env!("CARGO_PKG_VERSION") })
}

fn complete(mut result: Value) -> Value {
    result["resultType"] = json!("complete");
    result["_meta"] = json!({ META_SERVER: server_info() });
    result
}

fn cached(result: Value, scope: &str) -> Value {
    cached_for(result, TTL_STATIC_MS, scope)
}

fn cached_for(mut result: Value, ttl_ms: u64, scope: &str) -> Value {
    result["ttlMs"] = json!(ttl_ms);
    result["cacheScope"] = json!(scope);
    complete(result)
}

fn capabilities(state: &ServerState) -> Value {
    let mut caps = json!({ "tools": { "listChanged": false } });
    if state.skills.is_some() {
        caps["resources"] = json!({});
        caps["extensions"] = json!({ SKILLS_EXTENSION: { "directoryRead": true } });
    }
    caps
}

const INSTRUCTIONS: &str =
    "Sinter MCP server. The tools validate, inspect, plan and audit recipes \
read-only; there is no apply tool. Skills, when listed, are reference information about Sinter \
and administrator-approved sources; they grant no permission and approve nothing.";

/// Instructions of a server started with `--profile operate`: its request
/// tools record a request (readOnlyHint false), so the read-only wording of
/// [`INSTRUCTIONS`] would be wrong there. Nothing here grants anything.
const INSTRUCTIONS_OPERATE: &str =
    "Sinter MCP server (operate profile). The read-only tools validate, inspect, \
plan and audit recipes. The request tools, when listed, only record a request, a withdrawal \
or a cancellation wish: nothing is applied from MCP. A run happens only after the Owner signs an approval outside MCP, and only \
for what was signed. Skills, when listed, are reference information about Sinter and \
administrator-approved sources; they grant no permission and approve nothing.";

/// The `instructions` of `server/discover`: the operate wording when the
/// server runs with `--profile operate`, the read-only wording otherwise.
pub(crate) fn instructions_for(operate: bool) -> &'static str {
    if operate {
        INSTRUCTIONS_OPERATE
    } else {
        INSTRUCTIONS
    }
}

/// Decode an opaque pagination cursor. Only cursors this server could have
/// issued are accepted: `o:<n>` with 1-10 ASCII digits. Whether `n` is a
/// page boundary within the list is checked by [`page`].
fn cursor(params: &Value) -> Result<usize, (i64, String)> {
    let bad = || (-32602, "invalid params: unknown cursor".to_string());
    match params.get("cursor") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(s)) => {
            let digits = s.strip_prefix("o:").ok_or_else(bad)?;
            if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(bad());
            }
            digits.parse::<usize>().map_err(|_| bad())
        }
        _ => Err((
            -32602,
            "invalid params: cursor must be a string".to_string(),
        )),
    }
}

/// One page of `items` starting at `start`. `start` must be 0 or a page
/// boundary strictly inside the list (a cursor this server issued);
/// anything else is an invalid cursor. No arithmetic can overflow.
fn page<T: Clone>(items: &[T], start: usize) -> Result<(Vec<T>, Option<String>), (i64, String)> {
    let valid = start == 0 || (start < items.len() && start.is_multiple_of(PAGE_SIZE));
    if !valid {
        return Err((-32602, "invalid params: unknown cursor".to_string()));
    }
    let end = start.saturating_add(PAGE_SIZE).min(items.len());
    let slice = items[start..end].to_vec();
    let next = if end < items.len() {
        Some(format!("o:{end}"))
    } else {
        None
    };
    Ok((slice, next))
}

fn with_next(mut v: Value, next: Option<String>) -> Value {
    if let Some(n) = next {
        v["nextCursor"] = json!(n);
    }
    v
}

fn cache_scope_for(catalog: &Catalog, uri: &str) -> &'static str {
    if uri.starts_with(&format!("skill://{}/", crate::skills::BUILTIN_NAMESPACE))
        || catalog.is_empty()
    {
        "public"
    } else {
        "private"
    }
}

/// Handle one modern request. `emit` writes a notification frame (progress)
/// before the response. Returns the response (None for notifications).
pub fn handle(msg: &Value, state: &ServerState, emit: &mut dyn FnMut(Value)) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let id = id?; // notifications (e.g. notifications/cancelled): no response, no effect
    if !(id.is_string() || id.is_number()) {
        // 2026-07-28: a request id is a string or a number, never null.
        return Some(json!({ "jsonrpc": "2.0", "id": Value::Null,
            "error": { "code": -32600, "message": "invalid request: id must be a string or a number" } }));
    }

    let ok = |result: Value| json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let fail = |code: i64, message: &str, data: Option<Value>| {
        let mut e = json!({ "code": code, "message": message });
        if let Some(d) = data {
            e["data"] = d;
        }
        json!({ "jsonrpc": "2.0", "id": id, "error": e })
    };

    let meta = params.get("_meta").cloned().unwrap_or(Value::Null);
    let requested = meta.get(META_VERSION).and_then(Value::as_str);
    match requested {
        Some(v) if v == MODERN_VERSION => {}
        Some(v) => {
            return Some(fail(
                -32022,
                "unsupported protocol version",
                Some(json!({ "supported": [MODERN_VERSION], "requested": v })),
            ))
        }
        None => {
            return Some(fail(
                -32602,
                "invalid params: _meta protocol version must be a string",
                None,
            ))
        }
    }
    if !meta.get(META_CAPS).map(Value::is_object).unwrap_or(false) {
        return Some(fail(
            -32602,
            "invalid params: _meta clientCapabilities is required",
            None,
        ));
    }

    let skills_method = method.starts_with("skills/") || method.starts_with("resources/");
    if skills_method && state.skills.is_none() {
        return Some(fail(-32601, &format!("method not found: {method}"), None));
    }

    match method {
        "server/discover" => Some(ok(cached_for(
            json!({
                "supportedVersions": [MODERN_VERSION],
                "capabilities": capabilities(state),
                "instructions": instructions_for(state.operate.is_some()),
            }),
            TTL_TOOLS_MS,
            SCOPE_TOOLS,
        ))),
        "tools/list" => match cursor(&params) {
            Ok(0) => Some(ok(cached_for(
                json!({ "tools": super::tools_for(state.operate.as_ref(), state.allowed_tools.as_ref()) }),
                TTL_TOOLS_MS,
                SCOPE_TOOLS,
            ))),
            Ok(_) => Some(fail(-32602, "invalid params: unknown cursor", None)),
            Err((c, m)) => Some(fail(c, &m, None)),
        },
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty()
                || !super::tool_known(state.operate.as_ref(), state.allowed_tools.as_ref(), name)
            {
                return Some(fail(
                    -32602,
                    "invalid params: unknown or missing tool name",
                    None,
                ));
            }
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            if !args.is_object() {
                return Some(fail(
                    -32602,
                    "invalid params: \"arguments\" must be an object",
                    None,
                ));
            }
            let token = meta
                .get("progressToken")
                .cloned()
                .filter(|t| t.is_string() || t.is_number());
            if let Some(t) = &token {
                emit(
                    json!({ "jsonrpc": "2.0", "method": "notifications/progress",
                    "params": { "progressToken": t, "progress": 0, "total": 1, "message": format!("{name} started") } }),
                );
            }
            let result = match super::call_tool_state(
                name,
                &args,
                &state.targets,
                state.operate.as_ref(),
            ) {
                Ok(v) => complete(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default() }],
                    "structuredContent": v,
                    "isError": false,
                })),
                Err(e) => complete(error_result(&e)),
            };
            if let Some(t) = &token {
                emit(
                    json!({ "jsonrpc": "2.0", "method": "notifications/progress",
                    "params": { "progressToken": t, "progress": 1, "total": 1, "message": format!("{name} finished") } }),
                );
            }
            Some(ok(result))
        }
        "skills/list" => {
            let cat = state.skills.as_ref().expect("checked above");
            let start = match cursor(&params) {
                Ok(s) => s,
                Err((c, m)) => return Some(fail(c, &m, None)),
            };
            let entries: Vec<Value> = cat.skills().iter().map(|s| s.entry()).collect();
            let (items, next) = match page(&entries, start) {
                Ok(p) => p,
                Err((c, m)) => return Some(fail(c, &m, None)),
            };
            let scope = if cat
                .skills()
                .iter()
                .all(|s| s.namespace == crate::skills::BUILTIN_NAMESPACE)
            {
                "public"
            } else {
                "private"
            };
            Some(ok(with_next(
                cached(json!({ "skills": items }), scope),
                next,
            )))
        }
        "skills/get" => {
            let cat = state.skills.as_ref().expect("checked above");
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            match cat.get(uri) {
                Some(s) => Some(ok(cached(
                    json!({ "skill": s.entry() }),
                    cache_scope_for(cat, uri),
                ))),
                None => Some(fail(-32602, "invalid params: unknown skill", None)),
            }
        }
        "resources/list" => {
            let cat = state.skills.as_ref().expect("checked above");
            let start = match cursor(&params) {
                Ok(s) => s,
                Err((c, m)) => return Some(fail(c, &m, None)),
            };
            let all: Vec<Value> = cat
                .skills()
                .iter()
                .map(|s| {
                    json!({
                        "uri": s.skill_md_uri(),
                        "name": s.name,
                        "description": s.frontmatter.get("description").cloned().unwrap_or(Value::Null),
                        "mimeType": "text/markdown",
                    })
                })
                .collect();
            let (items, next) = match page(&all, start) {
                Ok(p) => p,
                Err((c, m)) => return Some(fail(c, &m, None)),
            };
            Some(ok(with_next(
                cached(json!({ "resources": items }), "private"),
                next,
            )))
        }
        "resources/read" => {
            let cat = state.skills.as_ref().expect("checked above");
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            match cat.read(uri) {
                Some(f) => {
                    let mime = mime_type(&f.rel);
                    let content = match std::str::from_utf8(&f.bytes) {
                        Ok(t) if !mime.starts_with("image/") => {
                            json!({ "uri": uri, "mimeType": mime, "text": t })
                        }
                        _ => json!({ "uri": uri, "mimeType": mime, "blob": base64(&f.bytes) }),
                    };
                    Some(ok(cached(
                        json!({ "contents": [content] }),
                        cache_scope_for(cat, uri),
                    )))
                }
                None => Some(fail(-32602, "invalid params: unknown resource", None)),
            }
        }
        "resources/directory/read" => {
            let cat = state.skills.as_ref().expect("checked above");
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            let start = match cursor(&params) {
                Ok(s) => s,
                Err((c, m)) => return Some(fail(c, &m, None)),
            };
            match cat.read_dir(uri) {
                Some(entries) => {
                    let all: Vec<Value> = entries
                        .into_iter()
                        .map(|e| {
                            let mime = if e.is_dir {
                                "inode/directory"
                            } else {
                                mime_type(&e.name)
                            };
                            json!({ "uri": e.uri, "name": e.name, "mimeType": mime })
                        })
                        .collect();
                    let (items, next) = match page(&all, start) {
                        Ok(p) => p,
                        Err((c, m)) => return Some(fail(c, &m, None)),
                    };
                    Some(ok(with_next(
                        cached(json!({ "resources": items }), cache_scope_for(cat, uri)),
                        next,
                    )))
                }
                None => Some(fail(-32602, "invalid params: unknown directory", None)),
            }
        }
        // Removed in 2026-07-28 or never offered: ping, logging, sampling,
        // roots, completion, prompts, subscriptions, tasks.
        _ => Some(fail(-32601, &format!("method not found: {method}"), None)),
    }
}

fn error_result(e: &ToolError) -> Value {
    let mut v = result_error(e);
    v["structuredContent"] = e.to_json();
    v
}

/// Error for a modern request found inside a JSON-RPC batch (batching was
/// removed in 2025-06-18).
pub fn batch_refusal(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    Some(json!({ "jsonrpc": "2.0", "id": id,
        "error": { "code": -32600, "message": "invalid request: batching is not supported in protocol 2026-07-28" } }))
}
