//! `sinter apply --api PROFILE` for S3 buckets of an AWS Emulator on this
//! machine (DESIGN §77.9, docs/design/v1.25.0/r2-cloud.md). Only in a build
//! with the cargo feature `api-emulator-write`.
//!
//! [`Sender`] is the only code of Sinter that sends anything but GET to an
//! API. It is made from an [`Endpoint`], a literal loopback address, and its
//! agent connects to nothing else. The client that reaches public addresses
//! (`net.rs`) is not used here for a write and cannot make one.

use super::answer::{self, Scope};
use super::format::{ApiFacetDef, ApiOpDef};
use super::net::{self, Endpoint, Get, NetError, Reply};
use super::run::{prepare, wanted, Api, Args, Credential, NewClient, Ready, Resource};
use super::value::{self, Part};
use super::{sigv4, xml};
use crate::error::{Result, SinterError};
use crate::plugin::protect::{sha256_hex, Ancestors};
use crate::risk::approval::{canonical, Store};
use crate::secret_source::SecretSource;
use serde_json::{json, Value as J};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};
use ureq::http::Uri;

const LOCK: &str = "api-apply.lock";
const OWNER: &str = "x-amz-expected-bucket-owner";

/// The three writes there are. Any other one in a catalog is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Create,
    Versioning,
    Delete,
}

impl Kind {
    fn method(self) -> &'static str {
        match self {
            Kind::Create | Kind::Versioning => "PUT",
            Kind::Delete => "DELETE",
        }
    }
    fn query(self) -> &'static str {
        match self {
            Kind::Versioning => "?versioning=",
            Kind::Create | Kind::Delete => "",
        }
    }
}

/// The kind of a write of the catalog and the slot that names the bucket.
fn kind(op: &ApiOpDef) -> std::result::Result<(Kind, &str), String> {
    let no = || {
        format!(
            "operation {} is not one that Sinter sends: only PUT /{{bucket}}, PUT /{{bucket}}?versioning= and DELETE /{{bucket}}, the last two with {} and none with another query",
            op.id, OWNER
        )
    };
    let slot = match op.path.as_slice() {
        [one] => one
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| !s.starts_with("bind."))
            .ok_or_else(no)?,
        _ => return Err(no()),
    };
    let versioning =
        op.query.len() == 1 && op.query.get("versioning").is_some_and(String::is_empty);
    let xml = op.body.as_ref().is_some_and(|b| b.xml.is_some());
    let owner = op.headers.contains_key(OWNER);
    let kind = match op.method.as_str() {
        "PUT" if op.query.is_empty() && (xml || op.body.is_none()) => Kind::Create,
        "PUT" if versioning && xml && owner => Kind::Versioning,
        "DELETE" if op.query.is_empty() && op.body.is_none() && owner => Kind::Delete,
        _ => return Err(no()),
    };
    Ok((kind, slot))
}

/// One request that changes something. Made only by [`render`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Write {
    kind: Kind,
    bucket: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Duration,
}

impl Write {
    fn path(&self) -> String {
        format!("/{}{}", self.bucket, self.kind.query())
    }
}

/// The write of `op` for the values that the recipe states.
fn render(ready: &Ready, op: &ApiOpDef, r: &Resource<'_>) -> std::result::Result<Write, String> {
    let (kind, slot) = kind(op)?;
    for (name, class) in ready.plugin.catalog.slots(&op.id) {
        if !r.fields.get(name).is_some_and(|v| class.accepts(v)) {
            return Err(format!("the value of {} does not fit {}", name, op.id));
        }
    }
    let bucket = r.fields[slot].clone();
    // A bucket name of S3; it needs no encoding and cannot leave the path.
    let ends = |c: Option<u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let ok = (3..=63).contains(&bucket.len())
        && bucket
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'))
        && ends(bucket.bytes().next())
        && ends(bucket.bytes().last())
        && !bucket.contains("..");
    if !ok {
        return Err(format!(
            "{} is not the name of an S3 bucket",
            bucket.escape_debug()
        ));
    }
    let scope = Scope {
        binds: &ready.profile.bind,
        fields: &r.fields,
    };
    let host = ready
        .plugin
        .catalog
        .file
        .api
        .host
        .iter()
        .find(|h| h.id == op.host && h.signing_name.as_deref() == Some("s3"))
        .ok_or("the operation names no host of S3")?;
    let mut body = String::new();
    if let Some(t) = op.body.as_ref().and_then(|b| b.xml.as_deref()) {
        for p in value::parts(t)? {
            let one = match &p {
                Part::Literal(l) => l.clone(),
                Part::Slot(n) => escape(r.fields.get(n).ok_or("no value")?),
                Part::Bind(n) => escape(ready.profile.bind.get(n).ok_or("no value")?),
            };
            body.push_str(&one);
        }
    }
    let mut headers = op
        .headers
        .iter()
        .map(|(k, v)| Ok((k.clone(), scope.fill(v)?)))
        .collect::<std::result::Result<Vec<_>, String>>()?;
    if op.body_digest.is_some() {
        headers.push(("content-md5".into(), content_md5(body.as_bytes())));
    }
    Ok(Write {
        kind,
        bucket,
        host: scope.fill(&host.name)?,
        headers,
        body: body.into_bytes(),
        timeout: Duration::from_secs(op.timeout_secs.clamp(1, 60) as u64),
    })
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn content_md5(body: &[u8]) -> String {
    let hex = crate::discover::md5::md5_hex(body);
    let bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect();
    crate::targetfs::b64_encode(&bytes)
}

/// Sends writes to one AWS Emulator on this machine.
struct Sender {
    agent: ureq::Agent,
    at: Endpoint,
}

impl Sender {
    fn new(ca: Option<&[Vec<u8>]>, at: Endpoint) -> Sender {
        Sender {
            agent: net::local_agent(ca, at),
            at,
        }
    }

    /// Send once. Nothing here or in the library repeats a request.
    fn send(
        &self,
        w: &Write,
        keys: &sigv4::Keys,
        region: &str,
        secs: u64,
    ) -> std::result::Result<Reply, NetError> {
        let path = w.path();
        let uri: Uri = format!("{}{}", self.at, path)
            .parse()
            .map_err(|_| net::bad("path"))?;
        let signed = sigv4::sign(
            keys,
            &sigv4::Request {
                method: w.kind.method(),
                body: &w.body,
                region,
                service: "s3",
                host: &w.host,
                path: &path,
                headers: &w.headers,
                secs,
            },
        );
        let mut more = vec![("host", w.host.as_str())];
        more.extend(signed.iter().map(|(k, v)| (*k, v.as_str())));
        let limit = Some(w.timeout);
        let res = match w.kind {
            Kind::Delete => {
                let req = self
                    .agent
                    .delete(uri)
                    .config()
                    .timeout_global(limit)
                    .build();
                net::with_headers(req, &w.headers, &more)?.call()
            }
            Kind::Create | Kind::Versioning => {
                let req = self.agent.put(uri).config().timeout_global(limit).build();
                net::with_headers(req, &w.headers, &more)?.send(&w.body[..])
            }
        };
        net::read(res.map_err(|e| match e {
            // For a read "the network is down" means no connection. A write may
            // have been sent before it: only a refusal proves that it was not.
            ureq::Error::Io(io)
                if io.get_ref().is_none() && io.kind() != std::io::ErrorKind::ConnectionRefused =>
            {
                NetError::Lost("the connection broke before the answer was complete".into())
            }
            e => net::error(e),
        })?)
    }
}

/// What the answer to a write says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Told {
    Applied,
    /// Proven not applied.
    Rejected(String),
    /// Everything else. The request may have been carried out.
    Unknown(String),
}

fn told(op: &ApiOpDef, got: std::result::Result<Reply, NetError>) -> Told {
    let r = match got {
        Ok(r) => r,
        // Only these two are before the first byte of the request.
        Err(e @ (NetError::Connect(_) | NetError::Refused(_))) => {
            return Told::Rejected(format!("not sent: {}", e.text()))
        }
        Err(e) => return Told::Unknown(e.text().into()),
    };
    if (200..=299).contains(&r.status) && op.status.contains_key(&r.status.to_string()) {
        return match op.success.as_ref().map(|s| answer::success(s, &r.body)) {
            None | Some(Ok(true)) => Told::Applied,
            _ => Told::Unknown("the answer does not say success as the catalog declares it".into()),
        };
    }
    let code = op
        .error_code
        .as_ref()
        .and_then(|e| answer::error_code(e, &r.body));
    let text = match &code {
        Some(c) => format!("the API answered {}, code {}", r.status, c),
        None => format!("the API answered {}", r.status),
    };
    let listed = |x: &String| {
        *x == r.status.to_string()
            || code
                .as_ref()
                .is_some_and(|c| *x == format!("{}:{}", r.status, c))
    };
    // The verifier admits only 4xx here, and no 408, 425 or 429.
    if (400..=499).contains(&r.status) && op.rejected.iter().flatten().any(listed) {
        return Told::Rejected(text);
    }
    Told::Unknown(text)
}

/// One planned write.
struct Step<'a> {
    r: &'a Resource<'a>,
    f: &'a ApiFacetDef,
    op: &'a ApiOpDef,
    seen: String,
    want: String,
    write: Write,
    record: J,
}

/// What a person or the mode `auto` approves.
pub struct Plan {
    pub text: String,
    /// SHA-256 over everything that will be sent.
    pub digest: String,
    pub deletes: bool,
}

/// `Some`: approved, with the mode for the records.
pub type Ask<'a> = &'a mut dyn FnMut(&Plan) -> Result<Option<J>>;

#[derive(Debug)]
pub struct Done {
    pub exit: u8,
    pub text: String,
    pub doc: J,
}

/// Plan, ask, write and read again.
pub fn apply(
    a: &Args<'_>,
    secrets: &mut dyn SecretSource,
    store: &Store,
    ask: Ask<'_>,
) -> Result<Done> {
    apply_with(
        a,
        secrets,
        store,
        ask,
        &Ancestors::All,
        &|ca, at| match at {
            Some(at) => net::Client::emulator(ca, at),
            None => net::Client::new(ca),
        },
        &std::thread::sleep,
    )
}

/// [`apply`] with the seams of the unit tests.
pub(super) fn apply_with(
    a: &Args<'_>,
    secrets: &mut dyn SecretSource,
    store: &Store,
    ask: Ask<'_>,
    ancestors: &Ancestors,
    client: NewClient<'_>,
    wait: &dyn Fn(Duration),
) -> Result<Done> {
    let ready = prepare(a, ancestors)?;
    let at = ready.profile.emulator.ok_or_else(|| {
        SinterError::schema(
            "apply cannot use this API profile: this Sinter writes only to an AWS Emulator on this machine and only reads from every other service. Nothing was read and nothing was sent",
        )
    })?;
    let resources = ready.resources()?;
    admit(&ready, &resources)?;
    let Some(_lock) = store.try_lock(LOCK)? else {
        return Err(SinterError::connect(
            "another sinter apply --api of this account is running; nothing was read and nothing was sent. Try again when it has ended",
        ));
    };
    let mut api = ready.connect(secrets, client, wait)?;
    api.identity()?;
    let steps = plan(&ready, &resources, &mut api)?;
    let records = J::Array(steps.iter().map(|s| s.record.clone()).collect());
    let digest = sha256_hex(canonical(&records).as_bytes());
    let mut run = Run {
        ready: &ready,
        sender: Sender::new(ready.profile.ca.as_ref().map(|c| c.certs.as_slice()), at),
        store,
        id: format!(
            "{}-{}",
            crate::risk::approval::now_secs(),
            std::process::id()
        ),
        rows: Vec::new(),
        sent: 0,
        exit: 0,
    };
    let mut mode = J::Null;
    if !steps.is_empty() {
        let p = Plan {
            text: plan_text(&ready, &steps, &digest),
            deletes: steps.iter().any(|s| s.write.kind == Kind::Delete),
            digest: digest.clone(),
        };
        mode = ask(&p)?.ok_or_else(|| {
            SinterError::plan("not approved; nothing was sent but the reads of the plan")
        })?;
        run.note(
            "api_apply_start",
            json!({ "digest": digest, "approval": mode, "writes": records }),
        )?;
        for (n, s) in steps.iter().enumerate() {
            if run.exit == 0 {
                run.step(n, s, &mut api);
            } else {
                run.row(
                    s,
                    "not_attempted",
                    Some("an earlier write did not end well".into()),
                );
            }
        }
        if let Err(e) = run.note("api_apply_end", json!({ "exit": run.exit })) {
            // Every write has its own record; only the last line is missing.
            run.rows
                .push(json!({ "outcome": "note", "reason": e.message }));
        }
    }
    let reads = api.requests;
    Ok(run.done(mode, digest, reads))
}

/// Everything about the writes that can be refused without contact.
fn admit(ready: &Ready, resources: &[Resource<'_>]) -> Result<()> {
    let p = &ready.profile;
    let bad = |m: String| {
        Err(SinterError::schema(format!(
            "API profile {}: {}",
            p.name, m
        )))
    };
    if p.attest_writes.as_deref() != Some(ready.catalog_sha256.as_str()) {
        return bad(format!(
            "attest_writes does not admit the writes of {}@{}: look at them with `sinter plugin describe`, and when they are as you want, write attest_writes = \"{}\"",
            ready.plugin.plugin.id, ready.plugin.plugin.version, ready.catalog_sha256
        ));
    }
    let catalog = &ready.plugin.catalog;
    for op in catalog.file.op.iter().filter(|o| o.class == "mutate") {
        if let Err(m) = kind(op) {
            return bad(m);
        }
    }
    let mut buckets = BTreeSet::new();
    for r in resources {
        let mut named = BTreeSet::new();
        for f in &r.ty.facet {
            for (state, op) in &f.ensure {
                let op = catalog.op(op).expect("checked with the plugin");
                let (k, slot) = kind(op).expect("checked above");
                named.insert(r.fields[slot].as_str());
                // A delete is only the answer to a type that wants nothing else.
                let alone = r.ty.facet.len() == 1 && f.want == "absent" && f.ensure.len() == 1;
                if (k == Kind::Delete) != (alone && state == "absent") {
                    return bad(format!(
                        "{}: {} is not allowed there: a type that deletes has one facet, it wants the literal \"absent\", and no other type deletes",
                        r.ty.name, op.id
                    ));
                }
                if k == Kind::Delete && !p.allow_delete {
                    return bad(format!(
                        "resource {} declares that a bucket is absent, and a delete needs allow_delete = true in the profile. Nothing was read and nothing was sent",
                        r.decl.id
                    ));
                }
            }
        }
        if named.len() != 1 {
            return bad(format!("{} does not name one bucket", r.ty.name));
        }
        for b in named {
            if !buckets.insert(b) {
                return bad(format!(
                    "two resources are for the bucket {}; write one",
                    b.escape_debug()
                ));
            }
        }
    }
    Ok(())
}

fn plan<'a>(
    ready: &'a Ready,
    resources: &'a [Resource<'a>],
    api: &mut Api<'_>,
) -> Result<Vec<Step<'a>>> {
    let (mut steps, mut unclear) = (Vec::new(), Vec::new());
    for r in resources {
        if let Err(m) = one(ready, r, api, &mut steps) {
            unclear.push(format!("resource {}: {}", r.decl.id, m));
        }
    }
    if unclear.is_empty() {
        return Ok(steps);
    }
    Err(SinterError::plan(format!(
        "nothing was written, because the plan is not clear: {}",
        unclear.join("; ")
    )))
}

fn one<'a>(
    ready: &'a Ready,
    r: &'a Resource<'a>,
    api: &mut Api<'_>,
    steps: &mut Vec<Step<'a>>,
) -> std::result::Result<(), String> {
    api.prechecks(r)?;
    for f in &r.ty.facet {
        let (seen, want) = (api.facet(f, r)?, wanted(f, r));
        if seen == want {
            continue;
        }
        let op = f
            .ensure
            .get(&want)
            .and_then(|o| ready.plugin.catalog.op(o))
            .ok_or(format!(
                "{}: the plugin has no operation for {}",
                f.name, want
            ))?;
        let write = render(ready, op, r)?;
        if write.kind == Kind::Delete {
            empty(ready, &write, api)?;
        }
        steps.push(Step {
            record: record(ready, r, f, op, &seen, &want, &write),
            r,
            f,
            op,
            seen,
            want,
            write,
        });
    }
    Ok(())
}

/// Everything that decides what is sent and why. No key and no signature.
fn record(
    ready: &Ready,
    r: &Resource<'_>,
    f: &ApiFacetDef,
    op: &ApiOpDef,
    seen: &str,
    want: &str,
    w: &Write,
) -> J {
    json!({
        "schema": "sinter-api-write/1",
        "sinter": env!("CARGO_PKG_VERSION"),
        "profile": ready.profile.name,
        "plugin": format!("{}@{}", ready.plugin.plugin.id, ready.plugin.plugin.version),
        "catalog_sha256": ready.catalog_sha256,
        "emulator": ready.profile.emulator.map(|e| e.to_string()),
        "bind": ready.profile.bind,
        "resource": r.decl.id,
        "type": r.decl.type_,
        "facet": f.name,
        "observed": seen,
        "desired": want,
        "operation": op.id,
        "method": w.kind.method(),
        "host": w.host,
        "path": w.path(),
        "headers": w.headers,
        "body_sha256": sha256_hex(&w.body),
    })
}

/// Whether nothing at all is in the bucket. Asked by Sinter itself, so no
/// plugin can leave it out. Anything that is not understood is "no".
fn empty(ready: &Ready, w: &Write, api: &mut Api<'_>) -> std::result::Result<(), String> {
    for (query, root, inside) in [
        (
            "max-keys=1&versions=",
            "ListVersionsResult",
            &["Version", "DeleteMarker"][..],
        ),
        (
            "list-type=2&max-keys=1",
            "ListBucketResult",
            &["Contents"][..],
        ),
        (
            "max-uploads=1&uploads=",
            "ListMultipartUploadsResult",
            &["Upload"][..],
        ),
    ] {
        let (status, body) = api.send(&Get {
            host: w.host.clone(),
            path: format!("/{}?{}", w.bucket, query),
            headers: vec![(OWNER.into(), ready.profile.bind["account"].clone())],
            service: Some("s3".into()),
            timeout: Duration::from_secs(10),
        })?;
        let why = "it could not be shown that the bucket is empty, so it is not deleted";
        if status != 200 {
            return Err(format!("{}: the API answered {}", why, status));
        }
        let doc = xml::parse(&body).map_err(|m| format!("{}: {}", why, m))?;
        if doc.name != root {
            return Err(format!("{}: the answer is not a {}", why, root));
        }
        if inside.iter().chain(&["CommonPrefixes"]).any(|n| doc.has(n)) {
            return Err("the bucket is not empty (an object, an old version, a delete marker or an unfinished upload), so it is not deleted. Sinter never empties a bucket".into());
        }
    }
    Ok(())
}

fn plan_text(ready: &Ready, steps: &[Step<'_>], digest: &str) -> String {
    let mut t = format!("== Sinter APPLY (API, AWS Emulator) ==\n{}", ready.head);
    for s in steps {
        t.push_str(&format!(
            "{} {} [{}]\n    {}: observed={} desired={}\n    sends: {} {} ({}, body sha256 {})\n",
            if s.write.kind == Kind::Delete {
                "delete"
            } else {
                "change"
            },
            s.r.decl.id,
            s.r.decl.type_,
            s.f.name,
            s.seen.escape_debug(),
            s.want.escape_debug(),
            s.write.kind.method(),
            s.write.path(),
            s.op.id,
            sha256_hex(&s.write.body),
        ));
    }
    t.push_str(&format!(
        "requests: {}\napproval digest: {}\n",
        steps.len(),
        digest
    ));
    t
}

struct Run<'a> {
    ready: &'a Ready,
    sender: Sender,
    store: &'a Store,
    id: String,
    rows: Vec<J>,
    /// Writes that were handed to the sender.
    sent: usize,
    exit: u8,
}

const FAILED: u8 = 5;
const UNKNOWN: u8 = 6;

impl Run<'_> {
    fn note(&self, event: &str, mut fields: J) -> Result<()> {
        fields["run"] = json!(self.id);
        fields["profile"] = json!(self.ready.profile.name);
        self.store.ledger(event, fields)
    }

    fn row(&mut self, s: &Step<'_>, outcome: &str, reason: Option<String>) {
        self.rows.push(json!({
            "resource": s.r.decl.id, "type": s.r.decl.type_, "facet": s.f.name,
            "operation": s.op.id, "method": s.write.kind.method(), "path": s.write.path(),
            "observed": s.seen, "desired": s.want, "outcome": outcome, "reason": reason,
        }));
    }

    fn fail(&mut self, s: &Step<'_>, why: String) {
        self.exit = FAILED;
        self.row(s, "failed", Some(why));
    }

    fn step(&mut self, n: usize, s: &Step<'_>, api: &mut Api<'_>) {
        // Directly before: is it still as in the plan?
        api.again();
        let now = api.prechecks(s.r).and_then(|()| api.facet(s.f, s.r));
        match now {
            Ok(v) if v == s.want => return self.row(s, "already", None),
            Ok(v) if v == s.seen => {}
            Ok(v) => {
                return self.fail(
                    s,
                    format!(
                        "not sent: it is {} now and was {} in the plan; plan again",
                        v.escape_debug(),
                        s.seen.escape_debug()
                    ),
                )
            }
            Err(m) => return self.fail(s, format!("not sent: the state cannot be read: {}", m)),
        }
        let w = match render(self.ready, s.op, s.r) {
            Ok(w) if record(self.ready, s.r, s.f, s.op, &s.seen, &s.want, &w) == s.record => w,
            _ => return self.fail(s, "not sent: the request is not the approved one".into()),
        };
        if w.kind == Kind::Delete {
            if let Err(m) = empty(self.ready, &w, api) {
                return self.fail(s, format!("not sent: {}", m));
            }
        }
        let Credential::Emulator(keys) = &api.credential else {
            return self.fail(s, "not sent: no key of an emulator".into());
        };
        let which = json!({ "write": n, "resource": s.r.decl.id, "operation": s.op.id });
        if let Err(e) = self.note("api_write_sending", which.clone()) {
            return self.fail(s, format!("not sent: it cannot be recorded: {}", e.message));
        }
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.sent += 1;
        let got = self
            .sender
            .send(&w, keys, &self.ready.profile.bind["region"], secs);
        let told = told(s.op, got);
        // Directly after, also when the answer was lost. Never sent again.
        api.again();
        let now = api.facet(s.f, s.r);
        let is = match &now {
            Ok(v) if *v == s.want => "as declared".to_string(),
            Ok(v) => format!("{}, not as declared", v.escape_debug()),
            Err(m) => format!("not determined ({})", m),
        };
        let (outcome, reason) = match told {
            Told::Applied if now.as_ref() == Ok(&s.want) => ("applied", None),
            Told::Applied if now.is_ok() => (
                "failed",
                Some(format!("the API said success, but the state is {}", is)),
            ),
            Told::Applied => (
                "unknown",
                Some(format!("the API said success, but the state is {}", is)),
            ),
            Told::Rejected(m) => ("failed", Some(format!("{}; the state is {}", m, is))),
            Told::Unknown(m) => (
                "unknown",
                Some(format!(
                    "{}. It was not sent again; the state is {}. Plan again before the next apply",
                    m, is
                )),
            ),
        };
        self.exit = match outcome {
            "applied" => 0,
            "failed" => FAILED,
            _ => UNKNOWN,
        };
        let mut fields = which;
        fields["outcome"] = json!(outcome);
        fields["reason"] = json!(reason);
        self.row(s, outcome, reason);
        if let Err(e) = self.note("api_write_result", fields) {
            // The write is done: say so, and write nothing more unrecorded.
            self.exit = self.exit.max(FAILED);
            self.rows.push(json!({ "outcome": "note", "reason": format!("the result could not be recorded: {}", e.message) }));
        }
    }

    fn done(self, mode: J, digest: String, reads: usize) -> Done {
        let count = |o: &str| self.rows.iter().filter(|r| r["outcome"] == o).count();
        let status = match (self.exit, self.rows.is_empty()) {
            (0, true) => "no_difference",
            (0, false) => "applied",
            (UNKNOWN, _) => "unknown",
            _ => "failed",
        };
        let mut t = format!(
            "== Sinter APPLY (API, AWS Emulator) ==\n{}",
            self.ready.head
        );
        for r in &self.rows {
            let s = |k: &str| r[k].as_str().unwrap_or_default().to_string();
            if s("outcome") == "note" {
                t.push_str(&format!("note: {}\n", s("reason")));
                continue;
            }
            t.push_str(&format!(
                "{} {} [{}] {}: {} -> {}\n",
                s("outcome"),
                s("resource"),
                s("type"),
                s("facet"),
                s("observed").escape_debug(),
                s("desired").escape_debug()
            ));
            if r["reason"].is_string() {
                t.push_str(&format!("    reason: {}\n", s("reason")));
            }
        }
        let summary = json!({
            "applied": count("applied"), "already": count("already"), "failed": count("failed"),
            "unknown": count("unknown"), "not_attempted": count("not_attempted"),
        });
        t.push_str(&format!(
            "summary: {} applied, {} already as declared, {} failed, {} unknown, {} not attempted\n",
            summary["applied"], summary["already"], summary["failed"], summary["unknown"],
            summary["not_attempted"]
        ));
        if self.rows.is_empty() {
            t.push_str("nothing to change: everything is as declared, and no write was sent\n");
        }
        let mut about = self.ready.about.clone();
        about["identity"] = json!("confirmed");
        about["requests"] = json!({ "GET": reads, "write": self.sent });
        let doc = json!({
            "mode": "apply", "status": status, "run": self.id, "summary": summary,
            "approval": { "digest": digest, "mode": mode }, "writes": self.rows, "api": about,
        });
        Done {
            exit: self.exit,
            text: t,
            doc,
        }
    }
}

/// Whether an operation of a catalog is one of the three writes.
#[cfg(test)]
pub(super) fn sends(op: &ApiOpDef) -> bool {
    kind(op).is_ok()
}
