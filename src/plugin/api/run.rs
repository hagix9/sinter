//! `validate`, `plan` and `audit` with `--api PROFILE` (ADR 0012 Stage 2a,
//! v1.25.0): read with GET, compare with the recipe, show the differences.
//!
//! Order of a run: recipe, plugin, profile and every value are checked; then
//! the credential is opened; then the identity is asked; then the resources.
//! A resource is "no difference" only when every facet was read completely.

use super::answer::{self, Scope, Seen, Values};
use super::format::{ApiFacetDef, ApiOpDef, ApiTypeDef};
use super::net::{Client, Endpoint, Get, NetError, Reply};
use super::profile::{self, Profile};
use super::value::Class;
use super::{sigv4, xml, ApiPlugin};
use crate::audit::{
    AuditDriftDetail, AuditReport, AuditResourceResult, AuditResourceStatus as Status, AuditSummary,
};
use crate::document::{parse_document, Document};
use crate::error::{Result, SinterError};
use crate::ir::ResourceDecl;
use crate::plugin::protect::Ancestors;
use crate::plugin::PluginContext;
use crate::secret_source::{resolve_reference, SecretRef, SecretSource};
use crate::value::Value;
use serde_json::{json, Value as J};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Attempts of one GET, the first included.
const ATTEMPTS: u32 = 3;
/// The longest wait a `Retry-After` can ask for.
const MAX_WAIT: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Validate,
    Plan,
    Audit,
}

/// What the command line gives.
pub struct Args<'a> {
    pub phase: Phase,
    pub recipe: &'a Path,
    pub profile: &'a str,
    /// The directory of `api.toml`.
    pub config_dir: PathBuf,
    pub plugins: PluginContext,
}

/// The result of a run that got as far as its resources.
#[derive(Debug)]
pub struct Done {
    phase: Phase,
    /// `api` of the JSON document.
    about: J,
    /// The profile, plugin and CA in one or two lines.
    head: String,
    report: AuditReport,
}

/// Check, read and compare.
pub fn run(a: &Args<'_>, secrets: &mut dyn SecretSource) -> Result<Done> {
    run_with(
        a,
        secrets,
        &Ancestors::All,
        &|ca, emulator| match emulator {
            Some(at) => Client::emulator(ca, at),
            None => Client::new(ca),
        },
        &std::thread::sleep,
    )
}

pub(super) type NewClient<'a> = &'a dyn Fn(Option<&[Vec<u8>]>, Option<Endpoint>) -> Client;

/// What a run knows before it opens the credential or contacts anything.
pub(super) struct Ready {
    pub doc: Document,
    pub plugin: ApiPlugin,
    #[cfg_attr(not(feature = "api-emulator-write"), allow(dead_code))]
    pub catalog_sha256: String,
    pub profile: Profile,
    reference: SecretRef,
    /// `api` of the JSON document.
    pub about: J,
    /// The profile, plugin and CA in one or two lines.
    pub head: String,
}

impl Ready {
    pub fn resources(&self) -> Result<Vec<Resource<'_>>> {
        self.doc
            .resources
            .iter()
            .map(|r| Resource::check(r, &self.plugin, &self.profile))
            .collect()
    }

    /// Open the credential and make the client. Nothing is contacted yet.
    pub fn connect<'a>(
        &'a self,
        secrets: &mut dyn SecretSource,
        client: NewClient<'_>,
        wait: &'a dyn Fn(Duration),
    ) -> Result<Api<'a>> {
        let opened = secrets.open(&self.reference)?.into_zeroizing();
        let credential = match self.profile.emulator {
            Some(_) => Credential::Emulator(emulator_keys(&opened)?),
            None => Credential::Bearer(token(opened)?),
        };
        Ok(Api {
            plugin: &self.plugin,
            profile: &self.profile,
            client: client(
                self.profile.ca.as_ref().map(|c| c.certs.as_slice()),
                self.profile.emulator,
            ),
            credential,
            wait,
            answers: BTreeMap::new(),
            stopped: None,
            requests: 0,
        })
    }
}

/// [`run`] with the seams of the unit tests.
pub(super) fn run_with(
    a: &Args<'_>,
    secrets: &mut dyn SecretSource,
    ancestors: &Ancestors,
    client: NewClient<'_>,
    wait: &dyn Fn(Duration),
) -> Result<Done> {
    let ready = prepare(a, ancestors)?;
    let resources = ready.resources()?;
    let mut about = ready.about.clone();
    let mut results = Vec::new();
    if a.phase != Phase::Validate {
        let mut api = ready.connect(secrets, client, wait)?;
        api.identity()?;
        results = resources.iter().map(|r| api.compare(r)).collect();
        about["identity"] = json!("confirmed");
        about["requests"] = json!({ "GET": api.requests });
    }
    Ok(Done {
        phase: a.phase,
        about,
        head: ready.head,
        report: AuditReport {
            summary: AuditSummary::from_results(&results),
            resources: results,
            commands: Vec::new(),
            facts: None,
            target_notices: Vec::new(),
            checks: Vec::new(),
        },
    })
}

/// Whether `sinter apply` can use the profile (DESIGN §77.9).
fn writes(p: &Profile) -> bool {
    cfg!(feature = "api-emulator-write") && p.emulator.is_some() && p.attest_writes.is_some()
}

/// Every check that needs neither the credential nor the network.
pub(super) fn prepare(a: &Args<'_>, ancestors: &Ancestors) -> Result<Ready> {
    let doc = parse_document(a.recipe)?;
    check_recipe(&doc)?;
    let (plugin, catalog_sha256) = a.plugins.load_api(&doc.plugins[0])?;
    let profile = profile::read(&a.config_dir, a.profile, ancestors)?;
    profile.check(&plugin, &catalog_sha256)?;
    let reference = resolve_reference(
        &a.config_dir.join(profile::FILE).display().to_string(),
        &profile.read,
        &format!("API profile {}: auth.read", profile.name),
        false,
    )?;

    let mut about = json!({
        "profile": profile.name,
        "plugin": plugin.plugin.id,
        "version": plugin.plugin.version,
        "catalog_sha256": &catalog_sha256,
        "hosts": profile.hosts,
        "bind": profile.bind,
        "ca_file": profile.ca.as_ref().map(|c| json!({"path": c.path, "sha256": c.sha256})),
        "apply": if writes(&profile) { "AWS Emulator only" } else { "not available" },
    });
    let mut head = format!(
        "API profile {}: {}@{}, hosts {}{}\n",
        profile.name,
        plugin.plugin.id,
        plugin.plugin.version,
        profile.hosts.iter().cloned().collect::<Vec<_>>().join(", "),
        profile
            .bind
            .iter()
            .map(|(k, v)| format!(", {} {}", k, v.escape_debug()))
            .collect::<String>()
    );
    if let Some(c) = &profile.ca {
        head.push_str(&format!(
            "CA file {} replaces the built-in roots (sha256 {})\n",
            c.path.escape_debug(),
            c.sha256
        ));
    }
    if let Some(e) = &profile.emulator {
        about["emulator"] = json!(e.to_string());
        head.push_str(&format!(
            "AWS Emulator at {}: this is not AWS, and AWS is never contacted\n",
            e
        ));
    }
    let ready = Ready {
        doc,
        plugin,
        catalog_sha256,
        profile,
        reference,
        about,
        head,
    };
    ready.resources()?;
    Ok(ready)
}

/// A recipe for an API has resources with literal values and nothing else.
/// Everything another run would do on a host is refused, never ignored.
fn check_recipe(d: &Document) -> Result<()> {
    let refuse = |what: &str| {
        Err(SinterError::schema(format!(
            "{}: {} cannot be used in a recipe for --api; it has version, plugins (one external API plugin) and resources with literal values",
            d.path.display(),
            what
        )))
    };
    for (used, what) in [
        (!d.vars.is_empty(), "vars"),
        (!d.includes.is_empty(), "include"),
        (!d.handlers.is_empty(), "handlers"),
        (
            !d.backup_paths.is_empty()
                || d.backup_timestamp.is_some()
                || !d.backup_recipients.is_empty(),
            "backup",
        ),
        (d.targets.is_some(), "targets"),
        (d.env.is_some(), "env"),
        (!d.probes.is_empty(), "probes"),
        (!d.checks.is_empty(), "checks"),
        (d.plugins.len() != 1, "anything but exactly one plugin"),
        (d.resources.is_empty(), "an empty list of resources"),
    ] {
        if used {
            return refuse(what);
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    for r in &d.resources {
        for (used, what) in [
            (r.when.is_some(), "when"),
            (r.loop_values.is_some(), "loop"),
            (
                !r.depends_on.is_empty() || !r.allow_skipped.is_empty(),
                "depends_on",
            ),
            (!r.notify.is_empty(), "notify"),
            (!r.accept_risk.is_empty(), "accept_risk"),
        ] {
            if used {
                return refuse(&format!("{} (resource {})", what, r.id));
            }
        }
        if !ids.insert(&r.id) {
            return refuse(&format!("the id {} twice", r.id));
        }
    }
    Ok(())
}

/// The bearer token of the age file: one line of visible ASCII.
fn token(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
    let t = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let t = t.strip_suffix(b"\r").unwrap_or(t);
    if !(16..=4096).contains(&t.len()) || !t.iter().all(u8::is_ascii_graphic) {
        return Err(SinterError::schema(
            "the credential of the API profile is not a token: one line of 16 to 4096 visible ASCII characters is needed (its text is not shown)",
        ));
    }
    Ok(Zeroizing::new(
        t.iter().map(|b| char::from(*b)).collect::<String>(),
    ))
}

pub(super) enum Credential {
    Bearer(Zeroizing<String>),
    Emulator(sigv4::Keys),
}

impl Credential {
    fn secret(&self) -> &str {
        match self {
            Credential::Bearer(t) => t,
            Credential::Emulator(k) => &k.secret,
        }
    }
}

/// The key of an AWS Emulator, in the form in which it writes its file
/// `emulator_credentials`. The emulator begins every key id with `EMULATOR`;
/// any other id could be a real one and is refused.
fn emulator_keys(bytes: &[u8]) -> Result<sigv4::Keys> {
    let read = || {
        let (mut id, mut secret) = (None, None);
        for line in std::str::from_utf8(bytes).ok()?.lines().map(str::trim) {
            if line.is_empty() || line == "[default]" {
                continue;
            }
            let (k, v) = line.split_once('=')?;
            let slot = match k.trim() {
                "aws_access_key_id" => &mut id,
                "aws_secret_access_key" => &mut secret,
                _ => return None,
            };
            let v = Zeroizing::new(v.trim().to_string());
            let ok = (16..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic());
            if !ok || slot.replace(v).is_some() {
                return None;
            }
        }
        let (id, secret) = (id?, secret?);
        let ours = id.starts_with("EMULATOR") && id.bytes().all(|b| b.is_ascii_alphanumeric());
        ours.then(|| sigv4::Keys {
            id: id.to_string(),
            secret,
        })
    };
    read().ok_or_else(|| {
        SinterError::schema(
            "the credential of the API profile is not a key of an AWS Emulator: aws_access_key_id = EMULATOR… and aws_secret_access_key = … are needed, one line each, and nothing else (its text is not shown). Never use a key of AWS here",
        )
    })
}

/// A resource whose values were checked.
pub(super) struct Resource<'a> {
    pub decl: &'a ResourceDecl,
    pub ty: &'a ApiTypeDef,
    pub fields: Values,
}

impl<'a> Resource<'a> {
    fn check(r: &'a ResourceDecl, p: &'a ApiPlugin, profile: &Profile) -> Result<Resource<'a>> {
        let bad = |m: String| SinterError::schema(format!("resource {}: {}", r.id, m));
        let ty = p
            .plugin
            .types
            .iter()
            .find(|t| t.name == r.type_)
            .ok_or_else(|| {
                bad(format!(
                    "type {} is not a type of {}@{}; a recipe for --api has no other types",
                    r.type_, p.plugin.id, p.plugin.version
                ))
            })?;
        let mut fields = Values::new();
        for (k, d) in &ty.fields {
            let class = Class::parse(&d.as_slot(), "kind").map_err(&bad)?;
            let v = match r.with.get(k) {
                Some(Value::Str(s)) if !matches!(class, Class::Int(..) | Class::Bool) => s.clone(),
                Some(Value::Int(n)) if matches!(class, Class::Int(..)) => n.to_string(),
                Some(Value::Bool(b)) if matches!(class, Class::Bool) => b.to_string(),
                Some(_) => String::new(),
                None => return Err(bad(format!("with.{} is missing ({})", k, class.shown()))),
            };
            if v.contains("{{") || !class.accepts(&v) {
                return Err(bad(format!(
                    "with.{} is not a literal {}",
                    k,
                    class.shown()
                )));
            }
            fields.insert(k.clone(), v);
        }
        if let Some(k) = r.with.keys().find(|k| !ty.fields.contains_key(*k)) {
            return Err(bad(format!("with.{} is not a field of {}", k, ty.name)));
        }
        for d in &ty.deny {
            let same = |(k, v): (&String, &toml::Value)| {
                let v = match v {
                    toml::Value::String(s) => s.clone(),
                    v => v.to_string(),
                };
                fields.get(k) == Some(&v)
            };
            if d.iter().all(same) {
                return Err(bad(format!(
                    "the plugin does not allow this combination of {}",
                    d.keys().cloned().collect::<Vec<_>>().join(", ")
                )));
            }
        }
        for (field, bind) in &ty.within {
            let (name, zone) = (&fields[field], &profile.bind[bind]);
            if name != zone && !name.ends_with(&format!(".{}", zone)) {
                return Err(bad(format!(
                    "with.{} is not {} or below it, so it does not belong to this API profile",
                    field, zone
                )));
            }
        }
        Ok(Resource {
            decl: r,
            ty,
            fields,
        })
    }
}

/// The open connection to one API during a run.
pub(super) struct Api<'a> {
    plugin: &'a ApiPlugin,
    profile: &'a Profile,
    client: Client,
    pub credential: Credential,
    wait: &'a dyn Fn(Duration),
    /// One request per run and address (with its headers): several facets
    /// share an answer.
    answers: BTreeMap<String, std::result::Result<(u16, Vec<u8>), String>>,
    /// Why nothing more is asked.
    stopped: Option<String>,
    pub requests: usize,
}

impl<'a> Api<'a> {
    /// Whom the token acts as. Without a clear answer nothing else is asked.
    pub fn identity(&mut self) -> Result<()> {
        let (plugin, profile): (&'a ApiPlugin, &'a Profile) = (self.plugin, self.profile);
        if profile.emulator.is_some() {
            return self.account().map_err(|why| {
                SinterError::connect(format!(
                    "API profile {}: the account could not be confirmed (sts:GetCallerIdentity): {}. No resource was read",
                    profile.name, why
                ))
            });
        }
        let none = Values::new();
        for i in &plugin.catalog.file.api.identity {
            let op = plugin.catalog.op(&i.op).expect("checked with the plugin");
            let scope = Scope {
                binds: &profile.bind,
                fields: &none,
            };
            let got = scope.fill(&i.equals).and_then(|want| {
                let (status, body) = self.ask(op, &none)?;
                answer::judge(op, &scope, status, &body)?;
                if answer::identity_text(&body, &i.pointer)? != want {
                    return Err(format!("{} is not the expected value", i.pointer));
                }
                Ok(())
            });
            if let Err(why) = got {
                return Err(SinterError::connect(format!(
                    "API profile {}: the identity could not be confirmed ({}): {}. No resource was read",
                    profile.name, op.id, why
                )));
            }
        }
        Ok(())
    }

    /// The account of an AWS key, asked with the GET form of the STS call.
    fn account(&mut self) -> std::result::Result<(), String> {
        let bind = &self.profile.bind;
        let (status, body) = self.send(&Get {
            host: format!("sts.{}.amazonaws.com", bind["region"]),
            path: "/?Action=GetCallerIdentity&Version=2011-06-15".into(),
            headers: Vec::new(),
            service: Some("sts".into()),
            timeout: Duration::from_secs(10),
        })?;
        if status != 200 {
            return Err(format!("the API answered {}", status));
        }
        let path = "GetCallerIdentityResponse/GetCallerIdentityResult/Account";
        if xml::parse(&body)?.text_at(path)? != Some(bind["account"].as_str()) {
            return Err("the account is not the one of the profile".into());
        }
        Ok(())
    }

    /// One answer: status and body. The texts of the error are Sinter's own.
    fn ask(
        &mut self,
        op: &ApiOpDef,
        fields: &Values,
    ) -> std::result::Result<(u16, Vec<u8>), String> {
        let scope = Scope {
            binds: &self.profile.bind,
            fields,
        };
        let get = answer::render(&self.plugin.catalog, op, &scope)?;
        if !self.profile.hosts.contains(&get.host) {
            return Err("the host is not in the API profile".into());
        }
        let key = format!("{}{} {:?}", get.host, get.path, get.headers);
        if let Some(a) = self.answers.get(&key) {
            return a.clone();
        }
        if let Some(why) = &self.stopped {
            return Err(format!("not asked, because {}", why));
        }
        let a = self.send(&get);
        self.answers.insert(key, a.clone());
        a
    }

    pub fn send(&mut self, get: &Get) -> std::result::Result<(u16, Vec<u8>), String> {
        let mut attempt = 1;
        loop {
            self.requests += 1;
            let got = match &self.credential {
                Credential::Bearer(t) => self.client.get(get, t),
                Credential::Emulator(k) => {
                    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
                    let secs = now.map_or(0, |d| d.as_secs());
                    self.client
                        .get_signed(get, k, &self.profile.bind["region"], secs)
                }
            };
            let (why, asked) = match got {
                Ok(r) if matches!(r.status, 429 | 502 | 503 | 504) => {
                    (format!("the API answered {}", r.status), r.retry_after)
                }
                Ok(r) => return self.without_token(r),
                Err(NetError::Connect(m)) => (m, None),
                Err(e) => {
                    // Another request would meet the same wall.
                    if matches!(e, NetError::Refused(_) | NetError::Tls(_)) {
                        self.stopped = Some(e.text().to_string());
                    }
                    return Err(e.text().to_string());
                }
            };
            let secs = match asked.as_deref().map(|t| t.trim().parse::<u64>()) {
                None => Some(1 << (attempt - 1)),
                Some(Ok(n)) if n <= MAX_WAIT => Some(n),
                Some(_) => None,
            };
            let Some(secs) = secs.filter(|_| attempt < ATTEMPTS) else {
                let more = match secs {
                    None => ", and asks for a longer wait than Sinter makes",
                    Some(_) => "",
                };
                let why = format!("{} ({} of {} attempts{})", why, attempt, ATTEMPTS, more);
                self.stopped = Some(why.clone());
                return Err(why);
            };
            (self.wait)(Duration::from_secs(secs));
            attempt += 1;
        }
    }

    /// An answer that repeats the credential is dropped as a whole.
    pub fn without_token(&self, r: Reply) -> std::result::Result<(u16, Vec<u8>), String> {
        let mut encoded = Zeroizing::new(String::new());
        for b in self.credential.secret().bytes() {
            if b.is_ascii_alphanumeric() {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
        let has = |needle: &str| {
            r.body
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
        };
        if has(self.credential.secret()) || has(&encoded) {
            return Err("the answer repeats the credential, so it was dropped".into());
        }
        Ok((r.status, r.body))
    }

    fn compare(&mut self, r: &Resource<'_>) -> AuditResourceResult {
        let mut out = AuditResourceResult {
            id: r.decl.id.clone(),
            type_: r.decl.type_.clone(),
            origin: r.decl.origin.clone(),
            status: Status::Compliant,
            sensitive: r.decl.sensitive,
            details: Vec::new(),
            reason: None,
            loop_index: None,
            name: None,
            seen: None,
            want: None,
        };
        let mut seen = Vec::new();
        if let Err(why) = self.prechecks(r) {
            return undetermined(out, &why);
        }
        for f in &r.ty.facet {
            let got = match self.facet(f, r) {
                Ok(s) => s,
                Err(m) => return undetermined(out, &m),
            };
            let want = wanted(f, r);
            if got != want {
                out.status = Status::Drift;
                let hide = |v: String| {
                    if r.decl.sensitive {
                        "[redacted]".into()
                    } else {
                        v.escape_debug().to_string()
                    }
                };
                out.details.push(AuditDriftDetail {
                    dimension: f.name.clone(),
                    observed: hide(got.clone()),
                    desired: hide(want),
                });
            }
            seen.push(format!("{}={}", f.name, got.escape_debug()));
        }
        if !r.decl.sensitive {
            out.seen = Some(seen.join(", "));
        }
        out
    }

    pub fn prechecks(&mut self, r: &Resource<'_>) -> std::result::Result<(), String> {
        for c in &r.ty.precheck {
            match self.observe(&c.op, r)? {
                Seen::State(s) if s == c.expect => {}
                _ => {
                    return Err(format!(
                        "the condition {} = {} does not hold",
                        c.op, c.expect
                    ))
                }
            }
        }
        Ok(())
    }

    /// What a facet is now.
    pub fn facet(
        &mut self,
        f: &ApiFacetDef,
        r: &Resource<'_>,
    ) -> std::result::Result<String, String> {
        match self.observe(&f.observe, r) {
            Ok(Seen::State(s) | Seen::Value(s)) => Ok(s),
            Err(m) => Err(format!("{}: {}", f.name, m)),
        }
    }

    /// Forget every answer: the next read asks again. Also after a read that
    /// stopped the run, so that the state after a write can be told.
    #[cfg(feature = "api-emulator-write")]
    pub fn again(&mut self) {
        self.answers.clear();
        self.stopped = None;
    }

    fn observe(&mut self, op: &str, r: &Resource<'_>) -> std::result::Result<Seen, String> {
        let plugin = self.plugin;
        let op = plugin.catalog.op(op).expect("checked with the plugin");
        let (status, body) = self.ask(op, &r.fields)?;
        let scope = Scope {
            binds: &self.profile.bind,
            fields: &r.fields,
        };
        answer::judge(op, &scope, status, &body)
    }
}

/// The value a facet wants: a field of the resource, or a literal state.
pub(super) fn wanted(f: &ApiFacetDef, r: &Resource<'_>) -> String {
    match f.want.strip_prefix("field:") {
        Some(n) => r.fields[n].clone(),
        None => f.want.clone(),
    }
}

fn undetermined(mut out: AuditResourceResult, why: &str) -> AuditResourceResult {
    out.status = Status::Error;
    out.details.clear();
    out.reason = Some(format!("not determined: {}", why));
    out
}

impl Done {
    /// `validate` 0; `audit` as every audit (6 before 7); `plan` 4 when a
    /// resource is not determined, else 0.
    pub fn exit_code(&self) -> u8 {
        match self.phase {
            Phase::Validate => 0,
            Phase::Audit => self.report.exit_code(),
            Phase::Plan if self.report.summary.errors > 0 => {
                crate::error::ErrorKind::Plan.exit_code() as u8
            }
            Phase::Plan => 0,
        }
    }

    /// The audit document (with `api`), or the plan or validate document.
    pub fn json(&self) -> J {
        let s = &self.report.summary;
        let mut doc = match self.phase {
            Phase::Audit => crate::output::audit_report_json(&self.report),
            Phase::Validate => json!({ "mode": "validate", "status": "valid" }),
            Phase::Plan => {
                let resources: Vec<J> = self
                    .report
                    .resources
                    .iter()
                    .map(|r| {
                        json!({
                            "id": r.id, "type": r.type_, "origin": r.origin,
                            "action": plan_word(r.status), "sensitive": r.sensitive,
                            "reason": r.reason,
                            "details": r.details.iter().map(|d| json!({
                                "dimension": d.dimension, "observed": d.observed, "desired": d.desired,
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                json!({
                    "mode": "plan",
                    "status": self.status(),
                    "summary": {
                        "total": s.total, "no_difference": s.compliant,
                        "different": s.drifted, "not_determined": s.errors,
                    },
                    "resources": resources,
                })
            }
        };
        doc["api"] = self.about.clone();
        doc
    }

    fn status(&self) -> &'static str {
        let s = &self.report.summary;
        match (s.errors, s.drifted) {
            (0, 0) => "no_difference",
            (0, _) => "different",
            _ => "not_determined",
        }
    }

    /// `level` 1 and more also show what was read where nothing differs.
    pub fn text(&self, level: u8) -> String {
        let title = match self.phase {
            Phase::Validate => "VALIDATE",
            Phase::Plan => "PLAN",
            Phase::Audit => "AUDIT",
        };
        let mut t = format!("== Sinter {} (API, read only) ==\n{}", title, self.head);
        if self.phase == Phase::Validate {
            t.push_str(
                "valid: recipe, plugin and profile fit together. Nothing was contacted and the credential was not opened\n",
            );
            return t;
        }
        for r in &self.report.resources {
            let word = match self.phase {
                Phase::Plan => plan_word(r.status),
                _ => r.status.label(),
            };
            t.push_str(&format!("{} {} [{}]\n", word, r.id, r.type_));
            if r.sensitive && r.status == Status::Drift {
                t.push_str("    details: redacted\n");
            } else {
                for d in &r.details {
                    t.push_str(&format!(
                        "    {}: observed={} desired={}\n",
                        d.dimension, d.observed, d.desired
                    ));
                }
            }
            if let Some(why) = &r.reason {
                t.push_str(&format!("    reason: {}\n", why));
            }
            if let (true, Status::Compliant, Some(seen)) = (level > 0, r.status, &r.seen) {
                t.push_str(&format!("    observed: {}\n", seen));
            }
        }
        let s = &self.report.summary;
        t.push_str(&format!(
            "summary: {} total, {} without difference, {} different, {} not determined\n",
            s.total, s.compliant, s.drifted, s.errors
        ));
        t.push_str(if self.about["apply"] == "not available" {
            "note: only GET requests were sent. This Sinter cannot apply an API plugin\n"
        } else {
            "note: only GET requests were sent. sinter apply can write to this AWS Emulator\n"
        });
        t
    }
}

fn plan_word(s: Status) -> &'static str {
    match s {
        Status::Compliant => "no_difference",
        Status::Drift => "different",
        _ => "not_determined",
    }
}
