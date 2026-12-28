//! Plan, apply and audit of `selinux_fcontext` and `selinux_port`.
//!
//! The state of SELinux is told first, as for `selinux_boolean`; then the
//! local rules and the rules of the policy are read, and only then is it
//! decided whether `semanage` may be called: it would cover a rule of the
//! policy without a word. Nothing here changes the SELinux mode, a rule of
//! the policy, or a label outside the fixed part of a declared target. An
//! exit code never decides success: everything is read again.

use crate::engine::{Engine, Mode};
use crate::error::{ErrorKind, Result, SinterError};
use crate::executor::{Completion, Output};
use crate::expressions::EvalVal;
use crate::model::FrozenResource;
use crate::osbase::{before_any_change, reobservation_failed, stderr_excerpt};
use crate::plugin::publish::SelinuxMode;
use crate::resources::{changed_result_sensitive, unchanged_result};
use crate::result::{Change, Diff, DiffBody, Execution, ResourceResult, Verification};
use crate::selinux_boolean::STORE_ROOT;
use crate::selinux_rules::{
    default_port_type, substitution, would_relabel, FcontextSpec, PortSpec, CHANGE_TIMEOUT_SECS,
    DOT_HINT, RELABEL_TIMEOUT_SECS, RESTORECON, SEMANAGE, SSH_PORT_TYPE,
};
use crate::targetfs::ObjKind;
use crate::timer_engine::plain_values;

const FC: &str = "selinux_fcontext";
const PT: &str = "selinux_port";
const NO_RULE: &str = "no local rule";

/// The change of the local rule that makes it as declared.
type Action = Option<&'static str>;

/// One drift of an audit: dimension, observed, desired.
pub(crate) type RuleDrift = (String, String, String);

/// What was observed of one resource, and what follows from it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The local rule, in words.
    rule: String,
    /// The local rule as declared, in words.
    want: String,
    action: Action,
    /// Files `restorecon` would relabel (`None`: not asked for, or the path
    /// does not exist), and the first of them.
    files: Option<(usize, Option<String>)>,
    notes: Vec<String>,
}

impl Seen {
    fn relabels(&self) -> bool {
        self.files.as_ref().is_some_and(|f| f.0 > 0)
    }

    fn met(&self) -> bool {
        self.action.is_none() && !self.relabels()
    }

    fn files_text(&self) -> String {
        match &self.files {
            Some((0, _)) | None => "as the policy says".to_string(),
            Some((n, first)) => format!(
                "{} to relabel (first: {})",
                n,
                crate::diff::sanitize_line(first.as_deref().unwrap_or("?"))
            ),
        }
    }

    fn describe(&self) -> String {
        if self.files.is_some() {
            format!("{}, files: {}", self.rule, self.files_text())
        } else {
            self.rule.clone()
        }
    }

    fn desired(&self) -> String {
        if self.files.is_some() {
            format!("{}, files: as the policy says", self.want)
        } else {
            self.want.clone()
        }
    }
}

/// A declaration of one of the two types.
enum Spec {
    Fcontext(FcontextSpec),
    Port(PortSpec),
}

impl Spec {
    fn type_(&self) -> &'static str {
        match self {
            Spec::Fcontext(_) => FC,
            Spec::Port(_) => PT,
        }
    }

    fn args(&self, action: &str) -> Vec<String> {
        match self {
            Spec::Fcontext(s) => s.args(action),
            Spec::Port(s) => s.args(action),
        }
    }
}

/// Standard output of a read that ended with 0 (or, with `one`, 1).
fn read_ok(what: &str, out: &Output, one: bool) -> Result<String> {
    match &out.completion {
        Completion::Exited(0) => {}
        Completion::Exited(1) if one => {}
        Completion::Exited(code) => {
            let detail = stderr_excerpt(&out.stderr);
            return Err(SinterError::apply(format!(
                "{} could not be observed: exit code {}{}",
                what,
                code,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", detail)
                }
            )));
        }
        Completion::Signaled(s) => {
            return Err(SinterError::apply(format!(
                "{} could not be observed: terminated by signal {}",
                what, s
            )))
        }
        Completion::Indeterminate { .. } => {
            return Err(SinterError::indeterminate(format!(
                "{} could not be observed: the command did not complete",
                what
            )))
        }
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

impl Engine {
    /// A tool of these types; a missing one is named with its package.
    fn selinux_tool(
        &mut self,
        res: &FrozenResource,
        tool: &str,
        type_: &str,
        audit: bool,
    ) -> Result<()> {
        self.osbase_tool(res, tool, type_, audit).map_err(|mut e| {
            e.message = format!(
                "{}; it is in the package {}",
                e.message,
                if tool == SEMANAGE {
                    "policycoreutils-python-utils"
                } else {
                    "policycoreutils"
                }
            );
            e
        })
    }

    /// A file of the policy as text (`None`: absent).
    fn selinux_text(
        &mut self,
        res: &FrozenResource,
        path: &str,
        audit: bool,
    ) -> Result<Option<String>> {
        Ok(self
            .sebool_read(res, path, audit)?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// All rules of a file of the policy. One that is missing or not read in
    /// full is an error: what a local rule would cover is then unknown.
    fn selinux_policy_file(&mut self, res: &FrozenResource, path: &str) -> Result<String> {
        let what = format!("{}: {}: the policy's file contexts", res.id, path);
        // Every rule holds a `/`.
        let out = self.fs.selinux_policy_lines("/", &[path.to_string()])?;
        if out.stdout_truncated {
            return Err(SinterError::apply(format!(
                "{what} could not be observed: the output was cut off"
            )));
        }
        read_ok(&what, &out, false)
    }

    /// Refuse a rule that covers rules of the policy for something in its
    /// target, or the `.ssh` directory of an account.
    fn fcontext_cover(
        &mut self,
        res: &FrozenResource,
        spec: &FcontextSpec,
        main: &str,
        homes: &str,
        notes: &mut Vec<String>,
    ) -> Result<()> {
        let refuse = |why: String| {
            Err(SinterError::apply(format!(
                "{}: a local rule goes before every rule of the policy with a wildcard, also the more specific ones. {why}. Declare a more specific target; a local rule that is already there is removed with state: absent",
                res.id
            )))
        };
        let bad = |w: String| SinterError::apply(format!("{}: the policy: {}", res.id, w));
        let a = spec.cover(main, false).map_err(bad)?;
        let h = spec.cover(homes, true).map_err(bad)?;
        let n = a.covered.0 + h.covered.0;
        if let Some(first) = a.covered.1.or(h.covered.1) {
            return refuse(format!(
                "This one would cover {n} rule(s) of the policy with another type, for example {first}"
            ));
        }
        let n = a.by_dot.0 + h.by_dot.0;
        if let Some(first) = a.by_dot.1.or(h.by_dot.1) {
            return refuse(format!(
                "{DOT_HINT}. As it is, this one would cover {n} rule(s) of the policy with another type, for example {first}"
            ));
        }
        for u in crate::accounts::local_users(&mut self.fs, res.sensitive)? {
            if spec.reaches_ssh_of(&u.home) {
                let ssh = format!("{}/.ssh", u.home.trim_end_matches('/'));
                if crate::accounts::login_shell(&u.shell)
                    || self.observe_stat(res, &ssh)?.kind != ObjKind::Absent
                {
                    return refuse(format!(
                        "This one would decide about {ssh}, and the account {} could no longer log in with a key",
                        u.name
                    ));
                }
            }
        }
        if let (n, Some(first)) = a.gives_way {
            notes.push(format!(
                "below this target the local rule also goes before {n} rule(s) of the policy for names at any place, for example {first}"
            ));
        }
        Ok(())
    }

    fn fcontext_observe(
        &mut self,
        res: &FrozenResource,
        spec: &FcontextSpec,
        policy: &str,
        audit: bool,
    ) -> Result<Seen> {
        let bad = |path: &str, why: String| {
            SinterError::apply(format!(
                "{}: {} is not in the accepted form: {}",
                res.id, path, why
            ))
        };
        let contexts = format!("/etc/selinux/{}/contexts/files", policy);
        let fixed = spec.fixed();
        for f in ["file_contexts.subs_dist", "file_contexts.subs"] {
            let path = format!("{}/{}", contexts, f);
            let text = self.selinux_text(res, &path, audit)?.unwrap_or_default();
            if let Some((from, to)) = substitution(&text, &fixed).map_err(|w| bad(&path, w))? {
                return Err(SinterError::apply(format!(
                    "{}: the policy treats {} as {} (an equivalence), so a rule for this target would never apply; write the target below {} instead",
                    res.id, from, to, to
                )));
            }
        }
        let path = format!("{}/{}/active/file_contexts.local", STORE_ROOT, policy);
        let text = self.selinux_text(res, &path, audit)?.unwrap_or_default();
        let local = spec.rule_in(&text).map_err(|w| bad(&path, w))?;
        let paths = ["file_contexts", "file_contexts.homedirs"].map(|f| format!("{contexts}/{f}"));
        let (main, homes) = if spec.present {
            (
                self.selinux_policy_file(res, &paths[0])?,
                self.selinux_policy_file(res, &paths[1])?,
            )
        } else {
            Default::default()
        };
        // The rules for home directories are read after the others.
        let policy = match spec.rule_in(&homes).map_err(|w| bad(&paths[1], w))? {
            Some(t) => Some(t),
            None => spec.rule_in(&main).map_err(|w| bad(&paths[0], w))?,
        };
        let mut notes = Vec::new();
        let action = match (&local, spec.present) {
            (Some(_), false) => Some("-d"),
            (None, false) => None,
            (Some(t), true) => (Some(t) != spec.setype.as_ref()).then_some("-m"),
            (None, true) => match policy {
                Some(t) if Some(&t) == spec.setype.as_ref() => {
                    notes.push(
                        "the policy itself has this rule; no local rule is needed".to_string(),
                    );
                    None
                }
                Some(t) => {
                    return Err(SinterError::apply(format!(
                        "{}: the policy itself has a rule for exactly this target and file type, with the type {}; Sinter does not cover a rule of the policy. Declare a more specific target",
                        res.id, t
                    )))
                }
                None => Some("-a"),
            },
        };
        // A local rule goes before the rules of the policy, also before the
        // more specific ones: checked whether it is there or is to be set.
        if spec.present && (local.is_some() || action.is_some()) {
            self.fcontext_cover(res, spec, &main, &homes, &mut notes)?;
        }
        let files = if spec.relabel {
            self.selinux_tool(res, RESTORECON, FC, audit)?;
            match self.observe_stat(res, &fixed)?.kind {
                ObjKind::Absent => {
                    notes.push(format!(
                        "{} does not exist, so there is nothing to relabel; declare the directory before this resource (depends_on)",
                        fixed
                    ));
                    None
                }
                ObjKind::Symlink => {
                    return Err(SinterError::apply(format!(
                        "{}: {} is a symlink; relabel does not follow it. Declare the target below the real path",
                        res.id, fixed
                    )))
                }
                _ => {
                    let out = self.fs.restorecon_dry_run(&fixed)?;
                    let what = format!("{}: the labels at and below {}", res.id, fixed);
                    Some(would_relabel(&read_ok(&what, &out, false)?))
                }
            }
        } else {
            None
        };
        let rule = |t: Option<&String>| match t {
            Some(t) => format!("local rule: {} for {}", t, spec.file_type()),
            None => NO_RULE.to_string(),
        };
        Ok(Seen {
            rule: rule(local.as_ref()),
            want: match action {
                None => rule(local.as_ref()),
                Some(_) => rule(spec.setype.as_ref()),
            },
            action,
            files,
            notes,
        })
    }

    fn port_observe(
        &mut self,
        res: &FrozenResource,
        spec: &PortSpec,
        policy: &str,
        audit: bool,
    ) -> Result<Seen> {
        let path = format!("{}/{}/active/ports.local", STORE_ROOT, policy);
        let text = self.selinux_text(res, &path, audit)?.unwrap_or_default();
        let rules = spec.local_rules(&text).map_err(|why| {
            SinterError::apply(format!(
                "{}: {} is not in the accepted form: {}",
                res.id, path, why
            ))
        })?;
        if let Some(r) = rules
            .iter()
            .find(|r| r.ports != spec.ports && r.ports.overlaps(spec.ports))
        {
            return Err(SinterError::apply(format!(
                "{}: the local rule {} {} ({}) overlaps {} but is not the same; declare that range, or remove its rule first",
                res.id, spec.protocol, r.ports.text(), r.setype, spec.ports.text()
            )));
        }
        let local = rules
            .into_iter()
            .find(|r| r.ports == spec.ports)
            .map(|r| r.setype);
        let mut notes = Vec::new();
        let action = match (&local, spec.present) {
            (Some(_), false) => Some("-d"),
            (None, false) => None,
            (Some(t), true) => (Some(t) != spec.setype.as_ref()).then_some("-m"),
            (None, true) => {
                self.selinux_tool(res, SEMANAGE, PT, audit)?;
                let out = self.fs.semanage_ports()?;
                let what = format!("{}: the ports of the policy (semanage port -l -n)", res.id);
                let text = read_ok(&what, &out, false)?;
                if out.stdout_truncated {
                    return Err(SinterError::apply(format!(
                        "{} could not be observed: the output was cut off",
                        what
                    )));
                }
                let listed = spec.listed_rules(&text).map_err(|why| {
                    SinterError::apply(format!("{}: not in the accepted form: {}", what, why))
                })?;
                let mut own = listed
                    .iter()
                    .filter(|r| r.ports.overlaps(spec.ports) && !default_port_type(&r.setype));
                if let Some(r) = own
                    .clone()
                    .find(|r| Some(&r.setype) != spec.setype.as_ref())
                {
                    return Err(SinterError::apply(format!(
                        "{}: the policy itself gives {} {} to {}; Sinter does not cover a rule of the policy, because the services that use {} would lose the port. Use another port",
                        res.id, spec.protocol, r.ports.text(), r.setype, r.setype
                    )));
                }
                if own.any(|r| r.ports.covers(spec.ports)) {
                    notes.push(
                        "the policy itself has this rule; no local rule is needed".to_string(),
                    );
                    None
                } else {
                    Some("-a")
                }
            }
        };
        // sshd could not bind its port at its next start.
        if action.is_some()
            && local.as_deref() == Some(SSH_PORT_TYPE)
            && self.opts.target.ssh.is_some()
        {
            return Err(SinterError::apply(format!(
                "{}: the local rule {} {} is of the type {}: over SSH Sinter neither removes nor changes it, because sshd could not listen on that port after its next start. Do it in a run on the host itself",
                res.id, spec.protocol, spec.ports.text(), SSH_PORT_TYPE
            )));
        }
        let rule = |t: Option<&String>| match t {
            Some(t) => format!("local rule: {}", t),
            None => NO_RULE.to_string(),
        };
        Ok(Seen {
            rule: rule(local.as_ref()),
            want: match action {
                None => rule(local.as_ref()),
                Some(_) => rule(spec.setype.as_ref()),
            },
            action,
            files: None,
            notes,
        })
    }

    fn selinux_rule_observe(
        &mut self,
        res: &FrozenResource,
        spec: &Spec,
        audit: bool,
    ) -> Result<Seen> {
        let mode = self.selinux_precheck(res, spec.type_(), "a rule of the SELinux policy")?;
        if !self.fs.runs_as_root() {
            return Err(SinterError::apply(format!(
                "{}: {} needs root, also to read: connect as root or use --sudo (only root can read the policy store)",
                res.id,
                spec.type_()
            )));
        }
        let what = format!(
            "{}: the local rules of the SELinux policy could not be observed",
            res.id
        );
        let policy = self.selinux_policy_type(res, &what, audit)?;
        let mut seen = match spec {
            Spec::Fcontext(s) => self.fcontext_observe(res, s, &policy, audit)?,
            Spec::Port(s) => self.port_observe(res, s, &policy, audit)?,
        };
        if mode == SelinuxMode::Permissive {
            seen.notes.push(
                "SELinux is permissive on this host: rules are set but not enforced now"
                    .to_string(),
            );
        }
        Ok(seen)
    }

    fn selinux_rule_spec(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        sensitive: bool,
    ) -> Result<Spec> {
        let vals = plain_values(&self.eval_with(res, item)?)?;
        Ok(if res.type_ == PT {
            Spec::Port(PortSpec::from_values(&vals, &res.id, sensitive)?)
        } else {
            Spec::Fcontext(FcontextSpec::from_values(&vals, &res.id, sensitive)?)
        })
    }

    /// Audit: observe and compare, nothing else. Drift as (dimension,
    /// observed, desired): `rule` and `labels`; and the notes.
    pub(crate) fn selinux_rule_audit(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        sensitive: bool,
    ) -> Result<(Vec<RuleDrift>, Vec<String>)> {
        let spec = self.selinux_rule_spec(res, item, sensitive)?;
        let seen = self.selinux_rule_observe(res, &spec, true)?;
        let mut drift = Vec::new();
        if seen.action.is_some() {
            drift.push(("rule".to_string(), seen.rule.clone(), seen.want.clone()));
        }
        if seen.relabels() {
            drift.push((
                "labels".to_string(),
                seen.files_text(),
                "as the policy says".to_string(),
            ));
        }
        Ok((drift, seen.notes))
    }

    /// `selinux_fcontext` and `selinux_port`.
    pub(crate) fn run_selinux_rule(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let sensitive = res.sensitive || res.derived_sensitive;
        let spec = self.selinux_rule_spec(res, item, sensitive)?;
        // A sensitive resource names neither the rule nor what was read.
        let hide = |mut e: SinterError| -> SinterError {
            if sensitive && e.kind != ErrorKind::Unknown {
                e.message = format!(
                    "{}: the SELinux rule could not be handled (details withheld for a sensitive resource)",
                    res.id
                );
            }
            e
        };
        let before = self
            .selinux_rule_observe(res, &spec, false)
            .map_err(before_any_change)
            .map_err(hide)?;
        if before.met() {
            let mut r = unchanged_result(res, "SELinux rule already as declared");
            if !sensitive {
                r.notes.extend(before.notes);
            }
            return Ok(r);
        }
        if before.action.is_some() {
            self.selinux_tool(res, SEMANAGE, spec.type_(), false)
                .map_err(hide)?;
        }

        let mut r = changed_result_sensitive(res, sensitive);
        r.diff = Some(Diff {
            body: if sensitive {
                DiffBody::Redacted
            } else {
                DiffBody::Summary {
                    current: before.describe(),
                    desired: before.desired(),
                }
            },
        });
        if !sensitive {
            r.notes.extend(before.notes.iter().cloned());
        }
        if before.action.is_some() {
            r.notes.push(
                "semanage writes a local rule to the policy store and reloads the policy, which can take a minute; rules of the policy itself are not touched"
                    .to_string(),
            );
            if before.files.is_some() {
                r.notes.push(
                    "the files are compared again after the rule is set; every file at and below the fixed part of the target gets the type the whole policy gives it"
                        .to_string(),
                );
            }
        }
        if self.opts.mode == Mode::Plan {
            return Ok(r);
        }

        let subject = if sensitive {
            "the SELinux rule".to_string()
        } else {
            match &spec {
                Spec::Fcontext(s) => format!("the file context rule for {}", s.target),
                Spec::Port(s) => format!("the rule for {} port {}", s.protocol, s.ports.text()),
            }
        };
        let mut after = before.clone();
        if let Some(action) = before.action {
            if !self.osbase_exec(
                res,
                &mut r,
                SEMANAGE,
                spec.args(action),
                CHANGE_TIMEOUT_SECS,
                sensitive,
                "semanage",
                &subject,
                false,
            )? {
                return Ok(r);
            }
            after = match self.selinux_rule_observe(res, &spec, false) {
                Ok(s) => s,
                Err(e) => {
                    reobservation_failed(&mut r, &e, "semanage", &subject, sensitive);
                    return Ok(r);
                }
            };
        }
        // The rule holds now; the files follow.
        let relabelled = after.action.is_none() && after.relabels();
        if let (true, Spec::Fcontext(s)) = (relabelled, &spec) {
            let changed_before = before.action.is_some();
            let labels = if sensitive {
                "the labels".to_string()
            } else {
                format!("the labels at and below {}", s.fixed())
            };
            let args = ["-R", "-x", "-v", "--", &s.fixed()]
                .map(str::to_string)
                .to_vec();
            if !self.osbase_exec(
                res,
                &mut r,
                RESTORECON,
                args,
                RELABEL_TIMEOUT_SECS,
                sensitive,
                "restorecon",
                &labels,
                changed_before,
            )? {
                if changed_before {
                    r.change = Change::Changed;
                    r.reason = Some(format!(
                        "the rule is set, but {}; run apply again to finish",
                        r.reason.take().unwrap_or_default()
                    ));
                }
                return Ok(r);
            }
            after = match self.selinux_rule_observe(res, &spec, false) {
                Ok(s) => s,
                Err(e) => {
                    reobservation_failed(&mut r, &e, "restorecon", &labels, sensitive);
                    if changed_before {
                        r.change = Change::Changed;
                    }
                    return Ok(r);
                }
            };
        }
        if after.met() {
            r.change = Change::Changed;
            r.verification = Verification::Verified;
            return Ok(r);
        }
        r.execution = Execution::Failed;
        r.change = if after == before {
            Change::Possible
        } else {
            Change::Changed
        };
        r.verification = Verification::Failed;
        r.reason = Some(if sensitive {
            "the commands reported success but the rule or the labels are not as declared"
                .to_string()
        } else {
            format!(
                "the commands reported success but {} is not as declared: {} (declared: {})",
                subject,
                after.describe(),
                after.desired()
            )
        });
        Ok(r)
    }
}
