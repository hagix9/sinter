//! Plan, apply and audit of `selinux_boolean`.
//!
//! Precheck: `getenforce` must exist and report `Enforcing` or
//! `Permissive`; a host without SELinux, or with SELinux disabled, is an
//! error with its reason (never "already as declared"). Observation is
//! read-only: `getsebool -a` for the running value (an unknown boolean is
//! an error) and, with `persist`, `/etc/selinux/config`,
//! `/etc/selinux/semanage.conf` and the policy store's `booleans.local`
//! for the local customization. The change is `setsebool [-P] NAME on|off`;
//! its exit code never decides success: both values are observed again and
//! must be the declared ones. Nothing here relabels files, loads a module
//! or changes the SELinux mode.

use crate::engine::{Engine, Mode};
use crate::error::{ErrorKind, Result, SinterError};
use crate::executor::Completion;
use crate::expressions::EvalVal;
use crate::model::FrozenResource;
use crate::osbase::{before_any_change, reobservation_failed, stderr_excerpt};
use crate::plugin::publish::SelinuxMode;
use crate::resources::{changed_result_sensitive, unchanged_result};
use crate::result::{Change, Diff, DiffBody, Execution, ResourceResult, Verification};
use crate::selinux_boolean::{
    booleans_local, describe_persistent, on_off, parse_booleans_local, parse_getsebool,
    parse_policy_type, store_root_is_default, Running, SeboolSpec, GETENFORCE, GETSEBOOL,
    PERSIST_NOTE, PERSIST_TIMEOUT_SECS, RUNTIME_NOTE, RUNTIME_TIMEOUT_SECS, SELINUX_CONFIG,
    SEMANAGE_CONF, SETSEBOOL,
};
use crate::timer_engine::plain_values;

const TYPE: &str = "selinux_boolean";
const WHAT: &str = "setsebool";

/// What was observed of one boolean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    running: Running,
    /// `Some(local)` when the persistent value was observed (`persist`);
    /// `local` is `None` without a local customization.
    persistent: Option<Option<bool>>,
}

impl Seen {
    fn matches(&self, spec: &SeboolSpec) -> bool {
        self.running.is(spec.value) && (!spec.persist || self.persistent == Some(Some(spec.value)))
    }

    fn describe(&self) -> String {
        match self.persistent {
            Some(local) => format!(
                "runtime: {}, persistent: {}",
                self.running.describe(),
                describe_persistent(local)
            ),
            None => format!("runtime: {}", self.running.describe()),
        }
    }
}

fn desired(spec: &SeboolSpec) -> String {
    if spec.persist {
        format!(
            "runtime: {}, persistent: {}",
            on_off(spec.value),
            describe_persistent(Some(spec.value))
        )
    } else {
        format!("runtime: {}", on_off(spec.value))
    }
}

impl Engine {
    fn sebool_evaluate(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        sensitive: bool,
    ) -> Result<SeboolSpec> {
        let vals = self.eval_with(res, item)?;
        SeboolSpec::from_values(&plain_values(&vals)?, &res.id, sensitive)
    }

    /// SELinux must be installed and enabled (enforcing or permissive).
    /// Read-only. Every other state is an error naming the reason.
    fn sebool_precheck(&mut self, res: &FrozenResource) -> Result<()> {
        self.selinux_precheck(res, TYPE, "an SELinux boolean")?;
        if !self.fs.executable_present(GETSEBOOL, false)? {
            return Err(SinterError::apply(format!(
                "{}: {} is not supported on this host ({} was not found)",
                res.id, TYPE, GETSEBOOL
            )));
        }
        Ok(())
    }

    /// SELinux must be installed and enabled for a resource of the type
    /// `type_`, which declares `thing`. Read-only; every other state is an
    /// error naming the reason.
    pub(crate) fn selinux_precheck(
        &mut self,
        res: &FrozenResource,
        type_: &str,
        thing: &str,
    ) -> Result<SelinuxMode> {
        if !self.fs.executable_present(GETENFORCE, false)? {
            return Err(SinterError::apply(format!(
                "{}: {} is not supported on this host: SELinux is not installed ({} was not found); hosts without SELinux (for example Ubuntu) cannot hold {}",
                res.id, type_, GETENFORCE, thing
            )));
        }
        match self.fs.selinux_mode() {
            m @ (SelinuxMode::Enforcing | SelinuxMode::Permissive) => Ok(m),
            SelinuxMode::Disabled => {
                Err(SinterError::apply(format!(
                    "{}: {} needs SELinux enabled (enforcing or permissive), but getenforce reports Disabled; Sinter does not enable SELinux (that needs a reboot and a relabel)",
                    res.id, type_
                )))
            }
            SelinuxMode::Unknown => {
                Err(SinterError::apply(format!(
                    "{}: whether SELinux is enabled could not be observed (getenforce failed or gave an answer that is not Enforcing, Permissive or Disabled)",
                    res.id
                )))
            }
        }
    }

    /// The running value of `name` (`getsebool -a`). Read-only. A boolean
    /// the loaded policy does not have is an error.
    fn sebool_running(&mut self, res: &FrozenResource, name: &str) -> Result<Running> {
        let out = self.fs.getsebool_all()?;
        let what = format!(
            "{}: the running value of SELinux boolean {} could not be observed: getsebool -a",
            res.id, name
        );
        match &out.completion {
            Completion::Exited(0) => {}
            Completion::Exited(code) => {
                let detail = stderr_excerpt(&out.stderr);
                return Err(SinterError::apply(format!(
                    "{} exited {}{}",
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
                    "{} was terminated by signal {}",
                    what, s
                )))
            }
            Completion::Indeterminate { .. } => {
                return Err(SinterError::indeterminate(format!(
                    "{} did not complete",
                    what
                )))
            }
        }
        if out.stdout_truncated {
            return Err(SinterError::apply(format!(
                "{}: its output was truncated",
                what
            )));
        }
        let all = parse_getsebool(&String::from_utf8_lossy(&out.stdout)).map_err(|why| {
            SinterError::apply(format!(
                "{}: its output is not in the accepted form ({})",
                what, why
            ))
        })?;
        all.get(name).copied().ok_or_else(|| {
            SinterError::apply(format!(
                "{}: SELinux boolean {} is not defined by the loaded policy (getsebool -a does not list it; use the boolean's current name, not an old alias); nothing was changed",
                res.id, name
            ))
        })
    }

    /// A small configuration file, read-only (`None`: absent). Audit reads
    /// through its own gate.
    pub(crate) fn sebool_read(
        &mut self,
        res: &FrozenResource,
        path: &str,
        audit: bool,
    ) -> Result<Option<Vec<u8>>> {
        if audit {
            crate::audit::audit_partial_read(self, path).map_err(|e| {
                SinterError::apply(format!(
                    "{}: {} could not be read: {}",
                    res.id, path, e.message
                ))
            })
        } else {
            Ok(self.partial_observe(res, path)?.1)
        }
    }

    /// The local persistent customization of `name` (`None`: none).
    /// Read-only; reading the policy store needs root.
    fn sebool_persistent(
        &mut self,
        res: &FrozenResource,
        name: &str,
        audit: bool,
    ) -> Result<Option<bool>> {
        let what = format!(
            "{}: the persistent value of SELinux boolean {} could not be observed",
            res.id, name
        );
        let policy = self.selinux_policy_type(res, &what, audit)?;
        let path = booleans_local(&policy);
        let Some(bytes) = self.sebool_read(res, &path, audit)? else {
            return Ok(None);
        };
        let local = parse_booleans_local(&String::from_utf8_lossy(&bytes))
            .map_err(|why| SinterError::apply(format!("{}: {}: {}", what, path, why)))?;
        Ok(local.get(name).copied())
    }

    /// The policy type whose store is read (`SELINUXTYPE`), once the store
    /// is known to be at its default place. `what` begins the errors.
    pub(crate) fn selinux_policy_type(
        &mut self,
        res: &FrozenResource,
        what: &str,
        audit: bool,
    ) -> Result<String> {
        let Some(config) = self.sebool_read(res, SELINUX_CONFIG, audit)? else {
            return Err(SinterError::apply(format!(
                "{}: {} does not exist",
                what, SELINUX_CONFIG
            )));
        };
        let policy = parse_policy_type(&String::from_utf8_lossy(&config))
            .map_err(|why| SinterError::apply(format!("{}: {}: {}", what, SELINUX_CONFIG, why)))?;
        if let Some(conf) = self.sebool_read(res, SEMANAGE_CONF, audit)? {
            if !store_root_is_default(&String::from_utf8_lossy(&conf)) {
                return Err(SinterError::apply(format!(
                    "{}: {} sets a store-root other than {}, which Sinter does not support",
                    what,
                    SEMANAGE_CONF,
                    crate::selinux_boolean::STORE_ROOT
                )));
            }
        }
        Ok(policy)
    }

    fn sebool_observe(
        &mut self,
        res: &FrozenResource,
        spec: &SeboolSpec,
        audit: bool,
    ) -> Result<Seen> {
        let running = self.sebool_running(res, &spec.name)?;
        let persistent = if spec.persist {
            Some(self.sebool_persistent(res, &spec.name, audit)?)
        } else {
            None
        };
        Ok(Seen {
            running,
            persistent,
        })
    }

    /// Audit: observe and compare, nothing else. Drift as (dimension,
    /// observed, desired): `runtime`, and with `persist` `persistent`.
    pub(crate) fn selinux_boolean_audit(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
        sensitive: bool,
    ) -> Result<Vec<(String, String, String)>> {
        let spec = self.sebool_evaluate(res, item, sensitive)?;
        self.sebool_precheck(res)?;
        let seen = self.sebool_observe(res, &spec, true)?;
        let mut drift = Vec::new();
        if !seen.running.is(spec.value) {
            drift.push((
                "runtime".to_string(),
                seen.running.describe(),
                on_off(spec.value).to_string(),
            ));
        }
        if let Some(local) = seen.persistent {
            if local != Some(spec.value) {
                drift.push((
                    "persistent".to_string(),
                    describe_persistent(local),
                    describe_persistent(Some(spec.value)),
                ));
            }
        }
        Ok(drift)
    }

    pub(crate) fn run_selinux_boolean(
        &mut self,
        res: &FrozenResource,
        item: Option<&EvalVal>,
    ) -> Result<ResourceResult> {
        let sensitive = res.sensitive || res.derived_sensitive;
        let spec = self.sebool_evaluate(res, item, sensitive)?;
        // A sensitive resource names neither the boolean nor what was read.
        let hide = |e: SinterError| -> SinterError {
            if sensitive && e.kind != ErrorKind::Unknown {
                let mut out = e;
                out.message = format!(
                    "{}: the SELinux boolean could not be handled (details withheld for a sensitive resource)",
                    res.id
                );
                out
            } else {
                e
            }
        };
        self.sebool_precheck(res)
            .map_err(before_any_change)
            .map_err(hide)?;
        let before = self
            .sebool_observe(res, &spec, false)
            .map_err(before_any_change)
            .map_err(hide)?;
        if before.matches(&spec) {
            return Ok(unchanged_result(res, "SELinux boolean already set"));
        }
        self.osbase_tool(res, SETSEBOOL, TYPE, false)
            .map_err(hide)?;

        let mut r = changed_result_sensitive(res, sensitive);
        r.diff = Some(Diff {
            body: if sensitive {
                DiffBody::Redacted
            } else {
                DiffBody::Summary {
                    current: before.describe(),
                    desired: desired(&spec),
                }
            },
        });
        r.notes.push(
            if spec.persist {
                PERSIST_NOTE
            } else {
                RUNTIME_NOTE
            }
            .to_string(),
        );
        if self.opts.mode == Mode::Plan {
            return Ok(r);
        }

        if !self.fs.runs_as_root() {
            return Err(SinterError::apply(format!(
                "{}: selinux_boolean needs root: connect as root or use --sudo; nothing was changed",
                res.id
            )));
        }
        let timeout = if spec.persist {
            PERSIST_TIMEOUT_SECS
        } else {
            RUNTIME_TIMEOUT_SECS
        };
        let subject = if sensitive {
            "the SELinux boolean".to_string()
        } else {
            format!("SELinux boolean {}", spec.name)
        };
        if !self.osbase_exec(
            res,
            &mut r,
            SETSEBOOL,
            spec.set_args(),
            timeout,
            sensitive,
            WHAT,
            &subject,
            false,
        )? {
            return Ok(r);
        }

        // Exit 0 is only the tool's claim. The observation decides.
        match self.sebool_observe(res, &spec, false) {
            Ok(after) if after.matches(&spec) => {
                r.change = Change::Changed;
                r.verification = Verification::Verified;
            }
            Ok(after) => {
                r.execution = Execution::Failed;
                r.change = if after == before {
                    Change::Possible
                } else {
                    Change::Changed
                };
                r.verification = Verification::Failed;
                r.reason = Some(if sensitive {
                    "setsebool reported success but the boolean is not as declared".to_string()
                } else {
                    format!(
                        "setsebool reported success but {} is {} (declared: {})",
                        subject,
                        after.describe(),
                        desired(&spec)
                    )
                });
            }
            Err(e) => reobservation_failed(&mut r, &e, WHAT, &subject, sensitive),
        }
        Ok(r)
    }
}
