//! The engine side of connection-risk control (DESIGN §43).
//!
//! `Engine::run` calls [`Engine::risk_begin`] before anything else of a run:
//! the static gate (§43.2) and, when the run has enforced connection-risk
//! resources, the management path (§43.3). A connection-risk resource calls
//! [`Engine::risk_check_plugin`] after observing and before any mutation;
//! it records what plan reports and refuses what apply may not do.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as J};

use super::approval::Store;
use super::path::{FwFacts, FwZone, NetFacts, PathState};
use super::rules::{self, Dynamic, FwChange, Recovery, RuleKind};
use super::{Enforcement, RiskClass, StaticItem};
use crate::engine::{Engine, Mode};
use crate::error::{Result, SinterError};
use crate::executor::Completion;

/// What the CLI tells the engine about the connection-risk context of one
/// execution.
#[derive(Debug, Clone, Default)]
pub struct RiskContext {
    /// Inventory name of the host (or the `--host` value).
    pub host: String,
    /// The administrator declared a direct local connection.
    pub loopback_declared: bool,
    /// The approval record for this host (apply with `--approval`).
    pub approval: Option<J>,
    /// Where keyed digests come from; `None`: no digests are computed.
    pub store: Option<Store>,
    /// The operate runner (ADR 0005 §4.3 step 5): the SHA-256 (hex) of the
    /// host key the approval pinned. A different key stops the run before
    /// anything else happens on the target.
    pub expect_host_key: Option<String>,
}

/// What a connection-risk resource may do at its turn.
#[derive(Debug, Clone, Default)]
pub struct RiskVerdict {
    pub note: Option<String>,
    /// Apply through the runtime-first procedure (§43.6).
    pub guarded: bool,
}

/// What `nm_connection` gives the connection-risk check (§45.6).
#[derive(Debug, Clone, Default)]
pub(crate) struct NmRiskInput {
    pub desired: std::collections::BTreeMap<String, String>,
    pub observed: std::collections::BTreeMap<String, String>,
    pub steps: Vec<String>,
    pub change: rules::NmChange,
    /// The change takes effect now (activation, or deactivation or
    /// deletion of an active profile), so a new connection tests it.
    pub takes_effect_now: bool,
    /// Devices the profile concerns (its interface before and after, the
    /// device it is active on).
    pub devices: BTreeSet<String>,
    /// NetworkManager's device types (`None`: could not be read).
    pub device_types: Option<std::collections::BTreeMap<String, String>>,
}

/// What an `nm_connection` may do at its turn.
#[derive(Debug, Clone, Default)]
pub(crate) struct NmVerdict {
    pub note: Option<String>,
    /// Run inside a checkpoint for these devices (§45.7).
    pub checkpoint: Option<Vec<String>>,
}

/// One connection-risk resource as plan or apply saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskRecord {
    pub id: String,
    pub type_: String,
    pub class: RiskClass,
    pub enforced: bool,
    pub dynamic: String,
    pub reason: Option<String>,
    pub change_digest: Option<String>,
    pub approved: bool,
    /// The planned operations and the desired values, for the approval
    /// prompt (values withheld for a sensitive resource).
    pub steps: Vec<String>,
    pub desired: std::collections::BTreeMap<String, String>,
}

/// What an engine leaves for the CLI after a run.
#[derive(Debug, Clone, Default)]
pub struct RiskLog {
    pub records: Vec<RiskRecord>,
    pub path: Option<String>,
    pub host_key_sha256: Option<String>,
    pub ssh_user: Option<String>,
    pub sudo: bool,
}

/// Per-run state.
#[derive(Debug, Default)]
pub struct RiskState {
    pub ctx: Option<RiskContext>,
    pub items: Vec<StaticItem>,
    pub path: Option<PathState>,
    pub earlier_change: bool,
    pub key: Option<Vec<u8>>,
    pub log: Arc<Mutex<RiskLog>>,
    /// Ids of sensitive connection-risk resources (reasons withheld).
    pub sensitive_ids: BTreeSet<String>,
}

/// Zone and interface names reported by firewalld before they are used in
/// argv: the plugin `ident` rule, so none can become an option.
fn safe_name(s: &str) -> bool {
    crate::plugin::verify::operand_ok(s, 64)
}

fn stdout(o: &crate::executor::Output) -> Option<String> {
    if o.completion == Completion::Exited(0) && !o.stdout_truncated {
        String::from_utf8(o.stdout.clone()).ok()
    } else {
        None
    }
}

impl Engine {
    /// Install the connection-risk context of this execution (CLI).
    pub fn with_risk(mut self, ctx: RiskContext) -> Self {
        self.risk.ctx = Some(ctx);
        self
    }

    /// The log the CLI reads after `run` (shared, so it outlives the engine).
    pub fn risk_log(&self) -> Arc<Mutex<RiskLog>> {
        self.risk.log.clone()
    }

    /// Static gate and management path, before any resource (DESIGN §43.2,
    /// §43.3). Without a context, an R resource is refused (no approval).
    pub(crate) fn risk_begin(&mut self) -> Result<()> {
        let apply = self.opts.mode == Mode::Apply;
        let approved: Option<BTreeSet<String>> = if apply {
            Some(
                self.risk
                    .ctx
                    .as_ref()
                    .and_then(|c| c.approval.as_ref())
                    .and_then(|a| a["resources"].as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            )
        } else {
            None
        };
        if let Some(want) = self
            .risk
            .ctx
            .as_ref()
            .and_then(|c| c.expect_host_key.clone())
        {
            if self.fs.host_key_sha256().as_deref() != Some(want.as_str()) {
                return Err(SinterError::connect(
                    "the target's host key differs from the approved host key; nothing was changed",
                ));
            }
        }
        let items = super::static_gate(&self.model, approved.as_ref())?;
        {
            let mut log = self.risk.log.lock().unwrap_or_else(|e| e.into_inner());
            log.host_key_sha256 = self.fs.host_key_sha256();
            log.ssh_user = self.fs.ssh_user();
            log.sudo = self.opts.sudo;
        }
        if let Some(store) = self.risk.ctx.as_ref().and_then(|c| c.store.clone()) {
            self.risk.key = Some(store.key()?);
        }
        let needs_path = items.iter().any(|i| {
            i.enforcement == Enforcement::Enforced
                && i.class != RiskClass::N
                && i.rule != RuleKind::None
        });
        self.risk.items = items;
        if needs_path {
            let firewalld = self.risk.items.iter().any(|i| {
                matches!(
                    i.rule,
                    RuleKind::FwServiceAbsent
                        | RuleKind::FwPortAbsent
                        | RuleKind::FwProtocolAbsent
                        | RuleKind::FwInterface
                        | RuleKind::FwSource
                        | RuleKind::FwZoneAbsent
                        | RuleKind::FwReload
                )
            });
            let p = self.risk_management_path(firewalld);
            self.risk.log.lock().unwrap_or_else(|e| e.into_inner()).path = Some(match &p {
                PathState::Known(m) => format!(
                    "interfaces={} zone={:?}",
                    m.ifaces.iter().cloned().collect::<Vec<_>>().join(","),
                    m.zone
                ),
                PathState::Unknown(why) => format!("unknown: {}", why),
            });
            self.risk.path = Some(p);
        }
        Ok(())
    }

    /// Observe the management path (read-only).
    fn risk_management_path(&mut self, firewalld: bool) -> PathState {
        let declared = self
            .risk
            .ctx
            .as_ref()
            .map(|c| c.loopback_declared)
            .unwrap_or(false);
        let mut n = NetFacts {
            ssh_connection: self.fs.probe_ssh_connection(),
            loopback_declared: declared,
            ..Default::default()
        };
        let parsed = n
            .ssh_connection
            .as_deref()
            .and_then(super::path::parse_ssh_connection);
        if let Some((client, _, server, _)) = parsed {
            // ss is read for a loopback connection too: a declared direct
            // local connection must be an established socket (P7-R2).
            n.ss = self.risk_ss_program().and_then(|ss| {
                self.fs
                    .risk_observe(ss, &["-Htn", "state", "established"])
                    .ok()
                    .and_then(|o| stdout(&o))
            });
            if !(client.is_loopback() && server.is_loopback()) {
                n.ip_addr = self
                    .fs
                    .risk_observe("/usr/sbin/ip", &["-o", "addr", "show"])
                    .ok()
                    .and_then(|o| stdout(&o));
                let (c, s) = (client.to_string(), server.to_string());
                n.route = self
                    .fs
                    .risk_observe("/usr/sbin/ip", &["-o", "route", "get", &c, "from", &s])
                    .ok()
                    .and_then(|o| stdout(&o));
            }
        }
        let mut state = super::path::determine(&n);
        if !firewalld {
            return state;
        }
        // R-2: a reload on a declared loopback path is judged only for a
        // measured firewalld version, read now (and again at the reload's turn).
        if let PathState::Known(p) = &mut state {
            if p.loopback {
                p.loopback_reload_measured = self.risk_loopback_reload_ok();
            }
        }
        let (rt, perm) = match &state {
            PathState::Known(p) if !p.loopback => (
                Some(self.risk_firewalld_facts(&p.ifaces, false)),
                Some(self.risk_firewalld_facts(&p.ifaces, true)),
            ),
            _ => (None, None),
        };
        super::path::with_zone(state, rt.as_ref(), perm.as_ref())
    }

    /// The `ss` of the target (R-4, measured: `/usr/bin/ss` on Ubuntu,
    /// `/usr/sbin/ss` on the RHEL family). Only these two fixed paths, in
    /// this order, never a PATH search. The first that exists must be a
    /// regular file owned by root, executable, and not writable by group or
    /// others (`stat` without following a final link); anything else (a
    /// link, another type, another owner, a writable file, a failed or
    /// ambiguous observation) stops here: the path stays unknown.
    pub(crate) fn risk_ss_program(&mut self) -> Option<&'static str> {
        use crate::targetfs::ObjKind;
        for p in ["/usr/bin/ss", "/usr/sbin/ss"] {
            match self.fs.inspect(p) {
                Ok(st) if st.kind == ObjKind::Absent => continue,
                Ok(st)
                    if st.kind == ObjKind::File
                        && st.uid == 0
                        && st.mode & 0o022 == 0
                        && st.mode & 0o111 != 0 =>
                {
                    return Some(p)
                }
                _ => return None,
            }
        }
        None
    }

    /// R-2 at the moment of asking: a measured firewalld version and a
    /// permanent configuration the measurement covered (no direct rule, no
    /// passthrough, the measured `allow-host-ipv6`, further policies only
    /// when disabled on 2.4.3; P7-R3), each read fresh.
    fn risk_loopback_reload_ok(&mut self) -> bool {
        let Some(version) = self.risk_fw_version() else {
            return false;
        };
        if !super::path::loopback_reload_measured(Some(&version)) {
            return false;
        }
        let direct = self.fw(&["--permanent", "--direct", "--get-all-rules"]);
        let pass = self.fw(&["--permanent", "--direct", "--get-all-passthroughs"]);
        let pols = self.fw(&["--permanent", "--get-policies"]);
        // every permanent policy's definition, read fresh (P7-R3)
        let mut defs = std::collections::BTreeMap::new();
        if let Some(p) = &pols {
            for name in p.split_whitespace() {
                if !safe_name(name) {
                    return false;
                }
                let arg = format!("--info-policy={}", name);
                defs.insert(name.to_string(), self.fw(&["--permanent", &arg]));
            }
        }
        super::path::loopback_reload_config_ok(
            &version,
            direct.as_deref(),
            pass.as_deref(),
            pols.as_deref(),
            &defs,
        )
    }

    /// `firewall-cmd --version` read strictly (`None` when it is not exactly
    /// one `MAJOR.MINOR.PATCH` line).
    fn risk_fw_version(&mut self) -> Option<String> {
        self.fw(&["--version"])
            .and_then(|s| super::path::parse_fw_version(&s))
    }

    fn fw(&mut self, args: &[&str]) -> Option<String> {
        self.fs
            .risk_observe("/usr/bin/firewall-cmd", args)
            .ok()
            .and_then(|o| stdout(&o))
    }

    /// firewalld facts of the runtime or the permanent configuration. Every
    /// answer Sinter cannot read exactly leaves the matching fact unknown.
    fn risk_firewalld_facts(&mut self, ifaces: &BTreeSet<String>, permanent: bool) -> FwFacts {
        let state = self.fs.risk_observe("/usr/bin/firewall-cmd", &["--state"]);
        let running = matches!(&state, Ok(o) if o.completion == Completion::Exited(0));
        if !running {
            // Not running (252) is a fact; a failed query is unknown.
            return match state {
                Ok(o) if o.completion == Completion::Exited(252) => FwFacts {
                    permanent,
                    ..Default::default()
                },
                _ => FwFacts {
                    running: true,
                    permanent,
                    ..Default::default()
                },
            };
        }
        let p: &[&str] = if permanent { &["--permanent"] } else { &[] };
        let with = |extra: &[&str]| -> Vec<String> {
            p.iter()
                .chain(extra.iter())
                .map(|s| s.to_string())
                .collect()
        };
        let mut f = FwFacts {
            running: true,
            permanent,
            version: self.risk_fw_version(),
            // The default zone is a permanent setting that also applies now.
            default_zone: self
                .fw(&["--get-default-zone"])
                .map(|s| s.trim().to_string())
                .filter(|z| safe_name(z)),
            ..Default::default()
        };
        let zone_list = self.fw_args(&with(&["--get-zones"]));
        if let Some(list) = zone_list {
            let mut zones = Vec::new();
            let mut ok = true;
            for z in list.split_whitespace() {
                if !safe_name(z) {
                    ok = false;
                    break;
                }
                let zarg = format!("--zone={}", z);
                let Some(src) = self.fw_args(&with(&[&zarg, "--list-sources"])) else {
                    ok = false;
                    break;
                };
                let Some(fwd) = self.fw_args(&with(&[&zarg, "--list-forward-ports"])) else {
                    ok = false;
                    break;
                };
                // R-5: the priority is read from the zone's `--list-all` of
                // the same view (runtime or `--permanent`), by the forms
                // measured for this exact version; `--get-priority` is a
                // usage error at runtime on every measured version. An
                // unmeasured version or answer is unknown, never 0.
                let prio = match (
                    f.version.clone(),
                    self.fw_args(&with(&[&zarg, "--list-all"])),
                ) {
                    (Some(v), Some(out)) => super::path::parse_zone_priority(&v, z, &out),
                    _ => Err(()),
                };
                zones.push(FwZone {
                    name: z.to_string(),
                    sources: src.split_whitespace().map(str::to_string).collect(),
                    forward_ports: !fwd.trim().is_empty(),
                    priority: prio,
                });
            }
            if ok {
                f.zones = Some(zones);
            }
        }
        // Policies: the runtime view asks for the active ones; the
        // permanent view lists every permanent policy (there is no
        // permanent "active" query). Only policy names count (the first
        // word of a line that is not indented); anything unreadable is
        // unknown.
        let policies = if permanent {
            self.fw(&["--permanent", "--get-policies"])
        } else {
            self.fw(&["--get-active-policies"])
        };
        let direct = self.fw_args(&with(&["--direct", "--get-all-rules"]));
        f.extra_rules = match (policies, direct) {
            (Some(pol), Some(direct)) => {
                let extra_policy = pol
                    .lines()
                    .filter(|l| !l.starts_with(' ') && !l.starts_with('\t'))
                    .flat_map(|l| l.split_whitespace())
                    .any(|p| p != "allow-host-ipv6");
                Some(extra_policy || !direct.trim().is_empty())
            }
            _ => None,
        };
        for i in ifaces {
            let q = format!("--get-zone-of-interface={}", i);
            let ans = if safe_name(i) {
                let args = with(&[&q]);
                let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                match self.fs.risk_observe("/usr/bin/firewall-cmd", &refs) {
                    Ok(o) if o.completion == Completion::Exited(0) => match stdout(&o) {
                        Some(z) if safe_name(z.trim()) => Ok(Some(z.trim().to_string())),
                        _ => Err(()),
                    },
                    // An unbound interface: exit 2, nothing on stdout and
                    // exactly `no zone` on stderr (measured in P7-R2 on
                    // firewalld 2.3.1, runtime and permanent; P7-R1 saw exit
                    // 2 and `no zone` on all four versions). Any other answer
                    // is unknown.
                    Ok(o)
                        if o.completion == Completion::Exited(2)
                            && !o.stdout_truncated
                            && !o.stderr_truncated
                            && o.stdout.is_empty()
                            && o.stderr == b"no zone\n" =>
                    {
                        Ok(None)
                    }
                    _ => Err(()),
                }
            } else {
                Err(())
            };
            f.iface_zones.push((i.clone(), ans));
        }
        // AllowZoneDrifting (firewalld 0.8/0.9): only an explicit `no` in
        // firewalld.conf counts as off.
        f.drifting_off = self
            .fs
            .read_file("/etc/firewalld/firewalld.conf")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .is_some_and(|text| {
                text.lines().any(|l| {
                    let l = l.trim();
                    l.strip_prefix("AllowZoneDrifting=")
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
                })
            });
        // NetworkManager-managed interfaces: their permanent zone may be held
        // by NetworkManager (`connection.zone`).
        f.nm_managed = match self
            .fs
            .risk_observe("/usr/bin/nmcli", &["-t", "-f", "DEVICE,STATE", "device"])
        {
            // Not installed: the program is missing (env's "No such file").
            Ok(o)
                if o.completion == Completion::Exited(127)
                    && String::from_utf8_lossy(&o.stderr).contains("No such file") =>
            {
                Some(BTreeSet::new())
            }
            Ok(o) if o.completion == Completion::Exited(0) => stdout(&o).map(|text| {
                text.lines()
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(_, st)| *st != "unmanaged")
                    .map(|(d, _)| d.to_string())
                    .collect()
            }),
            _ => None,
        };
        f
    }

    fn fw_args(&mut self, args: &[String]) -> Option<String> {
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        self.fw(&refs)
    }

    fn risk_key(&self) -> Option<&[u8]> {
        self.risk.key.as_deref()
    }

    /// The connection-risk check of a plugin resource, after observing and
    /// before any mutation (DESIGN §43.3, §43.4). Returns a note for the
    /// result; an `Err` refuses the resource with nothing changed.
    pub(crate) fn risk_check_plugin(
        &mut self,
        res: &crate::model::FrozenResource,
        values: &std::collections::BTreeMap<String, String>,
        facets: &[(String, String, String)],
        pending_ops: &[String],
    ) -> Result<RiskVerdict> {
        let Some(item) = self.risk.items.iter().find(|i| i.id == res.id).cloned() else {
            return Ok(RiskVerdict::default());
        };
        let sensitive = res.sensitive || res.derived_sensitive;
        if sensitive {
            self.risk.sensitive_ids.insert(res.id.clone());
        }
        let shown = |s: String| {
            if sensitive {
                "[redacted]".to_string()
            } else {
                s
            }
        };
        let apply = self.opts.mode == Mode::Apply;
        // The runtime facet's own result (None: no runtime facet pending).
        let mut runtime_dynamic: Option<Dynamic> = None;
        let mut permanent_dynamic: Option<Dynamic> = None;
        let digest = self.risk_key().map(|k| {
            let v = json!({
                "id": res.id,
                "type": res.type_,
                "class": item.class.label(),
                "desired": values,
                "facets": facets.iter().map(|(n, o, w)| json!({"name": n, "observed": o, "want": w})).collect::<Vec<_>>(),
                "steps": pending_ops,
            });
            super::approval::keyed(k, &v)
        });
        let mut record = RiskRecord {
            id: res.id.clone(),
            type_: res.type_.clone(),
            class: item.class,
            enforced: item.enforcement == Enforcement::Enforced,
            dynamic: String::new(),
            reason: None,
            change_digest: digest.clone(),
            approved: false,
            steps: pending_ops.to_vec(),
            desired: values
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        if sensitive {
                            "[redacted]".to_string()
                        } else {
                            v.clone()
                        },
                    )
                })
                .collect(),
        };
        if let Enforcement::PendingOwner(d) = item.enforcement {
            record.dynamic = "not-enforced".into();
            record.reason = Some(format!(
                "connection-risk control for {} is not in force (Owner decision {}: behaviour as in v1.14.1; use firewalld 0.3.0 for changes that could cut the management connection)",
                item.source, d
            ));
            let note = format!(
                "connection-risk class={} not enforced ({}: Owner decision {}, behaviour as in v1.14.1)",
                item.class.label(),
                item.source,
                d
            );
            self.risk_push(record);
            return Ok(RiskVerdict {
                note: Some(note),
                guarded: false,
            });
        }
        let dynamic = if pending_ops.is_empty() {
            Dynamic::NoChange
        } else if self.risk.earlier_change {
            if apply {
                Dynamic::Unknown("an earlier connection-risk change of this run".into())
            } else {
                Dynamic::Deferred
            }
        } else if item.class == RiskClass::N || item.rule == RuleKind::None {
            Dynamic::Clear
        } else {
            let path = self
                .risk
                .path
                .clone()
                .unwrap_or_else(|| PathState::Unknown("not determined".into()));
            match item.rule {
                RuleKind::NmConnection => {
                    Dynamic::Unknown("NetworkManager facts are not observed yet".into())
                }
                k => {
                    // Each pending facet is judged against its own
                    // configuration: runtime against the zone the connection
                    // is in now, permanent against the zone the permanent
                    // configuration gives it.
                    let mut worst = Dynamic::Clear;
                    for (name, observed, want) in facets {
                        if observed == want {
                            continue;
                        }
                        let permanent = name == "permanent";
                        let view = if permanent {
                            super::path::permanent_view(&path)
                        } else {
                            path.clone()
                        };
                        let change = self.risk_fw_change(k, values, permanent);
                        let d = rules::firewalld(k, &view, &change);
                        if permanent {
                            permanent_dynamic = Some(d.clone());
                        } else {
                            runtime_dynamic = Some(d.clone());
                        }
                        worst = match (&worst, &d) {
                            (Dynamic::Unknown(_), _) => worst,
                            (_, Dynamic::Unknown(_)) => d,
                            (Dynamic::Affects(_), _) => worst,
                            (_, Dynamic::Affects(_)) => d,
                            _ => worst,
                        };
                    }
                    worst
                }
            }
        };
        record.dynamic = dynamic.label().to_string();
        record.reason = match &dynamic {
            Dynamic::Affects(w) | Dynamic::Unknown(w) => Some(w.clone()),
            _ => None,
        };
        // Approval: the host's record covers this id with this change digest.
        let approval = self.risk.ctx.as_ref().and_then(|c| c.approval.clone());
        let approved = match (&approval, &digest) {
            (Some(a), Some(d)) => a["changes"].as_array().is_some_and(|ch| {
                ch.iter().any(|c| {
                    c["id"] == res.id.as_str()
                        && super::approval::same_digest(
                            c["change_digest"].as_str().unwrap_or(""),
                            d,
                        )
                })
            }),
            _ => false,
        };
        record.approved = approved;
        let mut guarded = false;
        if apply {
            if let Some(a) = &approval {
                let listed = a["resources"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|x| x == res.id.as_str()));
                if listed && !approved && !matches!(dynamic, Dynamic::NoChange) {
                    record.dynamic = "refused".into();
                    record.reason = Some("the change differs from the approved change".into());
                    self.risk_push(record);
                    return Err(SinterError::apply(format!(
                        "{}: the change differs from the approved change (re-observed state or steps changed); nothing was changed",
                        res.id
                    )));
                }
            }
            // Runtime first can test the change only through a pending
            // runtime facet whose own result is known; the permanent facet
            // follows only after the probe (§43.6).
            let recovery = rules::recovery_for(item.rule);
            // The probe tests only what the runtime change does, so runtime
            // first is available only when the runtime facet is pending and
            // itself affects the path; a change that affects the permanent
            // configuration alone cannot be tested now and is refused.
            let available = matches!(runtime_dynamic, Some(Dynamic::Affects(_)))
                && !matches!(permanent_dynamic, Some(Dynamic::Unknown(_)));
            match rules::decide(item.class, &dynamic, approved, recovery, available) {
                rules::Decision::Proceed => {}
                rules::Decision::Guarded(_) => guarded = true,
                rules::Decision::Refuse(why) => {
                    record.dynamic = format!("{} (refused)", dynamic.label());
                    self.risk_push(record);
                    return Err(SinterError::apply(format!(
                        "{}: connection-risk control: {}; nothing was changed",
                        res.id,
                        shown(why)
                    )));
                }
            }
        }
        // Only a C or R change can have moved the management path; an N
        // change (an addition) cannot, by its classification.
        if !pending_ops.is_empty() && item.class != RiskClass::N {
            self.risk.earlier_change = true;
        }
        let note = format!(
            "connection-risk class={} dynamic={} approval={}{}{}",
            item.class.label(),
            dynamic.label(),
            if approved { "yes" } else { "no" },
            if guarded {
                " procedure=runtime-first (recovery is not guaranteed)"
            } else {
                ""
            },
            if permanent_dynamic.is_some() && runtime_dynamic.is_none() {
                " permanent-only (takes effect at the next reload or boot; not tested now)"
            } else {
                ""
            }
        );
        self.risk_push(record);
        Ok(RiskVerdict {
            note: Some(note),
            guarded,
        })
    }

    /// The connection-risk check of an `nm_connection` (DESIGN §45.6),
    /// after observing and before any mutation. The rule is the §45.6 rule
    /// (`rules::nm`) and the decision the §43.3 table (`rules::decide`), the
    /// same functions every connection-risk type uses. A checkpoint (the
    /// guarded procedure of §45.7) is available only when the change takes
    /// effect now (the profile is activated, or an active one is
    /// deactivated or deleted), so the probe tests what changed, and when
    /// the device it concerns is known; a change that would take effect
    /// only at a later activation or boot is refused even with an approval,
    /// as a permanent-only firewalld change is (§43.6).
    pub(crate) fn risk_check_nm(
        &mut self,
        res: &crate::model::FrozenResource,
        input: NmRiskInput,
    ) -> Result<NmVerdict> {
        let Some(item) = self.risk.items.iter().find(|i| i.id == res.id).cloned() else {
            return Ok(NmVerdict::default());
        };
        let sensitive = res.sensitive || res.derived_sensitive;
        if sensitive {
            self.risk.sensitive_ids.insert(res.id.clone());
        }
        let apply = self.opts.mode == Mode::Apply;
        let digest = self.risk_key().map(|k| {
            let v = json!({
                "id": res.id,
                "type": res.type_,
                "class": item.class.label(),
                "desired": input.desired,
                "observed": input.observed,
                "steps": input.steps,
            });
            super::approval::keyed(k, &v)
        });
        let mut record = RiskRecord {
            id: res.id.clone(),
            type_: res.type_.clone(),
            class: item.class,
            enforced: true,
            dynamic: String::new(),
            reason: None,
            change_digest: digest.clone(),
            approved: false,
            steps: input.steps.clone(),
            desired: input
                .desired
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        if sensitive {
                            "[redacted]".to_string()
                        } else {
                            v.clone()
                        },
                    )
                })
                .collect(),
        };
        let path = self
            .risk
            .path
            .clone()
            .unwrap_or_else(|| PathState::Unknown("not determined".into()));
        let dynamic = if input.steps.is_empty() {
            Dynamic::NoChange
        } else if self.risk.earlier_change {
            if apply {
                Dynamic::Unknown("an earlier connection-risk change of this run".into())
            } else {
                Dynamic::Deferred
            }
        } else {
            let mut c = input.change.clone();
            c.routing_readable = matches!(path, PathState::Known(_));
            // The management interfaces must be plain Ethernet (or the
            // declared loopback): a bridge, bond, team or VLAN has lower
            // devices whose profiles the rule cannot judge.
            if let PathState::Known(p) = &path {
                c.lower_unknown = match &input.device_types {
                    None => Some("NetworkManager's device types could not be read".into()),
                    Some(t) => p.ifaces.iter().find_map(|i| match t.get(i).map(|s| s.as_str()) {
                        Some("ethernet") => None,
                        Some("loopback") if p.loopback => None,
                        Some(other) => Some(format!(
                            "the management interface {} is a {} device, whose lower devices are not judged",
                            i, other
                        )),
                        None => Some(format!(
                            "the management interface {} is not known to NetworkManager",
                            i
                        )),
                    }),
                };
            }
            rules::nm(&path, &c)
        };
        record.dynamic = dynamic.label().to_string();
        record.reason = match &dynamic {
            Dynamic::Affects(w) | Dynamic::Unknown(w) => Some(w.clone()),
            _ => None,
        };
        let approval = self.risk.ctx.as_ref().and_then(|c| c.approval.clone());
        let approved = match (&approval, &digest) {
            (Some(a), Some(d)) => a["changes"].as_array().is_some_and(|ch| {
                ch.iter().any(|c| {
                    c["id"] == res.id.as_str()
                        && super::approval::same_digest(
                            c["change_digest"].as_str().unwrap_or(""),
                            d,
                        )
                })
            }),
            _ => false,
        };
        record.approved = approved;
        let mut checkpoint = None;
        let mgmt = match &path {
            PathState::Known(p) => Some(p.ifaces.clone()),
            PathState::Unknown(_) => None,
        };
        // Whether a checkpoint could test the change (shown in plan too, so
        // nobody approves a change apply would refuse anyway).
        let untestable = if !input.takes_effect_now {
            Some("the change takes effect only at a later activation or boot, so a checkpoint cannot test it now")
        } else if input.change.ifname.is_none()
            && (input.change.autoconnect || input.change.activates)
        {
            Some(
                "a profile without an interface may take another device than the checkpoint covers",
            )
        } else if input.devices.is_empty() || mgmt.is_none() {
            Some("the devices the change concerns are not known")
        } else {
            None
        };
        if apply {
            if let Some(a) = &approval {
                let listed = a["resources"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|x| x == res.id.as_str()));
                if listed && !approved && !matches!(dynamic, Dynamic::NoChange) {
                    record.dynamic = "refused".into();
                    record.reason = Some("the change differs from the approved change".into());
                    self.risk_push(record);
                    return Err(SinterError::apply(format!(
                        "{}: the change differs from the approved change (re-observed state or steps changed); nothing was changed",
                        res.id
                    )));
                }
            }
            let recovery = rules::recovery_for(item.rule);
            let available = untestable.is_none();
            match rules::decide(item.class, &dynamic, approved, recovery, available) {
                rules::Decision::Proceed => {}
                rules::Decision::Guarded(_) => {
                    let mut devs: BTreeSet<String> = mgmt.unwrap_or_default();
                    devs.extend(input.devices.iter().cloned());
                    checkpoint = Some(devs.into_iter().collect::<Vec<_>>());
                }
                rules::Decision::Refuse(why) => {
                    let why = match (&dynamic, approved, untestable) {
                        (Dynamic::Affects(_), true, Some(u)) => format!("{} ({})", why, u),
                        _ => why,
                    };
                    record.dynamic = format!("{} (refused)", dynamic.label());
                    self.risk_push(record);
                    return Err(SinterError::apply(format!(
                        "{}: connection-risk control: {}; nothing was changed",
                        res.id,
                        if sensitive {
                            "[redacted]".to_string()
                        } else {
                            why
                        }
                    )));
                }
            }
        }
        if !input.steps.is_empty() && item.class != RiskClass::N {
            self.risk.earlier_change = true;
        }
        let note = format!(
            "connection-risk class={} dynamic={} approval={}{}{}",
            item.class.label(),
            dynamic.label(),
            if approved { "yes" } else { "no" },
            if checkpoint.is_some() {
                " procedure=checkpoint (recovery is not guaranteed; a NetworkManager restart, a reboot or routes outside NetworkManager are not covered)"
            } else {
                ""
            },
            match (&dynamic, untestable) {
                (Dynamic::Affects(_), Some(u)) if !apply => format!(
                    " checkpoint=unavailable ({}; apply refuses it even with an approval)",
                    u
                ),
                _ => String::new(),
            }
        );
        self.risk_push(record);
        Ok(NmVerdict {
            note: Some(note),
            checkpoint,
        })
    }

    /// Mark the latest record of `id` refused (a checkpoint that turned out
    /// to be unavailable after the decision).
    pub(crate) fn risk_mark_refused(&mut self, id: &str, why: &str) {
        let mut log = self.risk.log.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = log.records.iter_mut().rev().find(|r| r.id == id) {
            r.dynamic = format!("{} (refused)", r.dynamic);
            if !self.risk.sensitive_ids.contains(id) {
                r.reason = Some(why.to_string());
            }
        }
    }

    /// Append a checkpoint event to the approval ledger (§45.7). Without a
    /// store no checkpoint can run (an `affects` change needs an approval,
    /// and approvals need the store), so that is an error here.
    pub(crate) fn risk_ledger(&mut self, event: &str, fields: J) -> Result<()> {
        let host = self
            .risk
            .ctx
            .as_ref()
            .map(|c| c.host.clone())
            .unwrap_or_default();
        let approval_id = self
            .risk
            .ctx
            .as_ref()
            .and_then(|c| c.approval.as_ref())
            .map(|a| a["approval_id"].clone())
            .unwrap_or(J::Null);
        let store = self
            .risk
            .ctx
            .as_ref()
            .and_then(|c| c.store.clone())
            .ok_or_else(|| SinterError::apply("no approval store for the checkpoint record"))?;
        let mut obj = match fields {
            J::Object(m) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert("host".into(), J::String(host));
        obj.insert("approval_id".into(), approval_id);
        store.ledger(event, J::Object(obj))
    }

    fn risk_push(&mut self, mut r: RiskRecord) {
        // A sensitive resource's reasons can name its values: withheld.
        if self.risk.sensitive_ids.contains(&r.id) && r.reason.is_some() {
            r.reason = Some("[redacted]".into());
        }
        self.risk
            .log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .records
            .push(r);
    }

    /// The facts a firewalld rule needs, observed read-only, for the
    /// runtime or the permanent configuration.
    fn risk_fw_change(
        &mut self,
        rule: RuleKind,
        v: &std::collections::BTreeMap<String, String>,
        permanent: bool,
    ) -> FwChange {
        let mut c = FwChange {
            zone: v.get("zone").cloned(),
            port: v.get("port").cloned(),
            protocol: v.get("protocol").cloned(),
            interface: v.get("interface").cloned(),
            source: v.get("source").cloned(),
            ..Default::default()
        };
        if rule == RuleKind::FwServiceAbsent {
            let port = match &self.risk.path {
                Some(PathState::Known(p)) => Some(p.server_port),
                _ => None,
            };
            c.service_allows = match (v.get("service"), port) {
                (Some(s), Some(port)) => Some(self.risk_service_allows(s, permanent, port, 0)),
                _ => Some(Err("no service or no management port".into())),
            };
        }
        c
    }

    /// Whether a service definition allows `port`/tcp: its ports, its
    /// protocols (tcp allows every port) and, recursively (at most four
    /// levels), the services it includes. A definition with helpers, an
    /// unknown key, or one that cannot be read cannot be judged.
    fn risk_service_allows(
        &mut self,
        svc: &str,
        permanent: bool,
        port: u16,
        depth: u8,
    ) -> std::result::Result<bool, String> {
        if depth > 4 {
            return Err("service includes nest too deeply".into());
        }
        if !safe_name(svc) {
            return Err("unreadable service name".into());
        }
        let q = format!("--info-service={}", svc);
        let text = if permanent {
            self.fw(&["--permanent", &q])
        } else {
            self.fw(&[&q])
        }
        .ok_or_else(|| format!("the definition of {} could not be read", svc))?;
        let d = rules::parse_service_def(&text)?;
        if !d.helpers.is_empty() {
            return Err(format!("service {} uses helpers", svc));
        }
        for spec in &d.ports {
            match rules::port_spec_includes(spec, port) {
                Some(true) => return Ok(true),
                Some(false) => {}
                None => return Err(format!("unreadable port {}", spec)),
            }
        }
        if d.protocols.iter().any(|p| p == "tcp") {
            return Ok(true);
        }
        for inc in &d.includes {
            if self.risk_service_allows(inc, permanent, port, depth + 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the permanent configuration of `zone` allows the management
    /// port: target ACCEPT, a port, tcp, or a service that allows it. Rich
    /// rules, or anything unreadable, cannot be judged (`None`).
    fn risk_permanent_zone_allows(&mut self, zone: &str, port: u16) -> Option<bool> {
        if !safe_name(zone) {
            return None;
        }
        let z = format!("--zone={}", zone);
        let target = self.fw(&["--permanent", &z, "--get-target"])?;
        if target.trim() == "ACCEPT" {
            return Some(true);
        }
        let rich = self.fw(&["--permanent", &z, "--list-rich-rules"])?;
        if !rich.trim().is_empty() {
            return None;
        }
        let ports = self.fw(&["--permanent", &z, "--list-ports"])?;
        for spec in ports.split_whitespace() {
            if rules::port_spec_includes(spec, port)? {
                return Some(true);
            }
        }
        let protocols = self.fw(&["--permanent", &z, "--list-protocols"])?;
        if protocols.split_whitespace().any(|p| p == "tcp") {
            return Some(true);
        }
        let services = self.fw(&["--permanent", &z, "--list-services"])?;
        for svc in services.split_whitespace() {
            match self.risk_service_allows(svc, true, port, 0) {
                Ok(true) => return Some(true),
                Ok(false) => {}
                Err(_) => return None,
            }
        }
        Some(false)
    }

    /// The connection-risk check of a `plugin` handler at its turn (§44.4):
    /// a reload makes the runtime configuration equal to the permanent one,
    /// so the management connection's permanent zone is determined again
    /// from fresh observations and must allow the management port. Only a
    /// `clear` result runs; `affects` and `unknown` are refused, with or
    /// without an approval (no recovery procedure exists for a reload).
    pub(crate) fn risk_check_handler(
        &mut self,
        h: &crate::model::FrozenHandler,
        _catalog: &crate::plugin::VerifiedCatalog,
        _op: &str,
    ) -> Result<()> {
        let key = format!("handler:{}", h.id);
        let Some(item) = self.risk.items.iter().find(|i| i.id == key).cloned() else {
            return Ok(());
        };
        if item.enforcement != Enforcement::Enforced || item.class == RiskClass::N {
            return Ok(());
        }
        let path = self
            .risk
            .path
            .clone()
            .unwrap_or_else(|| PathState::Unknown("not determined".into()));
        let mut change = FwChange::default();
        let fresh = match &path {
            // R-2: the version is read again at the reload's turn; the
            // reload runs on this session (no new connection, no reconnect).
            PathState::Known(p) if p.loopback => {
                let mut q = p.clone();
                q.loopback_reload_measured =
                    p.loopback_reload_measured && self.risk_loopback_reload_ok();
                PathState::Known(q)
            }
            PathState::Known(p) if !p.loopback => {
                let ifaces = p.ifaces.clone();
                let perm = self.risk_firewalld_facts(&ifaces, true);
                let mut q = p.clone();
                q.perm_zone = super::path::zone_of(p, &perm);
                if let super::path::ZoneState::Known { zone, .. } = &q.perm_zone {
                    change.zone = Some(zone.clone());
                    change.permanent_allows = self.risk_permanent_zone_allows(zone, p.server_port);
                }
                super::path::permanent_view(&PathState::Known(q))
            }
            other => other.clone(),
        };
        let dynamic = rules::firewalld(item.rule, &fresh, &change);
        let mut record = RiskRecord {
            id: key.clone(),
            type_: "handler".into(),
            class: item.class,
            enforced: true,
            dynamic: dynamic.label().to_string(),
            reason: match &dynamic {
                Dynamic::Affects(w) | Dynamic::Unknown(w) => Some(w.clone()),
                _ => None,
            },
            change_digest: None,
            approved: false,
            steps: vec![_op.to_string()],
            desired: Default::default(),
        };
        let approved = self
            .risk
            .ctx
            .as_ref()
            .and_then(|c| c.approval.as_ref())
            .and_then(|a| a["resources"].as_array())
            .is_some_and(|r| r.iter().any(|x| x == key.as_str()));
        record.approved = approved;
        match rules::decide(item.class, &dynamic, approved, Recovery::None, false) {
            rules::Decision::Proceed => {
                self.risk_push(record);
                Ok(())
            }
            rules::Decision::Guarded(_) | rules::Decision::Refuse(_) => {
                let why = record.reason.clone().unwrap_or_default();
                record.dynamic = format!("{} (refused)", dynamic.label());
                self.risk_push(record);
                Err(SinterError::apply(format!(
                    "handler {}: connection-risk control refused the reload ({}): {}; nothing was run",
                    h.id,
                    dynamic.label(),
                    if h.sensitive { "[redacted]".to_string() } else { why }
                )))
            }
        }
    }
}

/// The content object of a host's plan (DESIGN §43.4), from what plan or
/// the apply preflight produced. Every value derived from resource content
/// is keyed with the controller key.
pub fn content_object(
    store: &Store,
    key: &[u8],
    host: &str,
    model: &crate::model::Model,
    report: &crate::engine::RunReport,
    log: &RiskLog,
) -> J {
    // v1.18.0 AB1 (S2-2): every resource in the typed canonical form with
    // every frozen identifier ([`crate::approved_plan::frozen_part`], the
    // same declared part the applied digest starts from). A value that
    // cannot be canonicalised is marked; such a resource has no applied
    // digest and is never run on the approval path.
    let model_repr: Vec<J> = model
        .resources
        .iter()
        .map(|r| {
            crate::approved_plan::frozen_part(r)
                .unwrap_or_else(|_| json!({"id": r.id, "type": r.type_, "unbindable": true}))
        })
        .collect();
    let mut declared = json!({"resources": model_repr, "handlers": model.handlers.iter().map(|h| format!("{:?}", (&h.id, &h.kind, &h.service, &h.action, &h.command, &h.plugin_op))).collect::<Vec<_>>()});
    // Who can read the encrypted backups (DESIGN §40.13).
    if !model.backup_recipients.is_empty() {
        declared["backup_recipients"] = json!(model.backup_recipients);
    }
    let model_digest = store.keyed(key, &declared);
    let inputs_by_id: std::collections::BTreeMap<String, String> = report
        .resource_inputs
        .iter()
        .map(|(id, i)| (id.clone(), i.keyed_digest(key)))
        .collect();
    let plan = crate::approved_plan::plan_entries(
        report,
        &inputs_by_id,
        crate::approved_plan::BindingKind::Keyed,
    );
    let resources: Vec<J> = report
        .resources
        .iter()
        .zip(&plan)
        .map(|(r, entry)| {
            let risk = log.records.iter().rev().find(|x| x.id == r.id);
            // F4 §11.5: the facts this resource references (names only) and
            // the keyed digest of what it read of them when it was
            // evaluated (`null`: never evaluated).
            // v1.18.0 W1: and a marker for each value an approval cannot
            // bind, so that `sinter approve`, which never sees the recipe,
            // refuses it too (`facts::binding_markers`).
            let fact_refs: Vec<String> = model
                .resources
                .iter()
                .find(|m| m.id == r.id)
                .map(|m| {
                    let mut v: Vec<String> = m.fact_refs.all().into_iter().collect();
                    v.extend(crate::facts::binding_markers(m));
                    v
                })
                .unwrap_or_default();
            let inputs_digest = report
                .resource_inputs
                .get(&r.id)
                .map(|i| J::String(i.keyed_digest(key)))
                .unwrap_or(J::Null);
            json!({
                "fact_refs": fact_refs,
                "inputs_digest": inputs_digest,
                "id": r.id,
                "type": r.type_,
                "change": r.change.label(),
                "unknown": r.unknown,
                "disposition": r.disposition.label(),
                "execution": r.execution.label(),
                "applied_digest": entry["applied_digest"],
                "diff_digest": store.keyed(key, &J::String(format!("{:?}", r.diff))),
                "class": risk.map(|x| x.class.label()).unwrap_or("-"),
                "dynamic": risk.map(|x| x.dynamic.clone()).unwrap_or_default(),
                "change_digest": risk.and_then(|x| x.change_digest.clone()),
                "steps": risk.map(|x| x.steps.clone()).unwrap_or_default(),
                "desired": risk.map(|x| json!(x.desired)).unwrap_or(J::Null),
            })
        })
        .collect();
    let mut content = json!({
        "sinter_version": env!("CARGO_PKG_VERSION"),
        "host": host,
        "target": {
            "ssh_user": log.ssh_user,
            "sudo": log.sudo,
            "host_key_sha256": log.host_key_sha256,
        },
        "model_digest": model_digest,
        "inputs_schema": crate::facts::INPUTS_SCHEMA,
        "resources": resources,
        // v1.18.0 AB1 (S2-1, S2-3): the per-resource approved plan the
        // apply is checked against before each change, and the handlers
        // the plan would run.
        "plan_schema": crate::approved_plan::PLAN_SCHEMA,
        "plan": plan,
        "handlers_pending": report.handlers_pending,
    });
    // v1.22.0 P2A-01: `--install-weak-deps`, only when given (every other
    // request is unchanged), so the approver sees it and the apply's re-plan
    // with another value has another content digest (it stops before any
    // change). The applied digests bind it per resource as well.
    if let Some(v) = report.install_weak_deps_cli {
        content["install_weak_deps"] = json!({"command_line": v});
    }
    content
}
