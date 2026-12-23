//! `sinter plugin permit|unpermit` and `sinter plugin publisher
//! add|list|revoke|rotate` (v1.19.0 G-1 S6; G-CLI-SPEC §6-§7; R4-D1 (a),
//! R4-D2, R4-OQ-A). A child of [`super`]: the same plan / lock / re-plan /
//! single-commit protocol, with no data file written.

use super::*;

// ---------------------------------------------------------------------------
// permit / unpermit (L3 only)
// ---------------------------------------------------------------------------

/// Plan `permit` (add mutate operations) or `unpermit` (remove them; `all`
/// removes every one). Only L3 of the pin's tuple changes; L2 and the pin
/// stay. A revoked key refuses.
pub fn plan_permit(
    spec: &RootSpec,
    t: &PluginRef,
    dev: bool,
    add: bool,
    ops: &[String],
    ops_for: &[String],
    all: bool,
) -> Result<StorePlan> {
    let kind = if dev { Kind::Dev } else { Kind::ThirdParty };
    let state = read_state(spec)?;
    if !dev
        && state
            .trust
            .plugins
            .contains_key(&(t.id.clone(), t.version.clone()))
    {
        return Err(refuse(format!(
            "{}@{} is a trust.toml plugin: permit and unpermit change only third-party and development plugins (edit trust.toml, or remove and install it again)",
            t.id, t.version
        )));
    }
    let snap = state.snap(kind);
    let adm = admit(&snap.store, kind, &t.id, &t.version)?.ok_or_else(|| {
        refuse(format!(
            "{}@{} is not installed in {}",
            t.id,
            t.version,
            store_name(kind)
        ))
    })?;
    let PluginData::Programs(catalog, plugin) = installed_data(spec, kind, adm.pin)? else {
        return Err(refuse(format!(
            "{}@{} is an external API plugin: this Sinter cannot run its operations, so there is nothing to {} yet; nothing was changed",
            t.id,
            t.version,
            if add { "permit" } else { "unpermit" }
        )));
    };
    // permit adds to a grant only when the grant agrees with the installed
    // catalog the way the loader checks it (G1-M08): an inconsistent grant
    // is never rewritten into a consistent one. unpermit only removes: the
    // operations it keeps are kept as recorded (an inconsistent grant stays
    // inconsistent, and `unpermit --all` removes it).
    if add {
        check_against_catalog(&adm, &catalog).map_err(|e| {
            refuse(format!(
                "{}; permit does not rewrite it (run `sinter plugin unpermit {}@{} --all`, then permit the operations again)",
                e.message, t.id, t.version
            ))
        })?;
    }
    let command = if add { "permit" } else { "unpermit" };
    let mut r = TpReport::new(command, Some(spec.shown()), false);
    r.plugin = Some(format!("{}@{}", t.id, t.version));
    r.tier = Some(kind_tier(kind));
    r.store = Some(store_name(kind));
    let have: BTreeSet<String> = adm
        .grant
        .map(|g| g.ops.iter().map(|o| o.op.clone()).collect())
        .unwrap_or_default();
    let target: BTreeSet<String> = if add {
        if ops.is_empty() && ops_for.is_empty() {
            return Err(refuse(
                "permit needs --allow-mutate OP or --allow-mutate-for TYPE",
            ));
        }
        let w = wanted_mutate(&catalog, &plugin, ops, ops_for)?;
        have.union(&w).cloned().collect()
    } else {
        if all {
            BTreeSet::new()
        } else {
            if ops.is_empty() {
                return Err(refuse("unpermit needs the operations to remove, or --all"));
            }
            for o in ops {
                if !have.contains(o) {
                    return Err(refuse(format!("{} is not allowed now", o)));
                }
            }
            have.difference(&ops.iter().cloned().collect())
                .cloned()
                .collect()
        }
    };
    let mut next = snap.store.clone();
    let pin = adm.pin.clone();
    // An operation already granted keeps its recorded definition digest; a
    // new one gets the digest of the installed catalog's definition.
    let recorded: BTreeMap<String, GrantedOp> = adm
        .grant
        .map(|g| g.ops.iter().map(|o| (o.op.clone(), o.clone())).collect())
        .unwrap_or_default();
    let mut ops: Vec<GrantedOp> = Vec::new();
    for o in in_order(&catalog, &target) {
        ops.push(match recorded.get(&o) {
            Some(r) => r.clone(),
            None => GrantedOp {
                op: o.clone(),
                def_sha256: def_sha256(catalog.op.iter().find(|d| d.id == o).expect("in catalog")),
            },
        });
    }
    // Recorded operations the catalog does not have (only in an
    // inconsistent grant) stay as they are when unpermit keeps them.
    for (o, r) in &recorded {
        if target.contains(o) && !ops.iter().any(|x| &x.op == o) {
            ops.push(r.clone());
        }
    }
    next.mutate_grant
        .retain(|g| !(g.id == t.id && g.version == t.version));
    if !target.is_empty() {
        next.mutate_grant.push(MutateGrant {
            id: pin.id.clone(),
            version: pin.version.clone(),
            catalog_sha256: pin.catalog_sha256.clone(),
            key: pin.key.clone(),
            ops,
            granted_at: tpstore::now(),
            granted_by: GrantedBy::Permit,
        });
    }
    tpstore::to_bytes(&next, kind)?;
    let nothing = target == have;
    r.allowed_mutate = in_order(&catalog, &target);
    let mut text = format!(
        "Plugin {}: {}@{} ({}) in {}\n  Mutate operations allowed for catalog {}@{} (sha256 {}):\n",
        command,
        t.id,
        t.version,
        kind_tier(kind),
        spec.shown(),
        t.id,
        t.version,
        pin.catalog_sha256
    );
    for o in in_order(&catalog, &target) {
        let d = catalog.op.iter().find(|d| d.id == o).expect("in catalog");
        text.push_str(&format!(
            "    {}   {} {}\n",
            o,
            d.program.escape_debug(),
            d.argv.join(" ").escape_debug()
        ));
    }
    if target.is_empty() {
        text.push_str("    none (audit only)\n");
    }
    if nothing {
        text.push_str("  unchanged; nothing to do\n");
    } else {
        r.store_change = "replace the [[mutate_grant]] of this tuple".into();
        text.push_str(&format!(
            "  {}: {} (previous content kept in {}.prev)\n",
            store_name(kind),
            r.store_change,
            kind.file()
        ));
    }
    r.plan_text = text;
    Ok(StorePlan {
        kind,
        report: r,
        stale: Vec::new(),
        next,
        state_fp: state.fingerprint(),
        nothing_to_do: nothing,
        what: if add {
            "allow these mutate operations"
        } else {
            "remove these mutate permissions"
        },
    })
}

// ---------------------------------------------------------------------------
// publisher add / list / revoke / rotate (signed store only)
// ---------------------------------------------------------------------------

/// Read a one-line OpenSSH public key file (≤16 KiB, a regular file).
///
/// Opened with `O_NONBLOCK`, so that a FIFO (or a device) named here never
/// blocks the command waiting for a writer (G1-N09); the type and size are
/// then checked on the opened descriptor before anything is read. (A
/// symbolic link to a key file is followed: the path is the operator's own
/// argument.)
fn read_pubkey_file(path: &Path) -> Result<(String, String)> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let shown = path.to_string_lossy().escape_debug().to_string();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
    let md = f
        .metadata()
        .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
    if !md.is_file() {
        return Err(refuse(format!("{}: not a regular file", shown)));
    }
    if md.len() > 16 * 1024 {
        return Err(refuse(format!("{}: larger than 16 KiB", shown)));
    }
    let mut buf = Vec::new();
    f.take(16 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| refuse(format!("{}: {}", shown, e.kind())))?;
    if buf.len() > 16 * 1024 {
        return Err(refuse(format!("{}: larger than 16 KiB", shown)));
    }
    let text = std::str::from_utf8(&buf).map_err(|_| refuse(format!("{}: not UTF-8", shown)))?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() != 1 {
        return Err(refuse(format!(
            "{}: one OpenSSH public key line is expected",
            shown
        )));
    }
    let pk = package::parse_public_key(lines[0])?;
    let mut f = lines[0].split_whitespace();
    let canonical = format!("{} {}", f.next().unwrap_or(""), f.next().unwrap_or(""));
    Ok((canonical, openssh_fingerprint(&pk.blob)))
}

fn check_fingerprint(given: Option<&str>, actual: &str, yes: bool) -> Result<()> {
    match given {
        Some(g) if g == actual => Ok(()),
        Some(g) => Err(refuse(format!(
            "--fingerprint {} does not match the key ({}); nothing was changed",
            g.escape_debug(),
            actual
        ))),
        None if yes => Err(refuse(format!(
            "--yes registers a key only together with --fingerprint {} (checked with the publisher through another channel)",
            actual
        ))),
        None => Ok(()),
    }
}

/// `publisher add` and `publisher rotate` (`rotate`: the publisher must have
/// an active key; `retire_old` retires it). Neither approves a catalog or
/// allows an operation; installed packages keep their tuples.
#[allow(clippy::too_many_arguments)]
pub fn plan_publisher_key(
    spec: &RootSpec,
    publisher: &str,
    pubkey_file: &Path,
    fingerprint: Option<&str>,
    yes: bool,
    rotate: bool,
    retire_old: bool,
    from: Option<&str>,
) -> Result<StorePlan> {
    if !crate::sshsig::principal_ok(publisher) {
        return Err(refuse(format!(
            "{}: not a valid publisher id",
            publisher.escape_debug()
        )));
    }
    let state = read_state(spec)?;
    check_no_mixing(&state, Kind::ThirdParty)?;
    let (pubkey, fp) = read_pubkey_file(pubkey_file)?;
    check_fingerprint(fingerprint, &fp, yes)?;
    let info = key_info(&pubkey);
    let snap = &state.signed;
    if let Some(k) = snap
        .store
        .publisher_key
        .iter()
        .find(|k| k.key == info.sha256)
    {
        return Err(refuse(match k.state {
            KeyState::Revoked => format!("{} was revoked; a revoked key is never added again", fp),
            _ => format!("{} is already registered (publisher {})", fp, k.publisher),
        }));
    }
    let mut next = snap.store.clone();
    let now = tpstore::now();
    let mut r = TpReport::new(
        if rotate {
            "publisher rotate"
        } else {
            "publisher add"
        },
        Some(spec.shown()),
        false,
    );
    r.publisher = Some(publisher.to_string());
    r.key = Some(info.clone());
    r.store = Some(STORE);
    let mut text = format!(
        "Plugin publisher {}: {} into {}\n  Publisher   {}\n  Key         {} {}\n  Namespace   {} (plugin packages only; not valid for approvals)\n",
        if rotate { "rotate" } else { "add" },
        publisher,
        spec.shown(),
        publisher,
        info.key_type,
        fp,
        package::NAMESPACE
    );
    if rotate {
        let active: Vec<&PublisherKey> = snap
            .store
            .publisher_key
            .iter()
            .filter(|k| k.publisher == publisher && k.state == KeyState::Active)
            .collect();
        let old = match (active.as_slice(), from) {
            ([], _) => {
                return Err(refuse(format!(
                    "{} has no active key: use `publisher add` (a revoked key is not rotated)",
                    publisher
                )))
            }
            ([k], None) => *k,
            (_, Some(f)) => *active
                .iter()
                .find(|k| k.key == f || openssh_fingerprint_of(&k.pubkey) == f)
                .ok_or_else(|| {
                    refuse(format!(
                        "--key {}: not an active key of {}",
                        f.escape_debug(),
                        publisher
                    ))
                })?,
            (_, None) => {
                return Err(refuse(format!(
                    "{} has {} active keys: name the old one with --key SHA256:...",
                    publisher,
                    active.len()
                )))
            }
        };
        let old_key = old.key.clone();
        next.key_rotation.push(KeyRotation {
            publisher: publisher.into(),
            from: old_key.clone(),
            to: info.sha256.clone(),
            announced_in: "manual".into(),
            confirmed_at: now.clone(),
        });
        if retire_old {
            for k in next.publisher_key.iter_mut().filter(|k| k.key == old_key) {
                k.state = KeyState::Retired;
                k.state_changed_at = now.clone();
            }
        }
        text.push_str(&format!(
            "  Replaces    {}{}\n",
            openssh_fingerprint_of(&old.pubkey),
            if retire_old {
                " (retired: installed packages it signed keep loading; it signs no new install)"
            } else {
                " (stays active)"
            }
        ));
        text.push_str("  Packages signed by the old key keep their approvals; nothing is carried to the new key (R4-D2).\n");
    }
    next.publisher_key.push(PublisherKey {
        publisher: publisher.into(),
        key: info.sha256.clone(),
        pubkey,
        state: KeyState::Active,
        added_at: now.clone(),
        state_changed_at: now,
    });
    tpstore::to_bytes(&next, Kind::ThirdParty)?;
    text.push_str("  Check this fingerprint with the publisher through another channel (website, README, in person).\n  Registering a key lets Sinter check who signed a package. It approves no catalog and allows no operation.\n");
    r.store_change = if rotate {
        "add [[publisher_key]] and [[key_rotation]]".into()
    } else {
        "add [[publisher_key]]".into()
    };
    text.push_str(&format!(
        "  {}: {} (previous content kept in {}.prev)\n",
        STORE, r.store_change, STORE
    ));
    r.plan_text = text;
    Ok(StorePlan {
        kind: Kind::ThirdParty,
        report: r,
        stale: Vec::new(),
        next,
        state_fp: state.fingerprint(),
        nothing_to_do: false,
        what: "register this key",
    })
}

/// `publisher revoke`: the key (or the publisher's only key) becomes
/// `revoked` in one commit; every plugin it signed stops loading from the
/// next run (R4-OQ-A: a run that already loaded it finishes).
pub fn plan_revoke(spec: &RootSpec, publisher: &str, key: Option<&str>) -> Result<StorePlan> {
    let state = read_state(spec)?;
    let snap = &state.signed;
    let keys: Vec<&PublisherKey> = snap
        .store
        .publisher_key
        .iter()
        .filter(|k| {
            k.publisher == publisher
                && k.state != KeyState::Revoked
                && key.is_none_or(|f| k.key == f || openssh_fingerprint_of(&k.pubkey) == f)
        })
        .collect();
    let k = match keys.as_slice() {
        [] => {
            return Err(refuse(format!(
                "{}: no such unrevoked key of this publisher",
                publisher.escape_debug()
            )))
        }
        [k] => *k,
        _ => {
            return Err(refuse(format!(
                "{} has {} keys: name one with --key SHA256:...",
                publisher,
                keys.len()
            )))
        }
    };
    let mut next = snap.store.clone();
    let now = tpstore::now();
    for x in next.publisher_key.iter_mut().filter(|x| x.key == k.key) {
        x.state = KeyState::Revoked;
        x.state_changed_at = now.clone();
    }
    tpstore::to_bytes(&next, Kind::ThirdParty)?;
    let mut r = TpReport::new("publisher revoke", Some(spec.shown()), false);
    r.publisher = Some(publisher.into());
    r.key = Some(key_info(&k.pubkey));
    r.store = Some(STORE);
    r.store_change = "set [[publisher_key]] state = \"revoked\"".into();
    let stopped: Vec<String> = snap
        .store
        .package
        .iter()
        .filter(|p| p.key == k.key)
        .map(|p| format!("{}@{}", p.id, p.version))
        .collect();
    let mut text = format!(
        "Plugin publisher revoke: {} key {} in {}\n",
        publisher,
        openssh_fingerprint_of(&k.pubkey),
        spec.shown()
    );
    if stopped.is_empty() {
        text.push_str("  No installed plugin was signed by this key.\n");
    } else {
        text.push_str(&format!(
            "  These plugins will stop loading (from the next run; a run already started finishes with them): {}\n",
            stopped.join(", ")
        ));
    }
    text.push_str(&format!(
        "  {}: {} (records are kept; previous content kept in {}.prev)\n",
        STORE, r.store_change, STORE
    ));
    r.plan_text = text;
    Ok(StorePlan {
        kind: Kind::ThirdParty,
        report: r,
        stale: Vec::new(),
        next,
        state_fp: state.fingerprint(),
        nothing_to_do: false,
        what: "revoke this key",
    })
}

/// One row of `publisher list`.
#[derive(Debug, Clone, Serialize)]
pub struct PublisherRow {
    pub publisher: String,
    pub key: KeyInfo,
    pub state: KeyState,
    pub added_at: String,
    pub state_changed_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublisherList {
    pub format: u32,
    pub plugin_root: Option<String>,
    pub generation: u64,
    pub keys: Vec<PublisherRow>,
    pub rotations: Vec<KeyRotation>,
}

pub fn publisher_list(spec: &RootSpec) -> Result<PublisherList> {
    let state = read_state(spec)?;
    let s = &state.signed.store;
    Ok(PublisherList {
        format: 1,
        plugin_root: Some(spec.shown()),
        generation: s.generation,
        keys: s
            .publisher_key
            .iter()
            .map(|k| PublisherRow {
                publisher: k.publisher.clone(),
                key: key_info(&k.pubkey),
                state: k.state,
                added_at: k.added_at.clone(),
                state_changed_at: k.state_changed_at.clone(),
            })
            .collect(),
        rotations: s.key_rotation.clone(),
    })
}
