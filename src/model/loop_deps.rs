//! `depends_on: [<loop id>]` (v1.20.0; DESIGN §6): a dependency on every
//! instance of a loop. The loop id is replaced by the ids of its instances,
//! in the order of the items, before anything else looks at the
//! dependencies, so ordering, skips, failures, plans and approvals see plain
//! resource ids and nothing else changes for them. `allow_skipped` follows
//! its entry. A recipe that names no loop id is not touched.
//!
//! The loop id stands for nothing else: `resources.<loop id>` and a backup's
//! `resources` keep their meaning.

use super::*;

/// Most dependencies one load may get from loop ids, counted before any is
/// copied and before duplicates are removed (v1.20.0, D-02). Ids written one
/// by one are not counted: what loaded before still does.
pub const MAX_LOOP_DEPENDENCIES: usize = 65_536;

/// Most bytes of ids those dependencies may copy (an id has no length limit
/// of its own).
pub const MAX_LOOP_DEPENDENCY_BYTES: usize = 16 * 1024 * 1024;

/// What a loop id stands for.
#[derive(Clone, Default)]
pub(super) struct LoopIds {
    ids: Vec<String>,
    bytes: usize,
    /// How many loops are written with this id.
    declared: usize,
}

impl LoopIds {
    pub(super) fn add(&mut self, ids: impl IntoIterator<Item = String>) {
        self.declared += 1;
        for id in ids {
            self.bytes = self.bytes.saturating_add(id.len());
            self.ids.push(id);
        }
    }
}

fn shown(id: &str) -> String {
    crate::diff::sanitize_line(id).to_string()
}

/// Replace the loop ids in `depends_on` and `allow_skipped` of every
/// resource. Returns the notes about loops without items.
pub(super) fn expand(state: &mut LoadState) -> Result<Vec<String>> {
    let loops = std::mem::take(&mut state.loops);
    let names_loop = |deps: &[String]| deps.iter().any(|d| loops.contains_key(d));
    if !state.declarations.iter().any(|d| names_loop(&d.depends_on)) {
        return Ok(Vec::new());
    }
    check_unambiguous(state, &loops)?;
    check_declared_cycles(&state.declarations)?;

    // Count first, copy later.
    let (mut edges, mut bytes) = (0usize, 0usize);
    for r in &state.resources {
        for l in r.depends_on.iter().filter_map(|d| loops.get(d)) {
            edges = edges.saturating_add(l.ids.len());
            bytes = bytes.saturating_add(l.bytes);
            if edges > MAX_LOOP_DEPENDENCIES || bytes > MAX_LOOP_DEPENDENCY_BYTES {
                return Err(SinterError::schema(format!(
                    "{}: loop_dependency_limit: the loop ids in depends_on stand for more than \
                     {} dependencies or {} bytes of ids in this recipe (every instance of a \
                     loop depends on every instance of the loop it names); put one resource \
                     between the two loops, or name the instances that are needed",
                    shown(&r.id),
                    MAX_LOOP_DEPENDENCIES,
                    MAX_LOOP_DEPENDENCY_BYTES
                )));
            }
        }
    }
    for r in state.resources.iter_mut() {
        if names_loop(&r.depends_on) {
            expand_one(r, &loops)?;
        }
    }
    let mut notes = Vec::new();
    for d in state.declarations.iter().filter(|d| d.instances > 0) {
        for dep in &d.depends_on {
            if loops.get(dep).is_some_and(|l| l.ids.is_empty()) {
                notes.push(format!(
                    "{}: depends_on names the loop {}, which has no items; the dependency \
                     counts as satisfied",
                    shown(&d.id),
                    shown(dep)
                ));
            }
        }
    }
    Ok(notes)
}

fn expand_one(r: &mut RawResource, loops: &BTreeMap<String, LoopIds>) -> Result<()> {
    // Id -> whether its skip is allowed. An instance written on its own and
    // through its loop must say the same: neither may weaken the other.
    let mut seen: HashMap<&str, bool> = HashMap::new();
    let mut order: Vec<&str> = Vec::new();
    for dep in &r.depends_on {
        let allowed = r.allow_skipped.contains(dep);
        let ids: &[String] = match loops.get(dep) {
            Some(l) => &l.ids,
            None => std::slice::from_ref(dep),
        };
        for id in ids {
            match seen.insert(id, allowed) {
                None => order.push(id),
                Some(before) if before == allowed => {}
                Some(_) => {
                    return Err(SinterError::schema(format!(
                        "{}: depends_on: {} is listed on its own and through its loop, and only \
                         one of them has allow_skipped",
                        shown(&r.id),
                        shown(id)
                    )))
                }
            }
        }
    }
    let depends_on: Vec<String> = order.iter().map(|s| s.to_string()).collect();
    let allow_skipped = order
        .iter()
        .filter(|s| seen[**s])
        .map(|s| s.to_string())
        .collect();
    r.depends_on = depends_on;
    r.allow_skipped = allow_skipped;
    Ok(())
}

/// A loop id that a dependency names must stand for exactly one loop.
fn check_unambiguous(state: &LoadState, loops: &BTreeMap<String, LoopIds>) -> Result<()> {
    let ids: HashSet<&str> = state.resources.iter().map(|r| r.id.as_str()).collect();
    for d in &state.declarations {
        for dep in &d.depends_on {
            let Some(l) = loops.get(dep) else { continue };
            if l.declared > 1 || ids.contains(dep.as_str()) {
                return Err(SinterError::schema(format!(
                    "{}: depends_on: {} is the id of a loop and of another resource; use \
                     different ids",
                    shown(&d.id),
                    shown(dep)
                )));
            }
        }
    }
    Ok(())
}

/// The dependencies as written must have no cycle, also through a loop
/// without items, which would hide it once expanded. A loop that depends on
/// itself is the shortest one. Every instance of a loop has the same
/// dependencies, so this refuses no recipe whose loops have items and that
/// the check of the instances accepts.
fn check_declared_cycles(declarations: &[Declaration]) -> Result<()> {
    let mut node: HashMap<String, usize> = HashMap::new();
    for (i, d) in declarations.iter().enumerate() {
        node.insert(d.id.clone(), i);
        if d.is_loop {
            for n in 0..d.instances {
                node.insert(format!("{}[{}]", d.id, n), i);
            }
        }
    }
    let mut waiting = vec![0usize; declarations.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); declarations.len()];
    for (i, d) in declarations.iter().enumerate() {
        // An unknown id is refused by `validate_declarations`.
        let targets: BTreeSet<usize> = d
            .depends_on
            .iter()
            .filter_map(|dep| node.get(dep).copied())
            .collect();
        if targets.contains(&i) {
            return Err(SinterError::schema(format!(
                "{}: depends_on names the resource itself",
                shown(&d.id)
            )));
        }
        waiting[i] = targets.len();
        for t in targets {
            dependents[t].push(i);
        }
    }
    let mut ready: Vec<usize> = (0..waiting.len()).filter(|i| waiting[*i] == 0).collect();
    let mut done = 0;
    while let Some(i) = ready.pop() {
        done += 1;
        for &d in &dependents[i] {
            waiting[d] -= 1;
            if waiting[d] == 0 {
                ready.push(d);
            }
        }
    }
    if done < declarations.len() {
        // Some of these are on the cycle, the others depend on it; following
        // an unfinished dependency from any of them ends on the cycle.
        let mut at = (0..waiting.len()).find(|i| waiting[*i] > 0).unwrap_or(0);
        let mut seen = HashSet::new();
        while seen.insert(at) {
            let next = declarations[at]
                .depends_on
                .iter()
                .filter_map(|dep| node.get(dep).copied())
                .find(|t| waiting[*t] > 0);
            match next {
                Some(t) => at = t,
                None => break,
            }
        }
        return Err(SinterError::schema(format!(
            "dependency cycle detected involving {}",
            shown(&declarations[at].id)
        )));
    }
    Ok(())
}
