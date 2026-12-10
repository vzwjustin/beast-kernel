//! A local task graph for delegated work.
//!
//! A graph file lists tasks with an id, a role, the task text, the files it is
//! about, the ids it waits for (`after`), and a priority. [`TaskGraph::build`]
//! checks the whole file at submit time: ids, the size of the queue, a
//! dependency that names nothing, a dependency cycle (named in the error), and
//! work that is the same as other work once the text and the file list are
//! normalised. A duplicate is joined to the first task that holds the same work
//! or, when the two wait for different things, refused.
//!
//! A graph can carry a contract for every task (`contract`, or `contract_file`
//! for one kept in a file of the workspace). A task that names its own
//! `[task.contract]` or `contract_file` keeps it; a task that names neither is
//! given the graph's, so it can end verified. A task that names both is refused.
//!
//! The graph is then run by the sub-agent machinery that already exists
//! (`spawn_agent`, see `agents.rs`): [`App::run_task_graph`] makes one parent
//! turn whose calls are the tasks, in priority order, with `id` and `after`
//! set from the graph. For a graph run that machinery starts a task as soon as
//! the tasks it waits for have ended (not after a whole earlier level), the
//! highest priority first among the ready ones, and only when each of them
//! ended verified: a task is verified when the contract check of its sub-agent
//! passes, and one that ends otherwise is unverified and blocks what waits for
//! it. It gives a dependent the applied changes and final messages of what it
//! waited for, splits the parent's budget, and applies the role's narrowed
//! policy. Nothing here starts a child, so a task graph holds no permission of
//! its own: a file cannot name a capability (unknown keys are an error), and
//! the policy still has to grant `spawn_agent`.
//!
//! What this module adds is the file, the admission checks, the order the calls
//! are made in, the `task_graph` event written to the session before the run
//! (the graph, the joined duplicates, and duplicates of tasks an earlier
//! session recorded), and [`diagnose`], which reads the end state of a run and
//! names every task that never ran and why, including a set of tasks that wait
//! for each other.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use beast_kernel::{
    delegation_ceiling, AgentRole, BeastError, ExecutionProfile, Message, Result, Role,
};
use beast_provider::{ScriptCall, ScriptStep};
use beast_store::Store;
use beast_verify::Contract;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_graph::valid_label;
use crate::agents::{self, SPAWN_AGENT};
use crate::App;

/// The size of a queue when the file does not say.
pub const DEFAULT_MAX_QUEUE: usize = 16;
/// The most tasks a graph file may hold, whatever it says.
pub const HARD_MAX_QUEUE: usize = 64;
/// The most characters of a task's result a report carries.
const RESULT_CHARS: usize = 2_000;

/// One task of a graph file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    /// 1 to 32 letters, digits, `-` or `_`; unique in the file.
    pub id: String,
    pub role: AgentRole,
    pub task: String,
    /// Files the task is about. Listed in the task the sub-agent sees.
    #[serde(default)]
    pub files: Vec<String>,
    /// Ids of the tasks that must end done first.
    #[serde(default)]
    pub after: Vec<String>,
    /// Higher runs first among tasks that can start together. Default 0.
    #[serde(default)]
    pub priority: i64,
    /// A scripted run for the mock provider, for tests and demonstrations.
    #[serde(default)]
    pub script: Option<Vec<ScriptStep>>,
    /// What decides that the task is verified: the contract check of its
    /// sub-agent. A task without one cannot end verified.
    #[serde(default)]
    pub contract: Option<Contract>,
    /// The same contract kept in a TOML file, by path from the workspace root
    /// (the path must stay inside the workspace). Not together with `contract`.
    #[serde(default)]
    pub contract_file: Option<String>,
}

/// A graph file: `[[task]]` tables in TOML, or a `task` array in JSON.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphFile {
    /// The most tasks the file may hold. It can only lower the default.
    #[serde(default)]
    pub max_queue: Option<usize>,
    /// The contract of every task that has none of its own (inline here, or
    /// `contract_file`, not both).
    #[serde(default)]
    pub contract: Option<Contract>,
    #[serde(default)]
    pub contract_file: Option<String>,
    #[serde(default, rename = "task", alias = "tasks")]
    pub tasks: Vec<TaskSpec>,
}

/// Read a graph file. `name` decides the format: `.json` is JSON, anything
/// else is TOML.
///
/// # Errors
/// When the text does not parse or holds a key that is not part of the format.
pub fn parse_graph_file(name: &str, text: &str) -> Result<GraphFile> {
    let invalid = |error: String| BeastError::Invalid(format!("task graph {name}: {error}"));
    if name.to_ascii_lowercase().ends_with(".json") {
        serde_json::from_str(text).map_err(|error| invalid(error.to_string()))
    } else {
        toml::from_str(text).map_err(|error| invalid(error.to_string()))
    }
}

/// The task text with case and spacing removed: what makes two tasks the same.
#[must_use]
pub fn normalize_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// A file list in one order: `./` and doubled separators removed, sorted, and
/// with each file once.
#[must_use]
pub fn normalize_files(files: &[String]) -> Vec<String> {
    let mut names: Vec<String> = files
        .iter()
        .map(|file| {
            let slashed = file.trim().replace('\\', "/");
            let parts: Vec<&str> =
                slashed.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
            parts.join("/")
        })
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// What makes two tasks the same work: the role, the text and the files, in
/// their normal form.
fn work_key(role: AgentRole, task: &str, files: &[String]) -> String {
    format!("{role}\n{}\n{}", normalize_text(task), normalize_files(files).join("\u{0}"))
}

/// A task that passed the checks.
#[derive(Clone, Debug)]
pub struct Task {
    pub id: String,
    pub role: AgentRole,
    /// The text the sub-agent is given: the task, then the files.
    pub text: String,
    pub files: Vec<String>,
    /// Places in [`TaskGraph::tasks`] of the tasks this one waits for.
    pub after: Vec<usize>,
    pub priority: i64,
    pub script: Option<Vec<ScriptStep>>,
    pub contract: Option<Contract>,
}

/// A task of the file that was joined to another because it is the same work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Joined {
    pub id: String,
    pub into: String,
}

/// A task graph that passed submit-time checks. Its dependencies cannot form a
/// cycle and every `after` names a task of the graph.
#[derive(Clone, Debug)]
pub struct TaskGraph {
    tasks: Vec<Task>,
    joined: Vec<Joined>,
}

impl TaskGraph {
    /// Check `specs` and make the graph.
    ///
    /// # Errors
    /// `Invalid`, naming the task, for: no tasks, more than `max_queue`, a bad
    /// or repeated id, an empty task, an `after` that names nothing or the task
    /// itself or work the task repeats, a dependency cycle (written
    /// `a -> b -> a`), and a duplicate that waits for different tasks than the
    /// task it repeats.
    pub fn build(specs: Vec<TaskSpec>, max_queue: usize) -> Result<Self> {
        let bad = |text: String| BeastError::Invalid(format!("task graph: {text}"));
        if specs.is_empty() {
            return Err(bad("it has no tasks".into()));
        }
        let limit = max_queue.min(HARD_MAX_QUEUE);
        if specs.len() > limit {
            return Err(bad(format!(
                "it holds {} tasks and the queue holds at most {limit}",
                specs.len()
            )));
        }
        let mut position: HashMap<&str, usize> = HashMap::new();
        for (at, spec) in specs.iter().enumerate() {
            if !valid_label(&spec.id) {
                return Err(bad(format!(
                    "task id `{}` must be 1 to 32 letters, digits, - or _",
                    spec.id
                )));
            }
            if position.insert(spec.id.as_str(), at).is_some() {
                return Err(bad(format!("the id `{}` is used by more than one task", spec.id)));
            }
            if spec.task.trim().is_empty() {
                return Err(bad(format!("task `{}` has an empty task text", spec.id)));
            }
        }

        // The same work: the first task that holds it keeps it.
        let keys: Vec<String> =
            specs.iter().map(|spec| work_key(spec.role, &spec.task, &spec.files)).collect();
        let mut holder: HashMap<&str, usize> = HashMap::new();
        let canonical: Vec<usize> = keys
            .iter()
            .enumerate()
            .map(|(at, key)| *holder.entry(key.as_str()).or_insert(at))
            .collect();

        // What each task waits for, as places of canonical tasks.
        let mut waits: Vec<Vec<usize>> = Vec::with_capacity(specs.len());
        for (at, spec) in specs.iter().enumerate() {
            let mut deps: Vec<usize> = Vec::new();
            for name in &spec.after {
                let Some(&named) = position.get(name.as_str()) else {
                    let ids: Vec<&str> = specs.iter().map(|spec| spec.id.as_str()).collect();
                    return Err(bad(format!(
                        "task `{}` waits for `{name}`, which is not a task of the graph (tasks: {})",
                        spec.id,
                        ids.join(", ")
                    )));
                };
                if named == at {
                    return Err(bad(format!("task `{}` waits for itself", spec.id)));
                }
                let target = canonical[named];
                if target == canonical[at] {
                    return Err(bad(format!(
                        "task `{}` waits for `{name}`, which is the same work as `{}`",
                        spec.id, spec.id
                    )));
                }
                if !deps.contains(&target) {
                    deps.push(target);
                }
            }
            waits.push(deps);
        }
        let mut joined = Vec::new();
        for at in 0..specs.len() {
            let first = canonical[at];
            if first == at {
                continue;
            }
            let (mut mine, mut theirs) = (waits[at].clone(), waits[first].clone());
            mine.sort_unstable();
            theirs.sort_unstable();
            if specs[at].contract != specs[first].contract {
                return Err(bad(format!(
                    "task `{}` repeats the work of task `{}` (same role, task and files) but has \
                     a different contract; give them the same contract or change the work",
                    specs[at].id, specs[first].id
                )));
            }
            if mine != theirs {
                let names = |deps: &[usize]| {
                    if deps.is_empty() {
                        "nothing".to_string()
                    } else {
                        deps.iter()
                            .map(|&d| format!("`{}`", specs[d].id))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                };
                return Err(bad(format!(
                    "task `{}` repeats the work of task `{}` (same role, task and files) but \
                     waits for {} where `{}` waits for {}; make them wait for the same tasks or \
                     change the work",
                    specs[at].id,
                    specs[first].id,
                    names(&mine),
                    specs[first].id,
                    names(&theirs)
                )));
            }
            joined.push(Joined { id: specs[at].id.clone(), into: specs[first].id.clone() });
        }

        // The tasks that stay, in file order, and where each canonical task went.
        let kept: Vec<usize> = (0..specs.len()).filter(|&at| canonical[at] == at).collect();
        let place: HashMap<usize, usize> =
            kept.iter().enumerate().map(|(new, &old)| (old, new)).collect();
        // A duplicate runs at the highest priority any of its copies asked for.
        let mut priority: Vec<i64> = kept.iter().map(|&old| specs[old].priority).collect();
        for at in 0..specs.len() {
            if let Some(&new) = place.get(&canonical[at]) {
                priority[new] = priority[new].max(specs[at].priority);
            }
        }
        let mut tasks: Vec<Task> = Vec::with_capacity(kept.len());
        for (new, &old) in kept.iter().enumerate() {
            let spec = &specs[old];
            let files = normalize_files(&spec.files);
            let mut text = spec.task.trim().to_string();
            if !files.is_empty() {
                text.push_str(&format!("\n\nFiles: {}", files.join(", ")));
            }
            tasks.push(Task {
                id: spec.id.clone(),
                role: spec.role,
                text,
                files,
                after: waits[old].iter().filter_map(|dep| place.get(dep).copied()).collect(),
                priority: priority[new],
                script: spec.script.clone(),
                contract: spec.contract.clone(),
            });
        }
        let ids: Vec<&str> = tasks.iter().map(|task| task.id.as_str()).collect();
        let edges: Vec<Vec<usize>> = tasks.iter().map(|task| task.after.clone()).collect();
        if let Some(cycle) = find_cycle(&edges) {
            let mut names: Vec<&str> = cycle.iter().map(|&at| ids[at]).collect();
            names.push(names[0]);
            return Err(bad(format!("a dependency cycle: {}", names.join(" -> "))));
        }
        Ok(Self { tasks, joined })
    }

    /// Read `file` and make the graph, with the queue limit the file asks for.
    /// `workspace` is where a `contract_file` path is read from.
    ///
    /// # Errors
    /// As [`parse_graph_file`] and [`TaskGraph::build`], and `Invalid` for a
    /// contract that is given twice, a contract file that is outside the
    /// workspace, cannot be read or is not a contract.
    pub fn from_file(name: &str, text: &str, workspace: &Path) -> Result<Self> {
        let mut file = parse_graph_file(name, text)?;
        let limit = file.max_queue.unwrap_or(DEFAULT_MAX_QUEUE);
        let shared = contract_of(
            "the graph",
            file.contract.take(),
            file.contract_file.as_deref(),
            workspace,
        )?;
        for spec in &mut file.tasks {
            let own = contract_of(
                &format!("task `{}`", spec.id),
                spec.contract.take(),
                spec.contract_file.as_deref(),
                workspace,
            )?;
            spec.contract = own.or_else(|| shared.clone());
        }
        Self::build(file.tasks, limit)
    }

    #[must_use]
    pub fn tasks(&self) -> &[Task] {
        &self.tasks
    }

    /// The tasks of the file that were joined to another, in file order.
    #[must_use]
    pub fn joined(&self) -> &[Joined] {
        &self.joined
    }

    /// The tasks levelled by what they wait for: wave 0 waits for nothing and
    /// each later wave waits only for earlier ones. Within a wave the higher
    /// priority comes first, then file order. A level is a way to read the
    /// graph: the scheduler does not start a level together.
    #[must_use]
    pub fn waves(&self) -> Vec<Vec<usize>> {
        let mut level: Vec<Option<usize>> = vec![None; self.tasks.len()];
        let mut left: Vec<usize> = (0..self.tasks.len()).collect();
        while !left.is_empty() {
            let before = left.len();
            left.retain(|&at| {
                let below: Option<Vec<usize>> =
                    self.tasks[at].after.iter().map(|&dep| level[dep]).collect();
                match below {
                    Some(levels) => {
                        level[at] = Some(levels.into_iter().max().map_or(0, |top| top + 1));
                        false
                    }
                    None => true,
                }
            });
            // `build` refused every cycle, so something is always placed.
            if left.len() == before {
                break;
            }
        }
        let top = level.iter().flatten().max().copied().map_or(0, |top| top + 1);
        let mut waves: Vec<Vec<usize>> = vec![Vec::new(); top];
        for (at, wave) in level.iter().enumerate() {
            if let Some(wave) = wave {
                waves[*wave].push(at);
            }
        }
        for wave in &mut waves {
            wave.sort_by_key(|&at| (std::cmp::Reverse(self.tasks[at].priority), at));
        }
        waves
    }

    /// The order the tasks are handed to the scheduler: higher priority first,
    /// then file order. The scheduler starts the first of these whose
    /// dependencies have ended whenever a place is free, so this is the order
    /// among ready tasks on any level.
    #[must_use]
    pub fn order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.tasks.len()).collect();
        order.sort_by_key(|&at| (std::cmp::Reverse(self.tasks[at].priority), at));
        order
    }
}

/// The contract `whose` names: the inline one, or the one in `path` (relative to
/// `workspace`, kept inside it). `None` when it names neither.
fn contract_of(
    whose: &str,
    inline: Option<Contract>,
    path: Option<&str>,
    workspace: &Path,
) -> Result<Option<Contract>> {
    let bad = |text: String| BeastError::Invalid(format!("task graph: {whose} {text}"));
    let Some(path) = path else { return Ok(inline) };
    if inline.is_some() {
        return Err(bad("has both a contract and a contract_file; give one".into()));
    }
    let full = beast_kernel::resolve_in_workspace(workspace, Path::new(path))
        .map_err(|error| bad(format!("names contract_file `{path}`, which is refused: {error}")))?;
    let text = std::fs::read_to_string(&full).map_err(|error| {
        bad(format!("names contract_file `{path}`, which cannot be read: {error}"))
    })?;
    beast_verify::load_contract(&text).map(Some).map_err(|error| {
        bad(format!("names contract_file `{path}`, which is not a contract: {error}"))
    })
}

/// What makes a task the same instruction as another in a later run: a digest
/// of its role and its text (with the files it names), in normal form.
pub(crate) fn instruction_hash(role: AgentRole, text: &str) -> String {
    crate::fingerprint(work_key(role, text, &[]).as_bytes())
}

/// A digest of a contract, so that a task is only the same as one with the same check.
pub(crate) fn contract_hash(contract: &Contract) -> String {
    crate::fingerprint(serde_json::to_string(contract).unwrap_or_default().as_bytes())
}

/// The verified result of an earlier task that an identical task may reuse.
pub(crate) struct Reusable {
    pub session: String,
    pub task: String,
    /// Its final message, as the earlier session stored it.
    pub summary: String,
}

/// The most recent task of an earlier session's graph in `workspace` that had
/// the same instruction and the same contract as `work` and `contract` (see
/// [`instruction_hash`] and [`contract_hash`]) and ended verified. `current`, the
/// session asking, is not looked at.
pub(crate) fn earlier_verified(
    store: &Store,
    workspace: &str,
    current: &str,
    work: &str,
    contract: &str,
) -> Result<Option<Reusable>> {
    for session in store.sessions_in_workspace(workspace)?.iter().rev() {
        if session.id == current
            || !store.event_kind_counts(&session.id)?.iter().any(|(kind, _)| kind == "task_graph")
        {
            continue;
        }
        let events = store.events(&session.id)?;
        let same: Vec<&str> = events
            .iter()
            .filter(|event| event.kind == "task_graph")
            .flat_map(|event| event.payload["tasks"].as_array().into_iter().flatten())
            .filter(|task| task["work"] == work && task["contract_hash"] == contract)
            .filter_map(|task| task["id"].as_str())
            .collect();
        for id in same {
            let agent = events
                .iter()
                .find(|event| event.kind == "agent_spawned" && event.payload["label"] == id)
                .and_then(|event| event.payload["agent"].as_str());
            let ended = events.iter().find(|event| {
                event.kind == "agent_finished"
                    && agent.is_some_and(|agent| event.payload["agent"] == agent)
                    && event.payload["state"] == "done"
                    && event.payload["status"] == "verified"
            });
            if let Some(ended) = ended {
                return Ok(Some(Reusable {
                    session: session.id.clone(),
                    task: id.to_string(),
                    summary: ended.payload["summary"]
                        .as_str()
                        .unwrap_or("(the earlier session did not store a final message)")
                        .to_string(),
                }));
            }
        }
    }
    Ok(None)
}

/// A cycle in `edges` (`edges[i]` is what `i` waits for), as the places on it
/// starting at the lowest, or `None`. Deterministic: starts are tried in order.
fn find_cycle(edges: &[Vec<usize>]) -> Option<Vec<usize>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Open,
        Active,
        Done,
    }
    fn visit(
        at: usize,
        edges: &[Vec<usize>],
        mark: &mut [Mark],
        path: &mut Vec<usize>,
    ) -> Option<Vec<usize>> {
        mark[at] = Mark::Active;
        path.push(at);
        for &next in &edges[at] {
            match mark[next] {
                Mark::Active => {
                    let from = path.iter().position(|&seen| seen == next).unwrap_or(0);
                    let mut cycle = path[from..].to_vec();
                    let lowest = cycle
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, node)| **node)
                        .map_or(0, |(place, _)| place);
                    cycle.rotate_left(lowest);
                    return Some(cycle);
                }
                Mark::Open => {
                    if let Some(found) = visit(next, edges, mark, path) {
                        return Some(found);
                    }
                }
                Mark::Done => {}
            }
        }
        path.pop();
        mark[at] = Mark::Done;
        None
    }
    let mut mark = vec![Mark::Open; edges.len()];
    for start in 0..edges.len() {
        if mark[start] == Mark::Open {
            if let Some(cycle) = visit(start, edges, &mut mark, &mut Vec::new()) {
                return Some(cycle);
            }
        }
    }
    None
}

// ---- reading what happened ----

/// How far a task got, as [`diagnose`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeState {
    /// Ended done.
    Done,
    /// Ran and did not end done, with the reason.
    Failed(String),
    /// Ended, but no contract check passed for it, with the reason.
    Unverified(String),
    /// Never started, with the reason it was given.
    Refused(String),
    /// Never started and nothing says why.
    Waiting,
}

/// One task for [`diagnose`]: its id, what it waits for, and how far it got.
#[derive(Clone, Debug)]
pub struct Node {
    pub id: String,
    pub after: Vec<String>,
    pub state: NodeState,
}

/// A task that never ran, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stuck {
    pub task: String,
    /// `blocked` (waits for a task that failed or was refused), `deadlock`
    /// (waits, directly or not, on a set of tasks that wait for each other), or
    /// `not_started` (everything it waits for is done and it still did not run).
    pub kind: &'static str,
    pub reason: String,
}

/// Name every task that did not run, with the reason, from the end state of a
/// run. A task that ran, done or failed, is not listed: its own state says what
/// happened to it. A task that was refused for a reason of its own (it waits for
/// nothing that is not done) is not listed either. The reason of a listed task
/// is a chain of waits ending in the task that failed or was refused, or in a
/// cycle. This never waits: it is a pure function of the states.
#[must_use]
pub fn diagnose(nodes: &[Node]) -> Vec<Stuck> {
    let index: HashMap<&str, usize> =
        nodes.iter().enumerate().map(|(at, node)| (node.id.as_str(), at)).collect();
    let unfinished = |at: usize| -> Option<usize> {
        nodes[at]
            .after
            .iter()
            .filter_map(|name| index.get(name.as_str()).copied())
            .find(|&dep| nodes[dep].state != NodeState::Done)
    };
    let mut stuck = Vec::new();
    for (start, node) in nodes.iter().enumerate() {
        if !matches!(node.state, NodeState::Waiting | NodeState::Refused(_)) {
            continue;
        }
        let Some(first) = unfinished(start) else {
            if node.state == NodeState::Waiting {
                stuck.push(Stuck {
                    task: node.id.clone(),
                    kind: "not_started",
                    reason: "everything it waits for is done, but it was never started (the run \
                             ended first)"
                        .into(),
                });
            }
            continue;
        };
        let mut chain = vec![start];
        let mut current = first;
        let verdict = loop {
            if let Some(at) = chain.iter().position(|&seen| seen == current) {
                let mut names: Vec<&str> =
                    chain[at..].iter().map(|&place| nodes[place].id.as_str()).collect();
                names.push(nodes[current].id.as_str());
                break (
                    "deadlock",
                    format!("it waits on tasks that wait for each other: {}", names.join(" -> ")),
                );
            }
            chain.push(current);
            match unfinished(current) {
                Some(next) => current = next,
                None => {
                    let cause = &nodes[current];
                    let how = match &cause.state {
                        NodeState::Failed(why) => format!("failed ({why})"),
                        NodeState::Unverified(why) => format!("was not verified ({why})"),
                        NodeState::Refused(why) => format!("was refused ({why})"),
                        _ => "never started".to_string(),
                    };
                    let path: Vec<&str> =
                        chain.iter().skip(1).map(|&place| nodes[place].id.as_str()).collect();
                    break (
                        "blocked",
                        format!("it waits for `{}`, which {how}", path.join("` -> `")),
                    );
                }
            }
        };
        stuck.push(Stuck { task: node.id.clone(), kind: verdict.0, reason: verdict.1 });
    }
    stuck
}

/// One task as the stored session shows it.
#[derive(Clone, Debug, Serialize)]
pub struct TaskLine {
    pub id: String,
    pub role: String,
    pub after: Vec<String>,
    /// `verified` or `unverified` for a task that ended done in a graph run
    /// (`done` in a session that has no `task_graph` event), `failed`,
    /// `cancelled`, `crashed`, `queued`, `running`, or `refused` for a task that
    /// never got a sub-agent.
    pub state: String,
    /// The id of the task's contract, if the graph gave it one.
    pub contract: Option<String>,
    pub agent: Option<String>,
    /// The sub-agent's own session.
    pub session: Option<String>,
    /// How the sub-agent's run ended; `verified` only when its contract check passed.
    pub status: Option<String>,
    pub verdict: Option<String>,
    pub applied: bool,
    pub files: Vec<String>,
    /// Set when the task was not run: an identical task of an earlier session
    /// (`session` and `task`) had ended verified and the contract still passed.
    pub reused_from: Option<String>,
    /// What the parent was told: the end state, the change, the final message.
    pub result: String,
}

/// What a task-graph session recorded.
#[derive(Clone, Debug, Serialize)]
pub struct TaskReport {
    pub session_id: String,
    /// In the order the tasks were handed over.
    pub tasks: Vec<TaskLine>,
    /// The ids in the order the sub-agents ended.
    pub finished_order: Vec<String>,
    /// Duplicates joined to another task before the run, as the session's
    /// `task_graph` event recorded them.
    pub joined: Vec<Joined>,
    /// Tasks whose work an earlier session's recorded graph already held.
    pub earlier: Vec<EarlierDuplicate>,
    pub stuck: Vec<Stuck>,
    /// Every task ended verified and none is stuck (`done` for a session that
    /// has no `task_graph` event).
    pub complete: bool,
}

/// A task whose role, text and files equal those of a task in an earlier
/// session's graph. It is reported, not skipped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierDuplicate {
    pub task: String,
    pub session: String,
    pub earlier_task: String,
}

/// The payload of the `task_graph` event: the tasks as they will run, the
/// duplicates joined, and the tasks an earlier session in `workspace` recorded
/// the same work for (the most recent such session names it).
fn graph_record(store: &Store, workspace: &str, graph: &TaskGraph) -> Result<Value> {
    let ids = |places: &[usize]| -> Vec<String> {
        places.iter().map(|&at| graph.tasks[at].id.clone()).collect()
    };
    let tasks: Vec<Value> = graph
        .tasks
        .iter()
        .map(|task| {
            json!({
                "id": task.id,
                "role": task.role.as_str(),
                "task": task.text,
                "after": ids(&task.after),
                "priority": task.priority,
                "files": task.files,
                "contract": task.contract.as_ref().map(|contract| contract.id.clone()),
                // The digest lets a later graph find the same work.
                "work": instruction_hash(task.role, &task.text),
                "contract_hash": task.contract.as_ref().map(contract_hash),
            })
        })
        .collect();
    let mut earlier: Vec<EarlierDuplicate> = Vec::new();
    for session in store.sessions_in_workspace(workspace)?.iter().rev() {
        if !store.event_kind_counts(&session.id)?.iter().any(|(kind, _)| kind == "task_graph") {
            continue;
        }
        for event in store.events(&session.id)?.iter().filter(|event| event.kind == "task_graph") {
            for old in event.payload["tasks"].as_array().into_iter().flatten() {
                let Some(work) = old["work"].as_str() else { continue };
                for task in tasks.iter().filter(|task| task["work"] == work) {
                    let name = task["id"].as_str().unwrap_or_default();
                    if earlier.iter().all(|found| found.task != name) {
                        earlier.push(EarlierDuplicate {
                            task: name.to_string(),
                            session: session.id.clone(),
                            earlier_task: old["id"].as_str().unwrap_or_default().to_string(),
                        });
                    }
                }
            }
        }
    }
    Ok(json!({"tasks": tasks, "joined": graph.joined, "earlier": earlier}))
}

fn capped(text: &str, limit: usize) -> String {
    let total = text.chars().count();
    if total <= limit {
        return text.to_string();
    }
    let kept: String = text.chars().take(limit).collect();
    format!("{kept}\n[{} more characters not shown]", total - limit)
}

/// Read the task graph a session ran from its stored events and agent rows.
/// Nothing is run and no model is called.
///
/// # Errors
/// `NotFound` for an unknown session, `Invalid` for a session that made no
/// `spawn_agent` call.
pub fn task_graph_report(store: &Store, session_id: &str) -> Result<TaskReport> {
    store.session(session_id)?;
    let events = store.events(session_id)?;
    // The calls the parent made, in order, and what each was answered.
    let mut calls: Vec<Value> = Vec::new();
    for event in events.iter().filter(|event| event.kind == "model_response") {
        let Some(message) = event.payload.get("message") else { continue };
        let Ok(message) = serde_json::from_value::<Message>(message.clone()) else { continue };
        if message.role != Role::Assistant {
            continue;
        }
        for block in message.blocks {
            if let beast_kernel::ContentBlock::ToolCall { name, arguments, .. } = block {
                if name == SPAWN_AGENT {
                    calls.push(arguments);
                }
            }
        }
    }
    if calls.is_empty() {
        return Err(BeastError::Invalid(format!(
            "session {session_id} made no spawn_agent call, so it ran no task graph"
        )));
    }
    let answers: Vec<&Value> = events
        .iter()
        .filter(|event| event.kind == "tool_result" && event.payload["name"] == SPAWN_AGENT)
        .map(|event| &event.payload)
        .collect();
    let mut agent_of_label: HashMap<String, String> = HashMap::new();
    let mut label_of_agent: HashMap<String, String> = HashMap::new();
    let mut finished: HashMap<String, Value> = HashMap::new();
    let mut finished_order: Vec<String> = Vec::new();
    for event in &events {
        let agent = event.payload["agent"].as_str().unwrap_or_default().to_string();
        match event.kind.as_str() {
            "agent_spawned" => {
                if let Some(label) = event.payload["label"].as_str() {
                    agent_of_label.insert(label.to_string(), agent.clone());
                    label_of_agent.insert(agent, label.to_string());
                }
            }
            "agent_finished" => {
                if let Some(label) = label_of_agent.get(&agent) {
                    finished_order.push(label.clone());
                }
                finished.insert(agent, event.payload.clone());
            }
            _ => {}
        }
    }
    let rows: HashMap<String, beast_store::AgentRow> =
        store.agents_of(session_id)?.into_iter().map(|row| (row.id.clone(), row)).collect();
    // A graph run recorded its graph first. Without that event the session is
    // read as before: a task that ended done is done.
    let recorded = events.iter().find(|event| event.kind == "task_graph").map(|e| &e.payload);
    let contract_of = |id: &str| -> Option<String> {
        let tasks = recorded?["tasks"].as_array()?;
        let task = tasks.iter().find(|task| task["id"] == id)?;
        task["contract"].as_str().map(str::to_string)
    };
    let list = |key: &str| -> Vec<Value> {
        recorded.and_then(|payload| payload[key].as_array()).cloned().unwrap_or_default()
    };

    let mut lines = Vec::with_capacity(calls.len());
    for (at, arguments) in calls.iter().enumerate() {
        let id = arguments["id"].as_str().unwrap_or("?").to_string();
        let after: Vec<String> = arguments["after"]
            .as_array()
            .map(|names| {
                names.iter().filter_map(|name| name.as_str().map(str::to_string)).collect()
            })
            .unwrap_or_default();
        let output = answers.get(at).and_then(|payload| payload["output"].as_str()).unwrap_or("");
        let mut line = TaskLine {
            id: id.clone(),
            role: arguments["role"].as_str().unwrap_or("?").to_string(),
            after,
            state: "refused".into(),
            contract: contract_of(&id),
            agent: None,
            session: None,
            status: None,
            verdict: None,
            applied: false,
            files: Vec::new(),
            reused_from: None,
            result: capped(output, RESULT_CHARS),
        };
        if let Some(agent) = agent_of_label.get(&id) {
            line.agent = Some(agent.clone());
            if let Some(row) = rows.get(agent) {
                line.state.clone_from(&row.state);
                line.session.clone_from(&row.session_id);
            }
            if let Some(end) = finished.get(agent) {
                line.session = end["session"].as_str().map(str::to_string).or(line.session);
                line.status = end["status"].as_str().map(str::to_string);
                line.verdict = end["verdict"].as_str().map(str::to_string);
                line.applied = end["applied"].as_bool().unwrap_or(false);
                line.reused_from = end["reused_from"]["session"].as_str().map(|session| {
                    format!("{session}:{}", end["reused_from"]["task"].as_str().unwrap_or("?"))
                });
                line.files = end["files"]
                    .as_array()
                    .map(|files| {
                        files.iter().filter_map(|f| f.as_str().map(str::to_string)).collect()
                    })
                    .unwrap_or_default();
            }
            // In a graph run a task that ended done counts only if a contract
            // check passed for it.
            if recorded.is_some() && line.state == "done" {
                line.state = if line.status.as_deref() == Some("verified") {
                    "verified"
                } else {
                    "unverified"
                }
                .into();
            }
        }
        lines.push(line);
    }
    let nodes: Vec<Node> = lines
        .iter()
        .map(|line| Node {
            id: line.id.clone(),
            after: line.after.clone(),
            state: match line.state.as_str() {
                "done" | "verified" => NodeState::Done,
                "unverified" => NodeState::Unverified(format!(
                    "status {}, verdict {}; {}",
                    line.status.as_deref().unwrap_or("?"),
                    line.verdict.as_deref().unwrap_or("?"),
                    line.contract.as_ref().map_or_else(
                        || "the task has no contract".to_string(),
                        |id| format!("its contract `{id}` did not pass")
                    )
                )),
                "failed" | "crashed" => NodeState::Failed(capped(&line.result, 200)),
                "cancelled" | "refused" => NodeState::Refused(capped(&line.result, 200)),
                _ => NodeState::Waiting,
            },
        })
        .collect();
    let stuck = diagnose(&nodes);
    let complete = stuck.is_empty()
        && lines.iter().all(|line| matches!(line.state.as_str(), "done" | "verified"));
    Ok(TaskReport {
        session_id: session_id.to_string(),
        tasks: lines,
        finished_order,
        joined: list("joined").into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect(),
        earlier: list("earlier")
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        stuck,
        complete,
    })
}

/// What `beast tasks plan` shows: the checked graph in the order it would run,
/// and whether this workspace could run it. No session is made.
#[derive(Clone, Debug, Serialize)]
pub struct TaskPlan {
    pub tasks: usize,
    pub waves: Vec<Vec<PlannedTask>>,
    pub joined: Vec<Joined>,
    /// Empty when the workspace can run the graph; otherwise why not.
    pub cannot_run: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlannedTask {
    pub id: String,
    pub role: String,
    pub priority: i64,
    pub after: Vec<String>,
    pub files: Vec<String>,
    /// The id of the task's contract. Without one the task ends unverified and
    /// the tasks that wait for it are not started.
    pub contract: Option<String>,
}

impl App {
    /// Why this workspace cannot run `graph` now, or nothing.
    fn task_graph_blockers(&self, graph: &TaskGraph) -> Vec<String> {
        let workspace = PathBuf::from(&self.config.workspace);
        let policy = self.config.policy_for(&workspace);
        let mut budget = self.config.budget.clone();
        budget.max_delegations = delegation_ceiling(&ExecutionProfile::Standard, &budget);
        let mut blockers = Vec::new();
        if !agents::offered(&policy, &budget) {
            blockers.push(agents::unavailable(&policy, &budget));
        } else if graph.tasks().len() > budget.max_delegations as usize {
            blockers.push(format!(
                "the graph has {} tasks (after joining duplicates) but budget.max_delegations is \
                 {}: raise it in .beast/config.toml or split the graph",
                graph.tasks().len(),
                budget.max_delegations
            ));
        }
        if !agents::has_checkout(&workspace) {
            blockers.push(agents::NEEDS_CHECKOUT.to_string());
        }
        let scripted = graph.tasks().iter().filter(|task| task.script.is_some()).count();
        if scripted != 0 && scripted != graph.tasks().len() {
            blockers.push(
                "some tasks have a script and some do not: a graph gives a script to every task \
                 (mock provider) or to none (the configured provider)"
                    .into(),
            );
        }
        blockers
    }

    /// Show how `graph` would run, without making a session.
    #[must_use]
    pub fn plan_task_graph(&self, graph: &TaskGraph) -> TaskPlan {
        let named = |places: &[usize]| -> Vec<String> {
            places.iter().map(|&at| graph.tasks()[at].id.clone()).collect()
        };
        let waves = graph
            .waves()
            .into_iter()
            .map(|wave| {
                wave.into_iter()
                    .map(|at| {
                        let task = &graph.tasks()[at];
                        PlannedTask {
                            id: task.id.clone(),
                            role: task.role.to_string(),
                            priority: task.priority,
                            after: named(&task.after),
                            files: task.files.clone(),
                            contract: task.contract.as_ref().map(|contract| contract.id.clone()),
                        }
                    })
                    .collect()
            })
            .collect();
        TaskPlan {
            tasks: graph.tasks().len(),
            waves,
            joined: graph.joined().to_vec(),
            cannot_run: self.task_graph_blockers(graph),
        }
    }

    /// Run `graph` through the sub-agent machinery and read the result back
    /// from the session.
    ///
    /// The parent turn is made from the graph, not by a model. It is a run of
    /// the normal loop: the parent's policy must grant `spawn_agent`,
    /// `budget.max_delegations` must cover every task, a child holds the role's
    /// narrowed policy and a share of the parent's budget, and a child cannot
    /// start agents.
    ///
    /// # Errors
    /// `PermissionDenied` when the policy or budget does not allow delegation,
    /// `BudgetExhausted` when the graph has more tasks than `max_delegations`,
    /// `Invalid` for the other things `beast tasks plan` lists, and the errors of
    /// the run itself.
    pub async fn run_task_graph(&self, graph: &TaskGraph) -> Result<TaskReport> {
        let workspace = PathBuf::from(&self.config.workspace);
        let policy = self.config.policy_for(&workspace);
        let mut budget = self.config.budget.clone();
        budget.max_delegations = delegation_ceiling(&ExecutionProfile::Standard, &budget);
        if !agents::offered(&policy, &budget) {
            return Err(BeastError::PermissionDenied(agents::unavailable(&policy, &budget)));
        }
        if let Some(blocker) = self.task_graph_blockers(graph).into_iter().next() {
            return Err(if graph.tasks().len() > budget.max_delegations as usize {
                BeastError::BudgetExhausted(blocker)
            } else {
                BeastError::Invalid(blocker)
            });
        }

        let order = graph.order();
        let name = |at: usize| graph.tasks()[at].id.clone();
        let calls: Vec<ScriptCall> = order
            .iter()
            .map(|&at| {
                let task = &graph.tasks()[at];
                let after: Vec<String> = task.after.iter().map(|&dep| name(dep)).collect();
                ScriptCall {
                    name: SPAWN_AGENT.into(),
                    arguments: json!({
                        "role": task.role.as_str(),
                        "task": task.text,
                        "id": task.id,
                        "after": after,
                    }),
                }
            })
            .collect();
        let mut summary = format!("Run a task graph of {} tasks", graph.tasks().len());
        if !graph.joined().is_empty() {
            let joined: Vec<String> =
                graph.joined().iter().map(|j| format!("{} into {}", j.id, j.into)).collect();
            summary.push_str(&format!(" (duplicates joined: {})", joined.join(", ")));
        }
        let mut request = crate::RunRequest::task(summary);
        request.profile = Some(ExecutionProfile::Standard);
        request.script = Some(vec![
            ScriptStep::Tools { calls },
            ScriptStep::Text { text: "task graph handed to the sub-agent scheduler".into() },
        ]);
        request.child_scripts =
            order.iter().map(|&at| graph.tasks()[at].script.clone().unwrap_or_default()).collect();
        let record = graph_record(&self.store, &workspace.display().to_string(), graph)?;
        request.task_graph = Some(crate::engine::TaskGraphRun {
            record,
            contracts: order.iter().map(|&at| graph.tasks()[at].contract.clone()).collect(),
        });
        let report = self.run(request).await?;
        task_graph_report(&self.store, &report.session_id)
    }

    /// Read a stored task-graph session.
    ///
    /// # Errors
    /// As [`task_graph_report`].
    pub fn task_graph_status(&self, session_id: &str) -> Result<TaskReport> {
        task_graph_report(&self.store, session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str, role: AgentRole, task: &str, after: &[&str], priority: i64) -> TaskSpec {
        TaskSpec {
            id: id.into(),
            role,
            task: task.into(),
            files: Vec::new(),
            after: after.iter().map(|a| (*a).to_string()).collect(),
            priority,
            script: None,
            contract: None,
            contract_file: None,
        }
    }

    fn build(specs: Vec<TaskSpec>) -> Result<TaskGraph> {
        TaskGraph::build(specs, DEFAULT_MAX_QUEUE)
    }

    fn message(result: Result<TaskGraph>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn a_dependency_cycle_is_refused_and_named() {
        let text = message(build(vec![
            spec("a", AgentRole::Reviewer, "look at a", &["c"], 0),
            spec("b", AgentRole::Reviewer, "look at b", &["a"], 0),
            spec("c", AgentRole::Reviewer, "look at c", &["b"], 0),
            spec("free", AgentRole::Reviewer, "look at free", &[], 0),
        ]));
        assert!(text.contains("a dependency cycle: a -> c -> b -> a"), "{text}");
        let two = message(build(vec![
            spec("x", AgentRole::Reviewer, "x", &["y"], 0),
            spec("y", AgentRole::Reviewer, "y", &["x"], 0),
        ]));
        assert!(two.contains("x -> y -> x"), "{two}");
    }

    #[test]
    fn a_cycle_that_hangs_off_a_tail_is_named_without_the_tail() {
        // t waits for the cycle p <-> q, but is not on it.
        let text = message(build(vec![
            spec("t", AgentRole::Reviewer, "t", &["p"], 0),
            spec("p", AgentRole::Reviewer, "p", &["q"], 0),
            spec("q", AgentRole::Reviewer, "q", &["p"], 0),
        ]));
        assert!(text.contains("p -> q -> p") && !text.contains("t ->"), "{text}");
    }

    #[test]
    fn bad_ids_unknown_waits_and_self_waits_are_refused_by_name() {
        assert!(message(build(vec![])).contains("no tasks"));
        let id = message(build(vec![spec("a b", AgentRole::Reviewer, "x", &[], 0)]));
        assert!(id.contains("`a b`"), "{id}");
        let twice = message(build(vec![
            spec("a", AgentRole::Reviewer, "one", &[], 0),
            spec("a", AgentRole::Reviewer, "two", &[], 0),
        ]));
        assert!(twice.contains("more than one task"), "{twice}");
        let unknown = message(build(vec![spec("a", AgentRole::Reviewer, "one", &["zzz"], 0)]));
        assert!(
            unknown.contains("`a` waits for `zzz`") && unknown.contains("tasks: a"),
            "{unknown}"
        );
        let itself = message(build(vec![spec("a", AgentRole::Reviewer, "one", &["a"], 0)]));
        assert!(itself.contains("waits for itself"), "{itself}");
        let empty = message(build(vec![spec("a", AgentRole::Reviewer, "  \n ", &[], 0)]));
        assert!(empty.contains("empty task"), "{empty}");
    }

    #[test]
    fn the_queue_is_bounded_by_the_file_and_by_the_hard_limit() {
        let many = |n: usize| -> Vec<TaskSpec> {
            (0..n)
                .map(|i| spec(&format!("t{i}"), AgentRole::Reviewer, &format!("job {i}"), &[], 0))
                .collect()
        };
        assert!(TaskGraph::build(many(3), 3).is_ok());
        let over = TaskGraph::build(many(4), 3).unwrap_err().to_string();
        assert!(over.contains("holds 4 tasks") && over.contains("at most 3"), "{over}");
        // A file cannot ask for more than the hard limit.
        let huge = TaskGraph::build(many(HARD_MAX_QUEUE + 1), 10_000).unwrap_err().to_string();
        assert!(huge.contains(&format!("at most {HARD_MAX_QUEUE}")), "{huge}");
    }

    #[test]
    fn the_same_work_in_other_case_spacing_and_file_order_is_joined() {
        let mut first = spec("a", AgentRole::Investigator, "Find the Bug in the parser", &[], 1);
        first.files = vec!["src/b.rs".into(), "./src/a.rs".into()];
        let mut again =
            spec("b", AgentRole::Investigator, "  find the   bug\nin the PARSER ", &[], 7);
        again.files = vec!["src//a.rs".into(), "src/b.rs".into(), "src/a.rs".into()];
        let other_role = spec("c", AgentRole::Reviewer, "find the bug in the parser", &[], 0);
        let mut other_files =
            spec("d", AgentRole::Investigator, "find the bug in the parser", &[], 0);
        other_files.files = vec!["src/a.rs".into()];
        let dependent = spec("e", AgentRole::Reviewer, "summarise", &["b"], 0);
        let graph = build(vec![first, again, other_role, other_files, dependent]).unwrap();

        let ids: Vec<&str> = graph.tasks().iter().map(|task| task.id.as_str()).collect();
        assert_eq!(ids, ["a", "c", "d", "e"]);
        assert_eq!(graph.joined(), [Joined { id: "b".into(), into: "a".into() }]);
        // The kept task runs at the highest priority of its copies, and the task
        // that waited for the copy waits for the kept one.
        assert_eq!(graph.tasks()[0].priority, 7);
        assert_eq!(graph.tasks()[3].after, vec![0]);
        assert_eq!(graph.tasks()[0].files, ["src/a.rs", "src/b.rs"]);
        assert!(graph.tasks()[0].text.ends_with("Files: src/a.rs, src/b.rs"));
    }

    #[test]
    fn a_duplicate_that_waits_for_different_tasks_is_refused() {
        let text = message(build(vec![
            spec("setup", AgentRole::Investigator, "prepare", &[], 0),
            spec("a", AgentRole::Reviewer, "review it", &[], 0),
            spec("b", AgentRole::Reviewer, "REVIEW   it", &["setup"], 0),
        ]));
        assert!(
            text.contains("`b` repeats the work of task `a`")
                && text.contains("waits for `setup` where `a` waits for nothing"),
            "{text}"
        );
        // Waiting for one's own duplicate is a wait for oneself.
        let own = message(build(vec![
            spec("a", AgentRole::Reviewer, "review it", &[], 0),
            spec("b", AgentRole::Reviewer, "review IT", &["a"], 0),
        ]));
        assert!(own.contains("the same work as `b`"), "{own}");
    }

    #[test]
    fn priority_orders_tasks_that_can_start_together_and_dependencies_override_it() {
        let graph = build(vec![
            spec("low", AgentRole::Reviewer, "low", &[], 1),
            spec("high", AgentRole::Reviewer, "high", &[], 9),
            spec("mid", AgentRole::Reviewer, "mid", &[], 5),
            spec("tie", AgentRole::Reviewer, "tie", &[], 5),
            // Highest priority of all, but it waits for `low`.
            spec("urgent", AgentRole::Reviewer, "urgent", &["low"], 100),
            spec("last", AgentRole::Reviewer, "last", &["urgent", "high"], 0),
        ])
        .unwrap();
        let ids = |places: Vec<usize>| -> Vec<&str> {
            places.into_iter().map(|at| graph.tasks()[at].id.as_str()).collect()
        };
        let waves: Vec<Vec<&str>> = graph.waves().into_iter().map(ids).collect();
        assert_eq!(waves, vec![vec!["high", "mid", "tie", "low"], vec!["urgent"], vec!["last"]]);
        // The hand-over order is by priority alone. The scheduler skips a task
        // whose dependencies have not ended, so `urgent` still waits for `low`.
        let order: Vec<&str> = ids(graph.order());
        assert_eq!(order, ["urgent", "high", "mid", "tie", "low", "last"]);
    }

    #[test]
    fn ready_tasks_are_ordered_by_priority_across_levels_and_a_repeat_needs_the_same_contract() {
        let graph = build(vec![
            spec("root", AgentRole::Reviewer, "root", &[], 1),
            spec("child", AgentRole::Reviewer, "child", &["root"], 50),
            spec("other", AgentRole::Reviewer, "other", &[], 7),
        ])
        .unwrap();
        // `child` is a level below `root` but is handed over ahead of the
        // lower-priority tasks: it starts the moment `root` ends.
        let ids: Vec<&str> =
            graph.order().into_iter().map(|at| graph.tasks()[at].id.as_str()).collect();
        assert_eq!(ids, ["child", "other", "root"]);

        let contract = |text: &str| {
            beast_verify::load_contract(&format!(
                "id = \"c\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"r\"\n\
                 path = \"a\"\ntext = \"{text}\"\n"
            ))
            .unwrap()
        };
        let mut a = spec("a", AgentRole::Reviewer, "same work", &[], 0);
        let mut b = spec("b", AgentRole::Reviewer, "SAME work", &[], 0);
        a.contract = Some(contract("x"));
        b.contract = Some(contract("y"));
        let text = message(build(vec![a.clone(), b.clone()]));
        assert!(text.contains("different contract"), "{text}");
        b.contract = Some(contract("x"));
        let joined = build(vec![a, b]).unwrap();
        assert_eq!(joined.tasks().len(), 1);
        assert_eq!(joined.tasks()[0].contract.as_ref().map(|c| c.id.as_str()), Some("c"));
    }

    #[test]
    fn a_task_that_ended_unverified_blocks_its_dependents_and_is_named() {
        let stuck = diagnose(&[
            node(
                "a",
                &[],
                NodeState::Unverified("status unverified; the task has no contract".into()),
            ),
            node("b", &["a"], NodeState::Refused("not started".into())),
            node("c", &["b"], NodeState::Waiting),
        ]);
        assert_eq!(stuck.len(), 2, "{stuck:?}");
        assert!(stuck.iter().all(|s| s.kind == "blocked"));
        assert!(stuck[0].reason.contains("`a`, which was not verified"), "{}", stuck[0].reason);
        assert!(stuck[1].reason.contains("`b` -> `a`"), "{}", stuck[1].reason);
    }

    fn node(id: &str, after: &[&str], state: NodeState) -> Node {
        Node { id: id.into(), after: after.iter().map(|a| (*a).to_string()).collect(), state }
    }

    #[test]
    fn tasks_that_wait_for_each_other_are_reported_as_a_deadlock_not_waited_on() {
        let stuck = diagnose(&[
            node("a", &["b"], NodeState::Waiting),
            node("b", &["c"], NodeState::Waiting),
            node("c", &["a"], NodeState::Waiting),
            node("tail", &["b"], NodeState::Waiting),
            node("fine", &[], NodeState::Done),
        ]);
        let by = |id: &str| stuck.iter().find(|s| s.task == id).unwrap();
        assert_eq!(stuck.len(), 4, "{stuck:?}");
        assert_eq!(by("a").kind, "deadlock");
        assert!(by("a").reason.contains("a -> b -> c -> a"), "{}", by("a").reason);
        assert_eq!(by("tail").kind, "deadlock");
        assert!(by("tail").reason.contains("b -> c -> a -> b"), "{}", by("tail").reason);
    }

    #[test]
    fn tasks_that_wait_on_a_refused_or_failed_task_are_blocked_and_name_the_root() {
        let stuck = diagnose(&[
            node("root", &[], NodeState::Refused("nothing is left of the request budget".into())),
            node("mid", &["root"], NodeState::Refused("it depends on `root`".into())),
            node("leaf", &["mid", "ok"], NodeState::Waiting),
            node("ok", &[], NodeState::Done),
            node("broke", &[], NodeState::Failed("status failed".into())),
            node("after-broke", &["ok", "broke"], NodeState::Refused("cancelled".into())),
        ]);
        let by = |id: &str| stuck.iter().find(|s| s.task == id).unwrap();
        // `root` was refused for a reason of its own and waits for nothing: not stuck.
        assert!(stuck.iter().all(|s| s.task != "root" && s.task != "broke"), "{stuck:?}");
        assert_eq!(by("mid").kind, "blocked");
        assert!(by("mid").reason.contains("`root`") && by("mid").reason.contains("refused"));
        assert!(by("leaf").reason.contains("`mid` -> `root`"), "{}", by("leaf").reason);
        assert!(
            by("after-broke").reason.contains("`broke`, which failed"),
            "{}",
            by("after-broke").reason
        );
    }

    #[test]
    fn a_waiting_task_whose_dependencies_are_done_is_reported_as_not_started() {
        let stuck = diagnose(&[
            node("a", &[], NodeState::Done),
            node("b", &["a"], NodeState::Waiting),
            node("c", &["a"], NodeState::Done),
        ]);
        assert_eq!(stuck.len(), 1);
        assert_eq!((stuck[0].task.as_str(), stuck[0].kind), ("b", "not_started"));
        assert!(diagnose(&[node("a", &[], NodeState::Done)]).is_empty());
    }

    #[test]
    fn a_file_reads_as_toml_or_json_and_cannot_carry_a_capability() {
        let toml = r#"
max_queue = 4

[[task]]
id = "a"
role = "reviewer"
task = "read a"
priority = 3

[[task]]
id = "b"
role = "implementer"
task = "write b"
files = ["b.txt"]
after = ["a"]

[[task.script]]
type = "text"
text = "done"
"#;
        let graph = TaskGraph::from_file("g.toml", toml, Path::new(".")).unwrap();
        assert_eq!(graph.tasks().len(), 2);
        assert_eq!(graph.tasks()[1].after, vec![0]);
        assert!(graph.tasks()[1].script.is_some() && graph.tasks()[0].script.is_none());

        let json = r#"{"task":[{"id":"a","role":"security","task":"scan"}]}"#;
        assert_eq!(
            TaskGraph::from_file("g.json", json, Path::new(".")).unwrap().tasks()[0].role,
            AgentRole::Security
        );

        for sneaky in [
            "[[task]]\nid = \"a\"\nrole = \"reviewer\"\ntask = \"x\"\nallow = [\"spawn_agent\"]\n",
            "[policy]\nallow = [\"network\"]\n[[task]]\nid = \"a\"\nrole = \"reviewer\"\ntask = \"x\"\n",
            "[[task]]\nid = \"a\"\nrole = \"boss\"\ntask = \"x\"\n",
        ] {
            assert!(TaskGraph::from_file("g.toml", sneaky, Path::new(".")).is_err(), "{sneaky}");
        }
    }

    fn contract_text(text: &str) -> String {
        format!(
            "id = \"c\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"r\"\npath = \"a\"\n\
             text = \"{text}\"\n"
        )
    }

    #[test]
    fn a_graph_wide_contract_goes_to_the_tasks_that_have_none_and_a_contract_file_is_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("contracts")).unwrap();
        std::fs::write(dir.path().join("contracts/mine.toml"), contract_text("mine")).unwrap();
        let graph = TaskGraph::from_file(
            "g.toml",
            r#"
contract_file = "contracts/mine.toml"

[[task]]
id = "plain"
role = "reviewer"
task = "read a"

[[task]]
id = "own"
role = "reviewer"
task = "read b"
[task.contract]
id = "inline"

[[task]]
id = "other"
role = "reviewer"
task = "read c"
contract_file = "contracts/mine.toml"
"#,
            dir.path(),
        )
        .unwrap();
        let ids: Vec<Option<&str>> =
            graph.tasks().iter().map(|t| t.contract.as_ref().map(|c| c.id.as_str())).collect();
        assert_eq!(ids, [Some("c"), Some("inline"), Some("c")]);

        // A file of the workspace only; one contract per place; and it must be a contract.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("x.toml"), contract_text("x")).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "not = [a contract").unwrap();
        let refused = |task_extra: &str, head: &str| {
            let text = format!(
                "{head}[[task]]\nid = \"a\"\nrole = \"reviewer\"\ntask = \"x\"\n{task_extra}"
            );
            TaskGraph::from_file("g.toml", &text, dir.path()).unwrap_err().to_string()
        };
        let escape = format!("contract_file = \"{}\"\n", outside.path().join("x.toml").display());
        assert!(refused(&escape, "").contains("refused"), "{}", refused(&escape, ""));
        let both = "contract_file = \"contracts/mine.toml\"\n[task.contract]\nid = \"i\"\n";
        assert!(refused(both, "").contains("task `a` has both"));
        let head = "contract_file = \"contracts/mine.toml\"\n[contract]\nid = \"g\"\n";
        assert!(refused("", head).contains("the graph has both"), "{}", refused("", head));
        assert!(refused("contract_file = \"missing.toml\"\n", "").contains("cannot be read"));
        assert!(refused("contract_file = \"notes.txt\"\n", "").contains("not a contract"));
    }
}
