//! `spawn_agent`: a child run of the run loop.
//!
//! The model asks for a role and a task. The engine runs a child session in a
//! fresh detached git worktree, under the role's narrowed policy and a budget
//! carved from what the parent has left, and returns the child's result as
//! the tool result. A role that writes gets its change back as a patch applied
//! to the parent workspace through the same applier, policy, and claims as the
//! `apply_patch` tool; a role that does not write never has anything applied.
//!
//! Permissions are checked here in code. Nothing the model says grants the
//! capability, and a child can never hold it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use beast_kernel::{
    authorize, now_ms, redact, AgentRole, AgentState, AuthRequest, BeastError, Budget, Capability,
    Decision, ExecutionProfile, Policy, Result, TaskStatus, Usage,
};
use beast_store::{AgentRow, Store};
use beast_tools::{
    apply_unified_diff, create_experiment_worktree, patch_target_paths, remove_experiment_worktree,
    schema_error, worktree_base, Guard, ToolOutput, Worktree,
};
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use serde_json::{json, Value};

use crate::agent_graph::{valid_label, Graph, Node, MAX_LABEL};
use crate::compete::Candidate as CompeteCandidate;
use crate::engine::{execute, keep_lease, workspace_diff_with, RunReport, RunRequest};
use crate::extensions::{claim_before_write, run_with_hooks, Extensions, PreClaim};
use crate::merge::check_diffs;
use crate::taskgraph::{contract_hash, earlier_verified, instruction_hash, Reusable};
use crate::{BeastConfig, RoleConfig};

pub(crate) const SPAWN_AGENT: &str = "spawn_agent";

/// The most characters of the child's final message the parent is shown.
const REPLY_CHARS: usize = 8_000;
/// The most characters of an unapplied diff the parent is shown.
const DIFF_CHARS: usize = 20_000;
/// The most characters of a dependency's final message its dependents are shown.
const DEP_SUMMARY_CHARS: usize = 2_000;
/// The most characters of the reason a dependency failed in a dependent's result.
const DEP_WHY_CHARS: usize = 300;

/// What the model is told the tool does.
pub(crate) fn description() -> String {
    let roles: Vec<&str> = AgentRole::all().iter().map(AgentRole::as_str).collect();
    format!(
        "Run a sub-agent on one task in its own isolated git worktree and get its result back \
         when it ends. role is one of {}. implementer and test_engineer may change files: their \
         change is applied to your workspace as a patch when it applies cleanly, and otherwise \
         you are given the diff. The other roles are read-only and nothing they change is kept. \
         The sub-agent starts from your last commit (HEAD): edits you have not committed are not \
         visible to it. It spends from your remaining budget, has its own session, and cannot \
         start agents itself. Several spawn_agent calls in one turn run together, as many at a \
         time as the configuration allows (possibly one), and your remaining budget is split \
         equally among all of them. Sub-agents that run together cannot see each other's \
         changes. To make one wait for another in the same turn, give the first an id (1 to 32 \
         letters, digits, - or _, unique in the turn) and the second after: [that id]. A call \
         runs only after every call it names has ended, and it then starts from your last \
         commit plus the changes of those calls (and theirs in turn) that were applied to your \
         workspace, and its task is followed by each of those calls' id, role, end state, and \
         final message. If a call it waits for did not end done, or a writing one's change was \
         not applied, it is not started and its result says so. Ids and after only name calls \
         of this same turn: a call with an unknown or repeated id, that names itself, that is \
         on a cycle, or that waits for a refused call is refused and starts nothing. Calls \
         with no id and no after are independent. A call with the same role and task as an \
         earlier sub-agent is refused.",
        roles.join(", ")
    )
}

pub(crate) fn schema() -> Value {
    let roles: Vec<&str> = AgentRole::all().iter().map(AgentRole::as_str).collect();
    json!({
        "type": "object",
        "properties": {
            "role": {"type": "string", "enum": roles, "description": "What the sub-agent is for"},
            "task": {"type": "string", "description": "What it should do. It sees only this text"},
            "id": {
                "type": "string",
                "description": "A short label other spawn_agent calls of this turn can name in \
                                after: 1 to 32 letters, digits, - or _, unique in the turn"
            },
            "after": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Ids of other spawn_agent calls of this same turn that must end \
                                first. This sub-agent then sees their applied changes and results"
            },
        },
        "required": ["role", "task"],
    })
}

/// Whether the model is shown `spawn_agent`: the policy grants it and the run
/// may delegate. A child fails the first test, so it is never offered.
pub(crate) fn offered(policy: &Policy, budget: &Budget) -> bool {
    permitted(policy).is_ok() && budget.max_delegations > 0
}

fn permitted(policy: &Policy) -> std::result::Result<(), String> {
    match authorize(
        policy,
        &AuthRequest { capability: Capability::SpawnAgent, path: None, detail: SPAWN_AGENT.into() },
    ) {
        Decision::Allow => Ok(()),
        Decision::Deny { reason } => Err(reason),
    }
}

/// What a sub-agent needs of the workspace: the top of a git checkout with a
/// commit, because a child runs in a git worktree of it.
pub(crate) const NEEDS_CHECKOUT: &str =
    "spawn_agent needs the workspace to be the top of a git checkout with at least one commit: a \
     sub-agent runs in a git worktree of it.";

/// Whether `workspace` is that checkout.
pub(crate) fn has_checkout(workspace: &Path) -> bool {
    workspace.join(".git").exists() && worktree_base(workspace).is_ok()
}

/// Why `spawn_agent` is not offered to a run with this policy and budget.
pub(crate) fn unavailable(policy: &Policy, budget: &Budget) -> String {
    let mut missing = Vec::new();
    if let Err(reason) = permitted(policy) {
        missing.push(format!(
            "the policy does not grant it ({reason}): add [policy] allow = [\"spawn_agent\"] to \
             .beast/config.toml"
        ));
    }
    if budget.max_delegations == 0 {
        missing.push(
            "this run may not delegate: set budget.max_delegations above 0 (a lightweight task \
             never delegates, and a sub-agent cannot start agents)"
                .to_string(),
        );
    }
    format!("spawn_agent is not available in this run: {}", missing.join("; "))
}

/// What the run loop knows that `spawn_agent` needs and the tool call does not carry.
#[derive(Clone, Copy)]
pub(crate) struct SpawnEnv<'a> {
    pub request: &'a RunRequest,
    pub budget: &'a Budget,
    pub allowance: &'a Usage,
    pub profile: &'a ExecutionProfile,
    /// Whether the tool was offered, so a call counted as a delegation.
    pub delegating: bool,
}

/// The parent run that makes the call.
#[derive(Clone, Copy)]
pub(crate) struct Parent<'a> {
    pub store: &'a Store,
    pub config: &'a BeastConfig,
    pub policy: &'a Policy,
    pub workspace: &'a Path,
    pub session_id: &'a str,
    pub lease_owner: &'a str,
    pub extensions: &'a Arc<Extensions>,
    pub isolation: bool,
    pub env: SpawnEnv<'a>,
}

/// What makes one `spawn_agent` call the same work as another: the role and
/// the task with its surrounding space cut off.
pub(crate) type Key = (AgentRole, String);

/// A call's place in the turn's dependency graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Link {
    pub label: Option<String>,
    pub after: Vec<String>,
}

/// The `id` of a call if it has a well-formed one, whatever else is wrong with it.
fn label_of(arguments: &Value) -> Option<String> {
    arguments.get("id").and_then(Value::as_str).filter(|id| valid_label(id)).map(str::to_string)
}

/// Read a call's arguments. A call that cannot run is an error result.
fn parse_call(arguments: &Value) -> std::result::Result<(Key, Link), ToolOutput> {
    if let Some(problem) = schema_error(SPAWN_AGENT, &schema(), arguments) {
        return Err(ToolOutput::error(problem));
    }
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    let role = text("role").parse::<AgentRole>().map_err(|e| ToolOutput::error(e.to_string()))?;
    let task = text("task").trim();
    if task.is_empty() {
        return Err(ToolOutput::error("spawn_agent: task must not be empty"));
    }
    let mut link = Link::default();
    if let Some(id) = arguments.get("id").filter(|value| !value.is_null()) {
        match id.as_str().filter(|id| valid_label(id)) {
            Some(id) => link.label = Some(id.to_string()),
            None => {
                return Err(ToolOutput::error(format!(
                    "spawn_agent: id must be 1 to {MAX_LABEL} letters, digits, - or _"
                )))
            }
        }
    }
    if let Some(after) = arguments.get("after").and_then(Value::as_array) {
        for entry in after {
            let Some(name) = entry.as_str() else {
                return Err(ToolOutput::error(
                    "spawn_agent: after must be a list of ids (strings)",
                ));
            };
            if !link.after.iter().any(|seen| seen == name) {
                link.after.push(name.to_string());
            }
        }
    }
    Ok(((role, task.to_string()), link))
}

/// The key of a call whose arguments are valid.
pub(crate) fn key_of(arguments: &Value) -> Option<Key> {
    parse_call(arguments).ok().map(|(key, _)| key)
}

/// What a repeated call repeats.
pub(crate) enum Repeat {
    /// An agent already recorded for the session.
    Agent(String),
    /// An earlier call of the same batch, by its place in the batch.
    Call(usize),
}

/// Whether `key` is work an agent of this session already has, or an earlier
/// call of the batch (`earlier`, one entry per call) asks for.
pub(crate) fn repeat_of(
    store: &Store,
    session_id: &str,
    key: &Key,
    earlier: &[Option<Key>],
) -> Result<Option<Repeat>> {
    let task = redact(&key.1);
    let recorded = store
        .agents_of(session_id)?
        .into_iter()
        .find(|row| row.role == key.0.as_str() && row.task == task);
    if let Some(row) = recorded {
        return Ok(Some(Repeat::Agent(row.id)));
    }
    Ok(earlier.iter().position(|other| other.as_ref() == Some(key)).map(Repeat::Call))
}

/// A call that will start a child, with the budget it was given.
struct Plan {
    call: usize,
    role: AgentRole,
    role_config: RoleConfig,
    task: String,
    budget: Budget,
    link: Link,
    /// The plans this one waits for directly, by place in `Planned::plans`.
    deps: Vec<usize>,
}

/// How each call of a batch is to be answered.
struct Planned {
    /// Calls answered without a child: an error result.
    answered: Vec<Option<ToolOutput>>,
    repeats: Vec<(usize, Repeat)>,
    plans: Vec<Plan>,
    /// The plans of each wave, by place in `plans`, in call order.
    waves: Vec<Vec<usize>>,
}

impl Planned {
    fn nothing_to_run(answered: Vec<Option<ToolOutput>>, repeats: Vec<(usize, Repeat)>) -> Self {
        Self { answered, repeats, plans: Vec::new(), waves: Vec::new() }
    }
}

/// A spawn call of the turn that is not part of the batch: a pre-tool hook
/// refused it, or the run stopped before it. Another call may still name its
/// `id`, and is then refused.
pub(crate) struct Unrun<'a> {
    pub arguments: &'a Value,
    pub reason: String,
}

/// A planned child once its row exists, and its worktree if one could be made.
#[derive(Clone)]
struct Child {
    call: usize,
    role: AgentRole,
    role_config: RoleConfig,
    task: String,
    budget: Budget,
    agent: String,
    /// The Nth child of the session takes the Nth scripted run.
    ordinal: usize,
    /// When the parent's wall-clock allowance ends. A child that waited for a
    /// free place starts later than its budget was carved.
    deadline_ms: u128,
    worktree: std::result::Result<Worktree, String>,
    link: Link,
    /// The children this one waits for directly, and all it waits for.
    deps: Vec<usize>,
    closure: Vec<usize>,
    /// What the worktree is compared with to read this child's own change:
    /// a tree holding the applied changes of its dependencies. `None` when
    /// there are none, and the worktree's revision is the base.
    base: Option<String>,
    /// The section of the task that reports what its dependencies did.
    context: String,
    /// Why the dependencies' changes could not be put in the worktree.
    seed_error: Option<String>,
    /// The contract that decides whether a task-graph child is verified.
    contract: Option<beast_verify::Contract>,
}

/// How a child ended before the parent settles it.
enum Ended {
    /// The parent was stopped before this child began.
    NotStarted,
    CouldNotRun(String),
    Ran {
        report: Box<RunReport>,
        diff: std::result::Result<String, String>,
    },
}

/// What a settled child leaves for the children that wait for it.
#[derive(Clone, Default)]
struct Settled {
    /// Whether the children that wait for it may start.
    satisfied: bool,
    /// Why they may not.
    why_not: String,
    state: String,
    /// What became of its change, in a few words.
    changes: String,
    /// Its final message, redacted and cut.
    summary: String,
    /// Its diff, when that was applied to the parent.
    applied: Option<String>,
}

fn cancelled(parent: &Parent<'_>) -> bool {
    parent
        .env
        .request
        .cancel
        .as_ref()
        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
}

/// Answer the `spawn_agent` calls of one model turn, in call order.
///
/// A call that cannot run is an error result, not an `Err`. `Err` is only a
/// store failure or a lost session lease, which end the parent run too; every
/// row and worktree of the turn is then ended best-effort first. `unrun` are
/// the other spawn calls of the turn, which are not part of the batch.
///
/// The calls that can run are levelled by their `after` lists into waves:
/// wave 0 waits for nothing, and a call is in the wave after the last call it
/// waits for. Their rows and `agent_spawned` events are all made first, in call
/// order. Each wave then runs as one batch: its worktrees are made, the
/// applied changes of the calls its children wait for are put in them, the
/// children run at the same time (at most `[agents] max_parallel` at once),
/// and only after every one has ended are the worktrees removed, the parent's
/// files checked, and the diffs applied, one at a time in call order. Only
/// then does the next wave start. A call with no `id` and no `after` is wave 0
/// and a turn with no such calls is one wave, as before the graph existed.
pub(crate) async fn run_batch(
    parent: Parent<'_>,
    usage: &mut Usage,
    calls: &[&Value],
    unrun: &[Unrun<'_>],
) -> Result<Vec<ToolOutput>> {
    let (store, session_id) = (parent.store, parent.session_id);
    let planned = plan_batch(&parent, usage, calls, unrun)?;
    let Planned { mut answered, repeats, plans, waves } = planned;

    // Rows and events first, in call order, so that the Nth spawn of the
    // session takes the Nth scripted run whatever the children then do.
    let mut children: Vec<Child> = Vec::with_capacity(plans.len());
    let closures = closures_of(&plans);
    for (at, plan) in plans.into_iter().enumerate() {
        // The row of this call, once it exists, so a failure after it ends it too.
        let mut made = None;
        let recorded = (|| -> Result<(usize, String)> {
            let ordinal = store.agents_of(session_id)?.len();
            let agent = store.create_agent(session_id, plan.role.as_str(), &redact(&plan.task))?;
            made = Some(agent.clone());
            let mut spawned = json!({
                "agent": agent,
                "role": plan.role.as_str(),
                "task": redact(&plan.task),
            });
            if let Some(label) = &plan.link.label {
                spawned["label"] = json!(label);
            }
            if !plan.link.after.is_empty() {
                spawned["after"] = json!(plan.link.after);
            }
            store.append_event(session_id, "agent_spawned", spawned)?;
            Ok((ordinal, agent))
        })();
        let (ordinal, agent) = match recorded {
            Ok(recorded) => recorded,
            Err(error) => {
                // No row of the batch is left queued.
                let earlier = children.iter().map(|child| child.agent.clone());
                for agent in earlier.chain(made) {
                    let _ =
                        store.finish_agent(&agent, AgentState::Failed.as_str(), &error.to_string());
                }
                return Err(error);
            }
        };
        children.push(Child {
            call: plan.call,
            role: plan.role,
            role_config: plan.role_config,
            task: plan.task,
            budget: plan.budget,
            agent,
            ordinal,
            deadline_ms: usage.started_ms.saturating_add(u128::from(parent.env.budget.max_wall_ms)),
            worktree: Err(String::new()),
            link: plan.link,
            deps: plan.deps,
            closure: closures[at].clone(),
            base: None,
            context: String::new(),
            seed_error: None,
            contract: parent
                .env
                .request
                .task_graph
                .as_ref()
                .and_then(|run| run.contracts.get(ordinal))
                .cloned()
                .flatten(),
        });
    }
    let max_parallel = usize::try_from(parent.config.agents.max_parallel.max(1)).unwrap_or(1);
    let mut results: Vec<Option<ToolOutput>> = children.iter().map(|_| None).collect();
    let ran = async {
        if waves.len() > 1 {
            let ids: Vec<Vec<&str>> = waves
                .iter()
                .map(|wave| wave.iter().map(|&c| children[c].agent.as_str()).collect())
                .collect();
            store.append_event(session_id, "agent_graph", json!({"waves": ids}))?;
        }
        if parent.env.request.task_graph.is_some() {
            run_ready(parent, usage, &mut children, max_parallel, &mut results).await
        } else {
            run_waves(parent, usage, &mut children, &waves, max_parallel, &mut results).await
        }
    }
    .await;
    if let Err(error) = ran {
        // Every worktree is removed and no row of the turn is left open. Rows
        // that already ended are left as they are: the call fails.
        for child in &children {
            if let Ok(worktree) = &child.worktree {
                let _ = remove_experiment_worktree(parent.workspace, &worktree.path);
            }
            let _ =
                store.finish_agent(&child.agent, AgentState::Failed.as_str(), &error.to_string());
        }
        return Err(error);
    }
    for (child, output) in children.iter().zip(results) {
        answered[child.call] = output;
    }
    for (call, repeat) in repeats {
        let repeated = match repeat {
            Repeat::Agent(id) => Some(id),
            Repeat::Call(earlier) => {
                children.iter().find(|child| child.call == earlier).map(|c| c.agent.clone())
            }
        };
        answered[call] = Some(ToolOutput::error(match repeated {
            Some(id) => format!(
                "spawn_agent: this duplicates agent {id}, which has the same role and task in \
                 this session. No agent was started. Use that agent's result, or give a different \
                 role or task."
            ),
            None => "spawn_agent: this duplicates an earlier call of this turn that was not \
                     started either. No agent was started."
                .to_string(),
        }));
    }
    Ok(answered
        .into_iter()
        .map(|output| output.unwrap_or_else(|| ToolOutput::error("spawn_agent: no answer")))
        .collect())
}

/// For each plan, every plan it waits for, directly or not.
fn closures_of(plans: &[Plan]) -> Vec<Vec<usize>> {
    (0..plans.len())
        .map(|start| {
            let mut seen = vec![false; plans.len()];
            let mut stack = plans[start].deps.clone();
            while let Some(at) = stack.pop() {
                if !seen[at] {
                    seen[at] = true;
                    stack.extend(plans[at].deps.iter().copied());
                }
            }
            (0..plans.len()).filter(|&at| seen[at]).collect()
        })
        .collect()
}

/// Run the waves of the graph one after the other. `results` gets one answer
/// per child, by place in `children`.
async fn run_waves(
    parent: Parent<'_>,
    usage: &mut Usage,
    children: &mut [Child],
    waves: &[Vec<usize>],
    max_parallel: usize,
    results: &mut [Option<ToolOutput>],
) -> Result<()> {
    let (store, session_id) = (parent.store, parent.session_id);
    let mut settled: Vec<Option<Settled>> = children.iter().map(|_| None).collect();
    // The agents whose change was applied, with their files, and their diffs,
    // both in the order they were applied to the parent.
    let mut applied: Vec<Landed> = Vec::new();
    let mut applied_diffs: Vec<(usize, String)> = Vec::new();
    let mut halted: Option<String> = None;

    for (wave, members) in waves.iter().enumerate() {
        let mut active: Vec<usize> = Vec::new();
        for &c in members {
            let why = if let Some(breach) = &halted {
                Some(format!(
                    "it was not started: no further wave runs after a sub-agent of an earlier \
                     wave changed files outside its worktree ({breach})"
                ))
            } else if cancelled(&parent) {
                Some("the parent was stopped before it started".to_string())
            } else {
                blocked_by(children, c, &settled)
            };
            match why {
                Some(detail) => {
                    let child = &children[c];
                    let output = finish_unrun(
                        parent,
                        child.role,
                        &child.agent,
                        &detail,
                        AgentState::Cancelled,
                    )?;
                    results[c] = Some(output);
                    settled[c] = Some(Settled {
                        why_not: format!("was cancelled ({})", cap(&detail, DEP_WHY_CHARS)),
                        state: AgentState::Cancelled.to_string(),
                        changes: "none".into(),
                        ..Settled::default()
                    });
                }
                None => active.push(c),
            }
        }
        if active.is_empty() {
            continue;
        }
        if active.len() > 1 {
            let ids: Vec<&str> = active.iter().map(|&c| children[c].agent.as_str()).collect();
            store.append_event(
                session_id,
                "agent_batch",
                json!({"agents": ids, "max_parallel": max_parallel, "wave": wave}),
            )?;
        }
        for &c in &active {
            children[c].worktree = create_experiment_worktree(parent.workspace, &children[c].agent);
        }
        for &c in &active {
            prepare(parent, children, c, &settled, &applied_diffs).await?;
        }

        // The worktrees sit inside the parent checkout, and a shell command is
        // not confined to them. The parent's policy files and acceptance
        // criteria are put back if a child changed them, and any other change
        // to the parent's files while the wave ran fails every agent of it: one
        // snapshot around the wave cannot tell which child did it. Settling an
        // earlier wave changed the parent's files legitimately, which is why
        // the snapshot is taken for each wave.
        let outside =
            |root: &Path| (worktree_base(root).ok(), workspace_diff_with(root, "HEAD", &[]));
        let guard = Guard::before(&children[active[0]].role.child_policy(parent.policy));
        // The children share the parent's `.git`: a config value, hook, or
        // attribute they plant would make the harness's own git calls run a
        // program. Those are put back too.
        let git_guard = Guard::for_git(parent.workspace);
        let outside_before = outside(parent.workspace);

        let running: Vec<&Child> = active.iter().map(|&c| &children[c]).collect();
        let ended: Vec<(usize, Result<Ended>)> = futures::stream::iter(
            running
                .iter()
                .enumerate()
                .map(|(at, child)| async move { (at, run_one(parent, child).await) }),
        )
        .buffer_unordered(max_parallel)
        .collect()
        .await;

        // Every worktree of the wave is removed whatever happened to its child.
        let removed: Vec<std::result::Result<(), String>> = running
            .iter()
            .map(|child| match &child.worktree {
                Ok(worktree) => remove_experiment_worktree(parent.workspace, &worktree.path),
                Err(_) => Ok(()),
            })
            .collect();
        let mut breach = guard.after();
        breach.extend(git_guard.after());
        if outside(parent.workspace) != outside_before {
            breach.push("files of the parent workspace changed while the sub-agents ran".into());
        }

        let mut ordered: Vec<Option<Result<Ended>>> = active.iter().map(|_| None).collect();
        for (at, result) in ended {
            ordered[at] = Some(result);
        }
        let mut ends = Vec::with_capacity(active.len());
        for result in ordered {
            match result {
                Some(Ok(ended)) => ends.push(ended),
                Some(Err(error)) => return Err(error),
                None => return Err(BeastError::Invalid("a sub-agent was never run".into())),
            }
        }
        let done = settle_all(
            &parent,
            usage,
            children,
            &active,
            ends,
            &removed,
            &breach,
            false,
            &mut applied,
        )
        .await?;
        for (&c, (output, outcome)) in active.iter().zip(done) {
            if let Some(diff) = &outcome.applied {
                applied_diffs.push((c, diff.clone()));
            }
            results[c] = Some(output);
            settled[c] = Some(outcome);
        }
        if !breach.is_empty() {
            halted = Some(breach.join(", "));
        }
    }
    Ok(())
}

/// Give child `c`, whose worktree exists, the report of what its dependencies
/// did and their applied changes (`applied_diffs`, by the child each came from).
async fn prepare(
    parent: Parent<'_>,
    children: &mut [Child],
    c: usize,
    settled: &[Option<Settled>],
    applied_diffs: &[(usize, String)],
) -> Result<()> {
    children[c].context = dependency_context(children, c, settled);
    let Ok(worktree) = &children[c].worktree else { return Ok(()) };
    let diffs: Vec<String> = applied_diffs
        .iter()
        .filter(|(who, _)| children[c].closure.contains(who))
        .map(|(_, diff)| diff.clone())
        .collect();
    if diffs.is_empty() {
        return Ok(());
    }
    let mut policy = parent.policy.clone();
    policy.workspace.clone_from(&worktree.path);
    let (session, dir) = (parent.session_id.to_string(), worktree.path.clone());
    let seeding =
        tokio::task::spawn_blocking(move || seed_worktree(&policy, &session, &dir, &diffs));
    match keep_lease(parent.store, parent.session_id, parent.lease_owner, seeding).await? {
        Ok(Ok(base)) => children[c].base = Some(base),
        Ok(Err(reason)) => children[c].seed_error = Some(reason),
        Err(error) => children[c].seed_error = Some(error.to_string()),
    }
    Ok(())
}

/// Run the children of a task graph. A child starts when every child it waits
/// for has been settled (ended, and its change applied or not), not when the
/// whole earlier set has ended. The lowest call number goes first, which is the
/// highest priority the graph gave, and at most `max_parallel` run at once.
///
/// Settling happens as each child ends, in the order they end: a change is
/// applied to the parent at that moment. The parent's files are compared with
/// what the last settling left, so a change outside the worktrees is seen at
/// the next end, but it cannot be told which running child made it: that child
/// and every one that ends after it are failed and nothing starts again. A
/// breach made while a change is being applied is not seen.
async fn run_ready(
    parent: Parent<'_>,
    usage: &mut Usage,
    children: &mut [Child],
    max_parallel: usize,
    results: &mut [Option<ToolOutput>],
) -> Result<()> {
    let outside = |root: &Path| (worktree_base(root).ok(), workspace_diff_with(root, "HEAD", &[]));
    let mut settled: Vec<Option<Settled>> = children.iter().map(|_| None).collect();
    let mut applied: Vec<Landed> = Vec::new();
    let mut applied_diffs: Vec<(usize, String)> = Vec::new();
    let mut halted: Option<String> = None;
    let mut waiting: Vec<usize> = (0..children.len()).collect();
    let mut running = FuturesUnordered::new();
    let Some(first) = children.first() else { return Ok(()) };
    let guard = Guard::before(&first.role.child_policy(parent.policy));
    let git_guard = Guard::for_git(parent.workspace);
    let mut baseline = outside(parent.workspace);

    loop {
        // Start the first waiting child whose dependencies are all settled. One
        // that may not start is cancelled, which can make others ready.
        while let Some(at) =
            waiting.iter().position(|&c| children[c].deps.iter().all(|&dep| settled[dep].is_some()))
        {
            let c = waiting[at];
            let why = if let Some(breach) = &halted {
                Some(format!(
                    "it was not started: no further task runs after a sub-agent changed files \
                     outside its worktree ({breach})"
                ))
            } else if cancelled(&parent) {
                Some("the parent was stopped before it started".to_string())
            } else {
                blocked_by(children, c, &settled)
            };
            if why.is_none() && running.len() >= max_parallel {
                break;
            }
            waiting.remove(at);
            let Some(detail) = why else {
                if let Some(earlier) = reusable(&parent, &children[c]).await? {
                    let (output, outcome) = settle_reused(parent, &children[c], &earlier)?;
                    results[c] = Some(output);
                    settled[c] = Some(outcome);
                    continue;
                }
                children[c].worktree =
                    create_experiment_worktree(parent.workspace, &children[c].agent);
                prepare(parent, children, c, &settled, &applied_diffs).await?;
                let child = children[c].clone();
                running.push(async move { (c, run_one(parent, &child).await) });
                continue;
            };
            let child = &children[c];
            results[c] = Some(finish_unrun(
                parent,
                child.role,
                &child.agent,
                &detail,
                AgentState::Cancelled,
            )?);
            settled[c] = Some(Settled {
                why_not: format!("was cancelled ({})", cap(&detail, DEP_WHY_CHARS)),
                state: AgentState::Cancelled.to_string(),
                changes: "none".into(),
                ..Settled::default()
            });
        }
        let Some((c, ended)) = running.next().await else { return Ok(()) };
        let ended = ended?;
        let removed = match &children[c].worktree {
            Ok(worktree) => remove_experiment_worktree(parent.workspace, &worktree.path),
            Err(_) => Ok(()),
        };
        let mut breach = guard.after();
        breach.extend(git_guard.after());
        if outside(parent.workspace) != baseline {
            breach.push("files of the parent workspace changed while the sub-agents ran".into());
        }
        if breach.is_empty() {
            breach.extend(halted.clone());
        }
        let others = !running.is_empty();
        let mut done = settle_all(
            &parent,
            usage,
            children,
            &[c],
            vec![ended],
            &[removed],
            &breach,
            others,
            &mut applied,
        )
        .await?;
        let Some((output, outcome)) = done.pop() else { return Ok(()) };
        if let Some(diff) = &outcome.applied {
            applied_diffs.push((c, diff.clone()));
        }
        results[c] = Some(output);
        settled[c] = Some(outcome);
        baseline = outside(parent.workspace);
        if !breach.is_empty() {
            halted = Some(breach.join(", "));
        }
    }
}

/// The verified result of an earlier session's identical task that `child` may
/// reuse instead of running, or `None`.
///
/// Identical means the same role and task text (with its files) and the same
/// contract. The earlier task must have ended verified, and the contract must
/// pass now against the parent workspace: a result is reused only while the
/// check that made it verified still holds, so reverted or changed work is run
/// again. A task with no contract is never reused, as it cannot end verified.
async fn reusable(parent: &Parent<'_>, child: &Child) -> Result<Option<Reusable>> {
    let Some(contract) = child.contract.clone() else { return Ok(None) };
    let Some(earlier) = earlier_verified(
        parent.store,
        &parent.workspace.display().to_string(),
        parent.session_id,
        &instruction_hash(child.role, &child.task),
        &contract_hash(&contract),
    )?
    else {
        return Ok(None);
    };
    let dir = parent.workspace.to_path_buf();
    // The re-check runs commands as the `shell` tool does, under the parent's policy.
    let runner = parent.config.command_runner(parent.policy.clone());
    let checking = tokio::task::spawn_blocking(move || {
        let standing = beast_verify::load_standing_contracts(&dir).ok()?;
        let contract = beast_verify::with_standing(Some(contract), standing)?;
        let outcome = beast_verify::verify(beast_verify::VerifyRequest {
            commands: Some(&runner),
            contract: &contract,
            workspace: &dir,
            baseline_failures: &[],
            current_failures: &[],
            diff: None,
            intent: None,
        });
        Some(outcome.verdict == beast_kernel::Verdict::Verified)
    });
    let holds = keep_lease(parent.store, parent.session_id, parent.lease_owner, checking).await?;
    Ok(matches!(holds, Ok(Some(true))).then_some(earlier))
}

/// End `child` without running it, because `earlier` is its verified result
/// from before. The row ends done and `agent_finished` says verified and where
/// the result came from; nothing is applied, so what the earlier run changed is
/// only there if it is still in the workspace, which the contract check says.
fn settle_reused(
    parent: Parent<'_>,
    child: &Child,
    earlier: &Reusable,
) -> Result<(ToolOutput, Settled)> {
    let (role, agent) = (child.role, child.agent.as_str());
    let origin = format!("task `{}` of session {}", earlier.task, earlier.session);
    parent.store.finish_agent(
        agent,
        AgentState::Done.as_str(),
        &format!("not run: reused the verified result of {origin}"),
    )?;
    parent.store.append_event(
        parent.session_id,
        "agent_finished",
        json!({
            "agent": agent,
            "role": role.as_str(),
            "session": Value::Null,
            "state": AgentState::Done.as_str(),
            "status": "verified",
            "verdict": "verified",
            "applied": false,
            "files": Vec::<String>::new(),
            "summary": earlier.summary,
            "reused_from": {"session": earlier.session, "task": earlier.task},
            "usage": usage_json(&Usage::default()),
        }),
    )?;
    let output = ToolOutput {
        content: format!(
            "sub-agent {role} (agent {agent}) was not run: an identical task ended verified              before ({origin}) and its contract still passes. Its final message then:\n{}",
            earlier.summary
        ),
        is_error: false,
        exit_code: Some(0),
        files_touched: Vec::new(),
    };
    let outcome = Settled {
        satisfied: true,
        state: AgentState::Done.to_string(),
        changes: format!("none now (reused the verified result of {origin})"),
        summary: earlier.summary.clone(),
        ..Settled::default()
    };
    Ok((output, outcome))
}

/// Why child `c` may not start, from what the children it waits for left:
/// the first that did not end done, or whose change was not applied.
fn blocked_by(children: &[Child], c: usize, settled: &[Option<Settled>]) -> Option<String> {
    children[c].deps.iter().find_map(|&d| {
        let outcome = settled[d].as_ref()?;
        (!outcome.satisfied).then(|| {
            format!(
                "it was not started because dependency `{}` (agent {}) {}",
                children[d].link.label.as_deref().unwrap_or("?"),
                children[d].agent,
                outcome.why_not
            )
        })
    })
}

/// The part of child `c`'s task that reports what each child it waits for
/// directly did. Empty when it waits for none.
fn dependency_context(children: &[Child], c: usize, settled: &[Option<Settled>]) -> String {
    let mut text = String::new();
    for &d in &children[c].deps {
        let (child, outcome) = (&children[d], settled[d].clone().unwrap_or_default());
        text.push_str(&format!(
            "\n- `{}` ({}, agent {}): ended {}; changes: {}\n  Final message: {}\n",
            child.link.label.as_deref().unwrap_or("?"),
            child.role,
            child.agent,
            outcome.state,
            outcome.changes,
            outcome.summary.replace('\n', "\n  "),
        ));
    }
    if text.is_empty() {
        return text;
    }
    format!(
        "\n\nYou were started after these sub-agents ended. The changes of theirs that were \
         applied, and of the ones they waited for, are already in your copy:{text}"
    )
}

/// The most file names a dependent's task lists for one dependency.
const DEP_FILES: usize = 20;
/// The most characters of one such name.
const DEP_FILE_CHARS: usize = 120;

/// The names of the files a dependency changed, for the task of the call that
/// waits for it: at most [`DEP_FILES`] of them, each cut and redacted, with the
/// count of the rest. A file name is text the dependency chose.
fn file_list(files: &[String]) -> String {
    let mut names: Vec<String> =
        files.iter().take(DEP_FILES).map(|name| cap(&redact(name), DEP_FILE_CHARS)).collect();
    if files.len() > DEP_FILES {
        names.push(format!("and {} more", files.len() - DEP_FILES));
    }
    names.join(", ")
}

/// Put the applied changes of the children `diffs` came from into the worktree
/// at `dir`, in the order they were applied to the parent, and return the id
/// of a git tree holding the result. The child's own change is read against
/// that tree.
///
/// The tree is only an object in the repository's store: no commit is made, no
/// ref is written, and the parent's HEAD, index, and files are not touched.
/// The worktree's own index is used, and goes with the worktree.
fn seed_worktree(
    policy: &Policy,
    session: &str,
    dir: &Path,
    diffs: &[String],
) -> std::result::Result<String, String> {
    let claims = std::collections::HashMap::new();
    for diff in diffs {
        apply_unified_diff(policy, session, &claims, diff).map_err(|error| {
            format!("a change of a dependency did not apply to the sub-agent's copy: {error}")
        })?;
    }
    let git = |args: &[&str]| -> std::result::Result<String, String> {
        let output = beast_tools::git_in(dir)
            .args(args)
            .output()
            .map_err(|error| format!("git failed to start: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    };
    git(&["add", "-A"])?;
    let tree = git(&["write-tree"])?;
    if tree.is_empty() || tree.chars().any(char::is_whitespace) {
        return Err("git write-tree returned an unusable tree".into());
    }
    Ok(tree)
}

/// Sort the calls of a batch into the ones answered at once, the repeats, and
/// the children to run, and give each child its share of the budget.
fn plan_batch(
    parent: &Parent<'_>,
    usage: &Usage,
    calls: &[&Value],
    unrun: &[Unrun<'_>],
) -> Result<Planned> {
    let mut answered: Vec<Option<ToolOutput>> = calls.iter().map(|_| None).collect();
    let mut repeats = Vec::new();
    let mut candidates: Vec<(usize, Key, Link)> = Vec::new();
    let mut earlier: Vec<Option<Key>> = Vec::with_capacity(calls.len());
    // The graph holds the calls that are not part of the batch first, then
    // every call of it, so a call's node is `unrun.len() + call`.
    let mut nodes: Vec<Node> = unrun
        .iter()
        .map(|call| Node {
            label: label_of(call.arguments),
            after: Vec::new(),
            refused: Some(call.reason.clone()),
        })
        .collect();
    for (call, arguments) in calls.iter().enumerate() {
        let mut node = Node { label: label_of(arguments), after: Vec::new(), refused: None };
        if !offered(parent.policy, parent.env.budget) {
            answered[call] = Some(ToolOutput::error(unavailable(parent.policy, parent.env.budget)));
            node.refused = Some("spawn_agent is not available in this run".into());
            nodes.push(node);
            earlier.push(None);
            continue;
        }
        let (key, link) = match parse_call(arguments) {
            Ok(parsed) => parsed,
            Err(output) => {
                node.refused = Some(output.content.clone());
                nodes.push(node);
                answered[call] = Some(output);
                earlier.push(None);
                continue;
            }
        };
        let repeat = repeat_of(parent.store, parent.session_id, &key, &earlier)?;
        earlier.push(Some(key.clone()));
        if let Some(repeat) = repeat {
            node.refused = Some("it repeats the work of another sub-agent".into());
            nodes.push(node);
            repeats.push((call, repeat));
            continue;
        }
        node.after.clone_from(&link.after);
        nodes.push(node);
        candidates.push((call, key, link));
    }
    if candidates.is_empty() {
        return Ok(Planned::nothing_to_run(answered, repeats));
    }

    let offset = unrun.len();
    let mut graph = Graph::build(&nodes);
    let say =
        |reason: &str| ToolOutput::error(format!("spawn_agent: {reason}. No agent was started."));
    let mut survivors = Vec::with_capacity(candidates.len());
    for (call, key, link) in candidates {
        match graph.refusal(offset + call) {
            Some(reason) => answered[call] = Some(say(reason)),
            None => survivors.push((call, key, link)),
        }
    }
    if survivors.is_empty() {
        return Ok(Planned::nothing_to_run(answered, repeats));
    }

    let refuse_all = |survivors: Vec<(usize, Key, Link)>,
                      answered: &mut Vec<Option<ToolOutput>>,
                      text: String| {
        for (call, _, _) in survivors {
            answered[call] = Some(ToolOutput::error(text.clone()));
        }
    };
    // One split across every call that can run, as for a batch that runs all
    // at once: what a call that is never started would have used is not given
    // to the others, so the parent's limits bound the whole tree.
    let ways = u32::try_from(survivors.len()).unwrap_or(u32::MAX);
    let (shared, shared_spent) =
        match share_of_remaining(parent.env.budget, &usage.since(parent.env.allowance), ways) {
            Ok(shared) => shared,
            Err(reason) => {
                refuse_all(survivors, &mut answered, format!("spawn_agent: {reason}"));
                return Ok(Planned::nothing_to_run(answered, repeats));
            }
        };
    let mut carved: Vec<(usize, Key, Link, Budget)> = Vec::with_capacity(survivors.len());
    for (call, key, link) in survivors {
        let role_config = parent.config.agents.roles.get(&key.0).cloned().unwrap_or_default();
        match carve_budget(&shared, &shared_spent, usage.started_ms, now_ms(), &role_config) {
            Ok(budget) => carved.push((call, key, link, budget)),
            Err(reason) => {
                // What waits for this call is refused with it.
                graph.refuse(offset + call, format!("spawn_agent: {reason}"));
                answered[call] = Some(ToolOutput::error(format!("spawn_agent: {reason}")));
            }
        }
    }
    let mut runnable = Vec::with_capacity(carved.len());
    for (call, key, link, budget) in carved {
        match graph.refusal(offset + call) {
            Some(reason) => answered[call] = Some(say(reason)),
            None => runnable.push((call, key, link, budget)),
        }
    }
    // The worktrees are made from the parent's HEAD, so the parent must be the
    // top of a git checkout with a commit. Nothing is recorded before this.
    if !runnable.is_empty() && !has_checkout(parent.workspace) {
        for (call, ..) in runnable {
            answered[call] =
                Some(ToolOutput::error(format!("{NEEDS_CHECKOUT} No agent was started.")));
        }
        return Ok(Planned::nothing_to_run(answered, repeats));
    }

    // Plans in call order; the graph names calls, so map each to its plan.
    let mut plan_of = std::collections::HashMap::new();
    for (at, (call, ..)) in runnable.iter().enumerate() {
        plan_of.insert(offset + call, at);
    }
    let plans: Vec<Plan> = runnable
        .into_iter()
        .map(|(call, (role, task), link, budget)| Plan {
            call,
            role,
            role_config: parent.config.agents.roles.get(&role).cloned().unwrap_or_default(),
            task,
            budget,
            link,
            deps: graph
                .deps(offset + call)
                .iter()
                .filter_map(|d| plan_of.get(d).copied())
                .collect(),
        })
        .collect();
    let waves = graph
        .waves()
        .into_iter()
        .map(|wave| wave.into_iter().filter_map(|node| plan_of.get(&node).copied()).collect())
        .collect();
    Ok(Planned { answered, repeats, plans, waves })
}

/// Run one child of a wave to its end and read the change it left. `Err` is a
/// store failure or a lost lease.
async fn run_one(parent: Parent<'_>, child: &Child) -> Result<Ended> {
    let (store, session_id) = (parent.store, parent.session_id);
    let worktree = match &child.worktree {
        Ok(worktree) => worktree,
        Err(error) => {
            return Ok(Ended::CouldNotRun(format!("the worktree could not be created: {error}")));
        }
    };
    if let Some(reason) = &child.seed_error {
        return Ok(Ended::CouldNotRun(reason.clone()));
    }
    // A child that has not begun when the parent is stopped never does.
    if cancelled(&parent) {
        return Ok(Ended::NotStarted);
    }
    // The wall clock kept running while this child waited for a free place.
    let Some(wall) = wall_left(child.budget.max_wall_ms, child.deadline_ms, now_ms()) else {
        return Ok(Ended::CouldNotRun(format!(
            "{} by the time a place was free for it",
            nothing("wall clock")
        )));
    };
    let budget = Budget { max_wall_ms: wall, ..child.budget.clone() };
    store.start_agent(&child.agent, Some(&worktree.path.display().to_string()))?;

    let role = child.role;
    let mut child_policy = role.child_policy(parent.policy);
    child_policy.workspace.clone_from(&worktree.path);
    let mut request = RunRequest::task(format!(
        "{}\n\nYou work in an isolated copy of the repository at its last commit. A change you \
         make comes back to the parent as a patch, and only if your role may write.\n\nTask: {}{}",
        role.brief(),
        child.task,
        child.context
    ));
    request.script = parent.env.request.child_scripts.get(child.ordinal).cloned();
    request.escalation_scripts =
        parent.env.request.child_escalation_scripts.get(child.ordinal).cloned().unwrap_or_default();
    request.contract.clone_from(&child.contract);
    request.profile = Some(parent.env.profile.clone());
    request.budget = Some(budget);
    request.policy_override = Some(child_policy);
    request.workspace_override = Some(worktree.path.clone());
    request.isolated = true;
    // The worktree has no .beast of its own: hooks, filter packs, and standing
    // contracts are the parent's.
    request.extensions_root =
        Some(parent.env.request.extensions_root.clone().unwrap_or_else(|| parent.workspace.into()));
    request.cancel.clone_from(&parent.env.request.cancel);
    if !role.writes() {
        // A subscription CLI that runs its own agent is held read-only too.
        request.permission_mode = Some("plan".into());
    }
    let mut child_config = parent.config.clone();
    if let Some(model) = &child.role_config.model {
        child_config.model.clone_from(model);
    }

    let ran = keep_lease(
        store,
        session_id,
        parent.lease_owner,
        Box::pin(execute(store, &child_config, request)),
    )
    .await?;
    let report = match ran {
        Ok(report) => report,
        Err(error) => {
            return Ok(Ended::CouldNotRun(format!("the sub-agent could not run: {error}")))
        }
    };
    let (dir, base) =
        (worktree.path.clone(), child.base.clone().unwrap_or_else(|| worktree.revision.clone()));
    let taking = tokio::task::spawn_blocking(move || {
        workspace_diff_with(&dir, &base, &["--no-renames", "--src-prefix=a/", "--dst-prefix=b/"])
    });
    // A lost lease ends the parent run: it must not be taken for a git failure
    // and settled into a session that another run now holds.
    let diff = match keep_lease(store, session_id, parent.lease_owner, taking).await? {
        Ok(Some(diff)) => Ok(diff),
        _ => Err("git could not read the change in the sub-agent's worktree".to_string()),
    };
    Ok(Ended::Ran { report: Box::new(report), diff })
}

/// Charge, settle, and record the children `active` of one wave, in call
/// order. Only now are diffs applied, one at a time, so a diff that an earlier
/// child's change made stale is refused instead of half-applied. `applied`
/// holds the agents whose change was already applied to the parent this turn.
#[allow(clippy::too_many_arguments)]
async fn settle_all(
    parent: &Parent<'_>,
    usage: &mut Usage,
    children: &[Child],
    active: &[usize],
    ended: Vec<Ended>,
    removed: &[std::result::Result<(), String>],
    breach: &[String],
    // Whether other children were running while these ended.
    concurrent: bool,
    applied: &mut Vec<Landed>,
) -> Result<Vec<(ToolOutput, Settled)>> {
    let store = parent.store;
    let batch = concurrent || active.len() > 1;
    let mut outputs = Vec::with_capacity(active.len());
    for ((&c, ended), removed) in active.iter().zip(ended).zip(removed) {
        let child = &children[c];
        let (role, agent) = (child.role, child.agent.as_str());
        let unsatisfied = |state: AgentState, why: String| Settled {
            satisfied: false,
            why_not: why,
            state: state.to_string(),
            changes: "none".into(),
            ..Settled::default()
        };
        let (output, outcome) = match ended {
            Ended::NotStarted => {
                let (state, detail) = if breach.is_empty() {
                    (AgentState::Cancelled, "the parent was stopped before it started".to_string())
                } else {
                    (AgentState::Failed, unrun_breach("it never started", breach))
                };
                let outcome = unsatisfied(state, format!("ended {state} ({detail})"));
                (finish_unrun(*parent, role, agent, &detail, state)?, outcome)
            }
            Ended::CouldNotRun(detail) => {
                let detail = if breach.is_empty() { detail } else { unrun_breach(&detail, breach) };
                let outcome = unsatisfied(
                    AgentState::Failed,
                    format!("ended failed ({})", cap(&detail, DEP_WHY_CHARS)),
                );
                (finish_unrun(*parent, role, agent, &detail, AgentState::Failed)?, outcome)
            }
            Ended::Ran { report, diff } => {
                charge(usage, &report.usage);
                store.set_agent_session(agent, &report.session_id)?;
                // An agent that reached outside its worktree failed, whatever it reports.
                let state = if breach.is_empty() {
                    state_of(&report, cancelled(parent))
                } else {
                    AgentState::Failed
                };
                let paths = diff.as_ref().map(|diff| patch_target_paths(diff)).unwrap_or_default();
                let text = diff.as_ref().ok().cloned().unwrap_or_default();
                // A change of a call this one waited for was never hidden from it.
                let hidden_changes: Vec<&Landed> = applied
                    .iter()
                    .filter(|landed| {
                        !child.closure.iter().any(|&d| children[d].agent == landed.agent)
                    })
                    .collect();
                let hidden: Vec<(String, Vec<String>)> = hidden_changes
                    .iter()
                    .map(|landed| (landed.agent.clone(), landed.paths.clone()))
                    .collect();
                // With `block_on_merge_conflict` the check runs before the change is applied,
                // and a conflict with an earlier change of the batch stops it.
                let checked_first = parent.config.agents.block_on_merge_conflict
                    && role.writes()
                    && state == AgentState::Done
                    && !matches!(report.status, TaskStatus::Rejected)
                    && !text.trim().is_empty();
                let early = if checked_first {
                    merge_note_for(parent, child, &text, &hidden_changes)
                } else {
                    None
                };
                let change = match early.as_ref().filter(|note| note.conflict) {
                    Some(note) => Change::NotApplied {
                        reason: format!(
                            "blocked by the merge check ([agents] block_on_merge_conflict): {}",
                            note.text
                        ),
                        diff: text.clone(),
                    },
                    None => settle(parent, role, &report, state, diff, &hidden).await?,
                };
                let mut merge_note = early.as_ref().map(|note| note.text.clone());
                // In a task graph a task is done only when a contract check passed.
                let unverified = state == AgentState::Done
                    && parent.env.request.task_graph.is_some()
                    && report.status != TaskStatus::Verified;
                let mut outcome =
                    Settled {
                        satisfied: state == AgentState::Done && !unverified,
                        why_not: if unverified {
                            format!(
                            "ended done but no contract check passed for it (status {}, verdict \
                             {}{})",
                            crate::status_name(&report.status),
                            report.verdict,
                            if child.contract.is_none() { "; the task has no contract" } else { "" }
                        )
                        } else {
                            format!("ended {state} (status {})", crate::status_name(&report.status))
                        },
                        state: state.to_string(),
                        changes: "none".into(),
                        summary: cap(&redact(&report.assistant_text), DEP_SUMMARY_CHARS),
                        applied: None,
                    };
                match &change {
                    Change::Applied(files) => {
                        outcome.changes = format!("applied to the workspace: {}", file_list(files));
                        if !checked_first {
                            merge_note = merge_note_for(parent, child, &text, &hidden_changes)
                                .map(|note| note.text);
                        }
                        applied.push(Landed {
                            agent: agent.to_string(),
                            paths,
                            diff: text.clone(),
                            seeded: child.base.is_some(),
                        });
                        outcome.applied = Some(text);
                    }
                    Change::NotApplied { reason, .. } => {
                        outcome.satisfied = false;
                        outcome.changes = "NOT applied to the workspace".into();
                        if state == AgentState::Done {
                            outcome.why_not = format!(
                                "ended done but its change was not applied ({})",
                                cap(reason, DEP_WHY_CHARS)
                            );
                        }
                    }
                    Change::Discarded(_) | Change::Empty => {}
                }
                let output = finish(
                    *parent,
                    FinishedChild {
                        role,
                        agent,
                        report: &report,
                        state,
                        change,
                        removed: removed.clone(),
                        breach: breach.to_vec(),
                        batch,
                        merge_note,
                    },
                )?;
                (output, outcome)
            }
        };
        outputs.push((output, outcome));
    }
    Ok(outputs)
}

/// The wall-clock limit of a child that starts at `now`: what it was given,
/// or what is left until the parent's `deadline` if that is less. `None` when
/// nothing is left.
fn wall_left(given: u64, deadline: u128, now: u128) -> Option<u64> {
    let left = u64::try_from(deadline.saturating_sub(now)).unwrap_or(u64::MAX);
    Some(given.min(left)).filter(|wall| *wall > 0)
}

fn unrun_breach(detail: &str, breach: &[String]) -> String {
    format!(
        "{detail}; a sub-agent of the batch changed files outside its worktree: {}",
        breach.join(", ")
    )
}

/// What the parent has left, divided evenly among `ways` children that run
/// together, as the budget and usage to carve each child's budget from.
///
/// Requests, tokens, cost, and tool calls are split by integer division, after
/// one tool call per child is held back for the spawn call itself. Wall
/// time is not: the children run at the same time. A limit with nothing left
/// in a share is an error, as it is for one child. With one child the parent's
/// own figures are returned unchanged.
fn share_of_remaining(
    parent: &Budget,
    spent: &Usage,
    ways: u32,
) -> std::result::Result<(Budget, Usage), String> {
    if ways <= 1 {
        return Ok((parent.clone(), spent.clone()));
    }
    let divide = |left: u64| left / u64::from(ways);
    let requests =
        u32::try_from(divide(u64::from(parent.max_requests.saturating_sub(spent.requests))))
            .unwrap_or(0);
    let input = divide(parent.max_input_tokens.saturating_sub(spent.input_tokens_estimate));
    let output = divide(parent.max_output_tokens.saturating_sub(spent.output_tokens_estimate));
    // Each spawn call is itself a tool call of the parent, counted after the
    // batch, so one per child is held back.
    let tool_calls = u32::try_from(divide(u64::from(
        parent.max_tool_calls.saturating_sub(spent.tool_calls).saturating_sub(ways),
    )))
    .unwrap_or(0);
    let cost = divide(parent.max_cost_micros.saturating_sub(spent.estimated_cost_micros));
    if requests == 0 {
        return Err(nothing("request"));
    }
    if input == 0 || output == 0 {
        return Err(nothing("token"));
    }
    if tool_calls == 0 {
        return Err(nothing("tool call"));
    }
    // A parent whose own cost limit is 0 passes that limit on unchanged.
    if parent.max_cost_micros > 0 && cost == 0 {
        return Err(nothing("cost"));
    }
    let share = Budget {
        max_requests: requests,
        max_input_tokens: input,
        max_output_tokens: output,
        max_tool_calls: tool_calls,
        max_cost_micros: cost,
        ..parent.clone()
    };
    Ok((share, Usage { started_ms: spent.started_ms, ..Usage::default() }))
}

fn nothing(what: &str) -> String {
    format!("nothing is left of the {what} budget for a sub-agent")
}

/// What the budget of a child is, given what its parent has left.
///
/// Every counted limit is the parent's remaining amount, so the parent's
/// limits bound the whole tree. The role's own caps lower it further. A child
/// never delegates. `Err` names the limit that has nothing left.
pub(crate) fn carve_budget(
    parent: &Budget,
    spent: &Usage,
    started_ms: u128,
    now: u128,
    role: &RoleConfig,
) -> std::result::Result<Budget, String> {
    let elapsed = u64::try_from(now.saturating_sub(started_ms)).unwrap_or(u64::MAX);
    let mut requests = parent.max_requests.saturating_sub(spent.requests);
    let mut input = parent.max_input_tokens.saturating_sub(spent.input_tokens_estimate);
    let mut output = parent.max_output_tokens.saturating_sub(spent.output_tokens_estimate);
    if let Some(cap) = role.max_requests {
        requests = requests.min(cap);
    }
    if let Some(cap) = role.max_tokens {
        input = input.min(cap);
        output = output.min(cap);
    }
    let wall = parent.max_wall_ms.saturating_sub(elapsed);
    let tool_calls = parent.max_tool_calls.saturating_sub(spent.tool_calls);
    if requests == 0 {
        return Err(nothing("request"));
    }
    if input == 0 || output == 0 {
        return Err(nothing("token"));
    }
    if wall == 0 {
        return Err(nothing("wall clock"));
    }
    if tool_calls == 0 {
        return Err(nothing("tool call"));
    }
    if parent.max_cost_micros > 0 && spent.estimated_cost_micros >= parent.max_cost_micros {
        return Err(nothing("cost"));
    }
    Ok(Budget {
        max_input_tokens: input,
        max_output_tokens: output,
        max_requests: requests,
        max_cost_micros: parent.max_cost_micros.saturating_sub(spent.estimated_cost_micros),
        max_tool_calls: tool_calls,
        max_delegations: 0,
        max_wall_ms: wall,
        max_loop_turns: parent.max_loop_turns,
        max_cost_micros_per_day: parent.max_cost_micros_per_day,
    })
}

/// Add what a child spent to its parent's usage.
fn charge(parent: &mut Usage, child: &Usage) {
    parent.requests = parent.requests.saturating_add(child.requests);
    parent.tool_calls = parent.tool_calls.saturating_add(child.tool_calls);
    parent.input_tokens_estimate =
        parent.input_tokens_estimate.saturating_add(child.input_tokens_estimate);
    parent.output_tokens_estimate =
        parent.output_tokens_estimate.saturating_add(child.output_tokens_estimate);
    parent.cached_tokens = parent.cached_tokens.saturating_add(child.cached_tokens);
    parent.estimated_cost_micros =
        parent.estimated_cost_micros.saturating_add(child.estimated_cost_micros);
    if let Some(tokens) = child.actual_input_tokens {
        parent.actual_input_tokens = Some(parent.actual_input_tokens.unwrap_or(0) + tokens);
    }
    if let Some(tokens) = child.actual_output_tokens {
        parent.actual_output_tokens = Some(parent.actual_output_tokens.unwrap_or(0) + tokens);
    }
    if let Some(cost) = child.actual_cost_micros {
        parent.actual_cost_micros = Some(parent.actual_cost_micros.unwrap_or(0) + cost);
    }
}

fn usage_json(usage: &Usage) -> Value {
    json!({
        "requests": usage.requests,
        "tool_calls": usage.tool_calls,
        "input_tokens": usage.input_tokens_estimate,
        "output_tokens": usage.output_tokens_estimate,
        "cost_micros": usage.estimated_cost_micros,
    })
}

/// What became of the change a child made.
enum Change {
    /// A role that does not write. The files its worktree changed, if any.
    Discarded(Vec<String>),
    /// A role that writes and changed nothing.
    Empty,
    Applied(Vec<String>),
    NotApplied {
        reason: String,
        diff: String,
    },
}

/// How a child that ran ended, from the parent's side.
fn state_of(report: &RunReport, cancelled: bool) -> AgentState {
    if cancelled {
        return AgentState::Cancelled;
    }
    match report.status {
        TaskStatus::Verified | TaskStatus::Unverified | TaskStatus::Rejected => AgentState::Done,
        _ => AgentState::Failed,
    }
}

/// Decide what happens to the child's change.
///
/// `earlier` holds the agents of the same batch whose change was already
/// applied, with the files each changed. A diff that touches one of those
/// files and cannot be applied says which agent came first.
async fn settle(
    parent: &Parent<'_>,
    role: AgentRole,
    report: &RunReport,
    state: AgentState,
    diff: std::result::Result<String, String>,
    earlier: &[(String, Vec<String>)],
) -> Result<Change> {
    if !role.writes() {
        let diff = diff.unwrap_or_default();
        return Ok(Change::Discarded(if diff.trim().is_empty() {
            Vec::new()
        } else {
            patch_target_paths(&diff)
        }));
    }
    let diff = match diff {
        Ok(diff) => diff,
        // Unreadable is not empty: say so instead of reporting no change.
        Err(reason) => return Ok(Change::NotApplied { reason, diff: String::new() }),
    };
    if diff.trim().is_empty() {
        return Ok(Change::Empty);
    }
    let refuse = |reason: String| Ok(Change::NotApplied { reason, diff: diff.clone() });
    if state != AgentState::Done {
        return refuse(format!("the sub-agent did not finish normally (state {state})"));
    }
    if matches!(report.status, TaskStatus::Rejected) {
        return refuse("the sub-agent's work was rejected by a contract check".into());
    }
    let overlap = overlap_note(&diff, earlier);
    let explain = |reason: String| match &overlap {
        Some(note) => format!("{reason}; {note}"),
        None => reason,
    };
    if let Some(reason) = unsupported_shape(&diff, parent.workspace) {
        return refuse(explain(reason));
    }
    Ok(match apply_to_parent(parent, &diff).await? {
        Change::NotApplied { reason, diff } => Change::NotApplied { reason: explain(reason), diff },
        other => other,
    })
}

/// A change of one agent that was applied to the parent earlier in the turn.
struct Landed {
    agent: String,
    /// The files it changed.
    paths: Vec<String>,
    diff: String,
    /// Whether it was made in a worktree seeded with other agents' changes, so
    /// its diff is not against the worktree's commit.
    seeded: bool,
}

/// What a three-way merge says about `diff`, the change `child` just had
/// applied, and the changes of `earlier` agents of the turn that changed a
/// file it also changed, which neither could see. `None` when there is nothing
/// to say: no shared file, or the merge is clean.
///
/// A diff is merged against the commit its agent's worktree was made at, so a
/// change made on top of other agents' changes is not checked, and the note
/// says so. By default this only tells the parent that the two edit the same
/// definition (or the same lines) and should be read together; with
/// `[agents] block_on_merge_conflict` the caller asks first and does not apply
/// a change whose note has `conflict` set.
fn merge_note_for(
    parent: &Parent<'_>,
    child: &Child,
    diff: &str,
    earlier: &[&Landed],
) -> Option<MergeNote> {
    let mine = patch_target_paths(diff);
    let sharing: Vec<&&Landed> = earlier
        .iter()
        .filter(|landed| landed.paths.iter().any(|path| mine.contains(path)))
        .collect();
    if sharing.is_empty() {
        return None;
    }
    let Ok(worktree) = &child.worktree else { return None };
    let (checkable, seeded): (Vec<&&Landed>, Vec<&&Landed>) =
        sharing.into_iter().partition(|landed| !landed.seeded);
    if child.base.is_some() || checkable.is_empty() {
        let who: Vec<&str> = seeded.iter().map(|landed| landed.agent.as_str()).collect();
        // shortcut: a change that could not be checked never blocks; only a found conflict does.
        return Some(MergeNote {
            text: format!(
                "not done for {}: a diff made on top of other sub-agents' changes is not against \
                 one commit, so the two cannot be merged here",
                if who.is_empty() { "this change".to_string() } else { who.join(", ") }
            ),
            conflict: false,
        });
    }
    let mut items = vec![CompeteCandidate { name: child.agent.clone(), diff: diff.to_string() }];
    items.extend(
        checkable.iter().map(|landed| CompeteCandidate {
            name: landed.agent.clone(),
            diff: landed.diff.clone(),
        }),
    );
    let check = check_diffs(parent.workspace, parent.policy, &worktree.revision, &items);
    if let Some(error) = &check.error {
        return Some(MergeNote { text: format!("could not run: {error}"), conflict: false });
    }
    let mut lines: Vec<String> = Vec::new();
    for item in &check.unchecked {
        lines.push(format!(
            "{} could not be checked alone against the commit ({})",
            item.name, item.reason
        ));
    }
    for pair in check.pairs.iter().filter(|pair| !pair.clean) {
        let other = if pair.a == child.agent { &pair.b } else { &pair.a };
        for found in &pair.conflicts {
            let place = found.symbol.as_ref().map_or_else(
                || format!("the same lines of {}", found.file),
                |symbol| format!("`{symbol}` in {}", found.file),
            );
            lines.push(format!(
                "this change and agent {other}'s both edit {place} ({}); the two sub-agents \
                 could not see each other's change, and both were applied, so read the combined code",
                found.kind
            ));
        }
    }
    let conflict = check.pairs.iter().any(|pair| !pair.clean);
    (!lines.is_empty()).then(|| MergeNote { text: lines.join("; "), conflict })
}

/// What the merge check of one change says.
struct MergeNote {
    text: String,
    /// A pair of changes conflicts (not merely could not be checked).
    conflict: bool,
}

/// A note naming the agents of the same batch that already changed a file
/// `diff` changes, or `None`.
fn overlap_note(diff: &str, earlier: &[(String, Vec<String>)]) -> Option<String> {
    let mine = patch_target_paths(diff);
    let (mut agents, mut files) = (Vec::new(), Vec::new());
    for (agent, paths) in earlier {
        let shared: Vec<&String> = paths.iter().filter(|path| mine.contains(path)).collect();
        if shared.is_empty() {
            continue;
        }
        agents.push(agent.as_str());
        for path in shared {
            if !files.contains(&path.as_str()) {
                files.push(path.as_str());
            }
        }
    }
    (!agents.is_empty()).then(|| {
        format!(
            "this diff changes {}, which agent {} of the same batch had applied before this \
             one: the two sub-agents could not see each other's change",
            files.join(", "),
            agents.join(", ")
        )
    })
}

/// Apply `diff` to the parent workspace the way an `apply_patch` call would:
/// under the parent's policy, session, claims, and hooks.
async fn apply_to_parent(parent: &Parent<'_>, diff: &str) -> Result<Change> {
    let (store, session_id) = (parent.store, parent.session_id);
    store.release_stale_claims(now_ms())?;
    let claims = store.claims()?;
    let named = json!({"diff": diff});
    let taken = match claim_before_write(
        store,
        session_id,
        parent.workspace,
        "apply_patch",
        &named,
        &claims,
    )? {
        PreClaim::Refused(reason) => {
            return Ok(Change::NotApplied { reason, diff: diff.to_string() });
        }
        PreClaim::Taken(keys) => keys,
        PreClaim::NotNeeded => Vec::new(),
    };
    let (policy, extensions, isolation) =
        (parent.policy.clone(), parent.extensions.clone(), parent.isolation);
    let (session, text) = (session_id.to_string(), diff.to_string());
    let applying = tokio::task::spawn_blocking(move || {
        run_with_hooks(&policy, &extensions, isolation, "apply_patch", &[], || {
            match apply_unified_diff(&policy, &session, &claims, &text) {
                Ok(files) => ToolOutput {
                    content: format!("patched {}", files.join(", ")),
                    is_error: false,
                    exit_code: Some(0),
                    files_touched: files,
                },
                Err(error) => ToolOutput::error(error),
            }
        })
    });
    let applied = keep_lease(store, session_id, parent.lease_owner, applying)
        .await
        .and_then(|joined| joined.map_err(|error| BeastError::Tool(error.to_string())));
    let (output, outcomes) = match applied {
        Ok(done) => done,
        Err(error) => {
            for key in &taken {
                let _ = store.release_claim(session_id, key);
            }
            return Err(error);
        }
    };
    for (hook, outcome) in outcomes {
        store.append_event(
            session_id,
            "hook",
            json!({"hook": hook, "tool": "apply_patch", "outcome": outcome}),
        )?;
    }
    if output.is_error {
        for key in &taken {
            store.release_claim(session_id, key)?;
        }
        return Ok(Change::NotApplied { reason: output.content, diff: diff.to_string() });
    }
    Ok(Change::Applied(output.files_touched))
}

/// Why `diff` cannot be applied as it stands, or `None`.
///
/// The applier writes text files from hunks. A diff that renames, copies,
/// deletes, changes a mode, or holds binary data would be applied in part or
/// not at all, so it is refused whole. A file the diff creates must not exist
/// in the parent already: the applier would add the lines to it.
pub(crate) fn unsupported_shape(diff: &str, workspace: &Path) -> Option<String> {
    const UNSUPPORTED: [&str; 9] = [
        "Binary files ",
        "GIT binary patch",
        "rename from ",
        "rename to ",
        "copy from ",
        "similarity index ",
        "old mode ",
        "new mode ",
        "deleted file mode ",
    ];
    let lines: Vec<&str> = diff.lines().collect();
    for line in &lines {
        if let Some(found) = UNSUPPORTED.iter().find(|marker| line.starts_with(**marker)) {
            return Some(format!(
                "the diff holds a change the patch applier does not handle ({})",
                found.trim()
            ));
        }
    }
    for pair in lines.windows(2) {
        if pair[0] == "--- /dev/null" {
            if let Some(path) = pair[1].strip_prefix("+++ b/") {
                if workspace.join(path).symlink_metadata().is_ok() {
                    return Some(format!(
                        "{path} was created by the sub-agent but already exists in the workspace"
                    ));
                }
            }
        }
    }
    None
}

struct FinishedChild<'a> {
    role: AgentRole,
    agent: &'a str,
    report: &'a RunReport,
    state: AgentState,
    change: Change,
    removed: std::result::Result<(), String>,
    /// What the batch changed outside its worktrees.
    breach: Vec<String>,
    /// Whether the child ran with others, so a breach cannot be put on it alone.
    batch: bool,
    /// What the merge check found about its change and an earlier agent's.
    merge_note: Option<String>,
}

/// Record the end of a child that ran and build the parent's tool result.
fn finish(parent: Parent<'_>, ended: FinishedChild<'_>) -> Result<ToolOutput> {
    let FinishedChild { role, agent, report, state, change, removed, breach, batch, merge_note } =
        ended;
    let status = crate::status_name(&report.status);
    let verdict = report.verdict.to_string();
    let files: Vec<String> = match &change {
        Change::Applied(files) => files.clone(),
        _ => Vec::new(),
    };
    let applied = matches!(change, Change::Applied(_));
    let mut detail = format!("status {status}; verdict {verdict}; applied {}", files.len());
    if let Err(error) = &removed {
        detail.push_str(&format!("; the worktree was not removed: {error}"));
    }
    if !breach.is_empty() {
        let whose = if batch { "a sub-agent of the batch" } else { "it" };
        detail.push_str(&format!(
            "; {whose} changed files outside its worktree: {}",
            breach.join(", ")
        ));
    }
    parent.store.finish_agent(agent, state.as_str(), &detail)?;
    parent.store.append_event(
        parent.session_id,
        "agent_finished",
        json!({
            "agent": agent,
            "role": role.as_str(),
            "outside_worktree": breach,
            "session": report.session_id,
            "state": state.as_str(),
            "status": status,
            "verdict": verdict,
            "applied": applied,
            "files": files,
            "summary": cap(&redact(&report.assistant_text), DEP_SUMMARY_CHARS),
            "merge_check": merge_note,
            "usage": usage_json(&report.usage),
        }),
    )?;
    let mut text =
        format!("sub-agent {role} (agent {agent}) ended: status {status}, verdict {verdict}.\n");
    match &change {
        Change::Discarded(changed) if changed.is_empty() => {
            text.push_str("Changes: none. This role is read-only, so nothing is ever applied.\n");
        }
        Change::Discarded(changed) => text.push_str(&format!(
            "Changes: this role is read-only, so nothing was applied. Its worktree had changes \
             to {}, which were discarded.\n",
            changed.join(", ")
        )),
        Change::Empty => text.push_str("Changes: none.\n"),
        Change::Applied(files) => {
            text.push_str(&format!("Changes: APPLIED to the workspace: {}.\n", files.join(", ")));
        }
        Change::NotApplied { reason, diff } => text.push_str(&format!(
            "Changes: NOT applied to the workspace: {reason}.\nThe sub-agent's diff, to apply \
             yourself if you want it:\n{}\n",
            cap(diff, DIFF_CHARS)
        )),
    }
    if let Some(note) = &merge_note {
        text.push_str(&format!("Merge check: {note}\n"));
    }
    if let Err(error) = &removed {
        text.push_str(&format!("Its worktree could not be removed: {error}\n"));
    }
    if !breach.is_empty() && batch {
        text.push_str(&format!(
            "A sub-agent of this batch changed files outside its worktree: {}. Which one cannot \
             be told, so every agent of the batch is recorded as failed and nothing from the \
             batch was applied. Policy and acceptance files were put back; check any other file \
             it names.\n",
            breach.join(", ")
        ));
    } else if !breach.is_empty() {
        text.push_str(&format!(
            "The sub-agent changed files outside its worktree, so it is recorded as failed: {}. \
             Policy and acceptance files were put back; check any other file it names.\n",
            breach.join(", ")
        ));
    }
    text.push_str(&format!(
        "Final message of the sub-agent:\n{}",
        cap(&report.assistant_text, REPLY_CHARS)
    ));
    let failed = state != AgentState::Done;
    Ok(ToolOutput {
        content: text,
        is_error: failed,
        exit_code: Some(i32::from(failed)),
        files_touched: files,
    })
}

/// End an agent that never ran, as `state`, and tell the parent.
fn finish_unrun(
    parent: Parent<'_>,
    role: AgentRole,
    agent: &str,
    detail: &str,
    state: AgentState,
) -> Result<ToolOutput> {
    parent.store.finish_agent(agent, state.as_str(), detail)?;
    parent.store.append_event(
        parent.session_id,
        "agent_finished",
        json!({
            "agent": agent,
            "role": role.as_str(),
            "session": Value::Null,
            "state": state.as_str(),
            "status": "not_run",
            "verdict": "not_run",
            "applied": false,
            "files": Vec::<String>::new(),
            "usage": usage_json(&Usage::default()),
        }),
    )?;
    Ok(ToolOutput::error(format!("spawn_agent: {detail}. No change was made.")))
}

/// `text` cut to `limit` characters, with a note of how much was left out.
fn cap(text: &str, limit: usize) -> String {
    let total = text.chars().count();
    if total <= limit {
        return text.to_string();
    }
    let kept: String = text.chars().take(limit).collect();
    format!("{kept}\n[{} more characters not shown]", total - limit)
}

/// Mark every agent whose parent run ended without finishing it as crashed
/// and remove the worktrees such an agent left behind. Returns the rows it
/// changed.
///
/// A worktree that cannot be removed is left where it is; the row still says
/// where it was.
pub fn reap_crashed_agents(store: &Store, workspace: &Path) -> Result<Vec<AgentRow>> {
    let rows = store.mark_crashed_agents(now_ms())?;
    for row in &rows {
        let Some(path) = row.worktree.as_deref().map(PathBuf::from) else { continue };
        // The worktree path says which checkout owns it: <repo>/.beast/worktrees/<name>.
        let owner =
            path.parent().and_then(Path::parent).and_then(Path::parent).map(Path::to_path_buf);
        for repo in std::iter::once(workspace.to_path_buf()).chain(owner) {
            if remove_experiment_worktree(&repo, &path).is_ok() {
                break;
            }
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dependency_file_list_is_cut_to_twenty_names_of_bounded_length() {
        let few = vec!["a.txt".to_string(), "b/c.txt".to_string()];
        assert_eq!(file_list(&few), "a.txt, b/c.txt");
        let many: Vec<String> = (0..25).map(|n| format!("f{n}.txt")).collect();
        let listed = file_list(&many);
        assert!(listed.starts_with("f0.txt, f1.txt"), "{listed}");
        assert!(listed.contains("f19.txt"), "{listed}");
        assert!(!listed.contains("f20.txt"), "{listed}");
        assert!(listed.ends_with("and 5 more"), "{listed}");
        let long = vec!["x".repeat(500)];
        assert!(file_list(&long).chars().count() < 200, "{}", file_list(&long));
    }

    #[test]
    fn a_child_budget_is_what_the_parent_has_left_and_never_delegates() {
        let parent = Budget {
            max_requests: 10,
            max_input_tokens: 1_000,
            max_output_tokens: 500,
            max_cost_micros: 900,
            max_tool_calls: 20,
            max_delegations: 3,
            max_wall_ms: 10_000,
            ..Budget::default()
        };
        let spent = Usage {
            requests: 4,
            input_tokens_estimate: 300,
            output_tokens_estimate: 100,
            estimated_cost_micros: 400,
            tool_calls: 5,
            ..Usage::default()
        };
        let carved = carve_budget(&parent, &spent, 1_000, 3_000, &RoleConfig::default()).unwrap();
        assert_eq!(carved.max_requests, 6);
        assert_eq!((carved.max_input_tokens, carved.max_output_tokens), (700, 400));
        assert_eq!((carved.max_cost_micros, carved.max_tool_calls), (500, 15));
        assert_eq!(carved.max_wall_ms, 8_000);
        assert_eq!(carved.max_delegations, 0);

        let capped = RoleConfig { max_requests: Some(2), max_tokens: Some(50), model: None };
        let carved = carve_budget(&parent, &spent, 1_000, 3_000, &capped).unwrap();
        assert_eq!(carved.max_requests, 2);
        assert_eq!((carved.max_input_tokens, carved.max_output_tokens), (50, 50));
        // A cap cannot raise what the parent has left.
        let loose = RoleConfig { max_requests: Some(99), ..RoleConfig::default() };
        assert_eq!(carve_budget(&parent, &spent, 1_000, 3_000, &loose).unwrap().max_requests, 6);
    }

    #[test]
    fn a_child_gets_nothing_when_the_parent_has_nothing_left() {
        let parent = Budget { max_requests: 3, max_wall_ms: 100, ..Budget::default() };
        let used = |requests| Usage { requests, ..Usage::default() };
        assert!(carve_budget(&parent, &used(3), 0, 10, &RoleConfig::default())
            .unwrap_err()
            .contains("request"));
        assert!(carve_budget(&parent, &used(0), 0, 100, &RoleConfig::default())
            .unwrap_err()
            .contains("wall clock"));
        let zero = RoleConfig { max_requests: Some(0), ..RoleConfig::default() };
        assert!(carve_budget(&parent, &used(0), 0, 10, &zero).is_err());
    }

    #[test]
    fn children_that_run_together_split_what_is_left_evenly_and_roles_cap_the_share() {
        let parent = Budget {
            max_requests: 10,
            max_input_tokens: 1_001,
            max_output_tokens: 500,
            max_cost_micros: 900,
            max_tool_calls: 20,
            max_delegations: 3,
            max_wall_ms: 10_000,
            ..Budget::default()
        };
        let spent = Usage {
            requests: 3,
            input_tokens_estimate: 1,
            output_tokens_estimate: 100,
            estimated_cost_micros: 100,
            tool_calls: 5,
            started_ms: 1_000,
            ..Usage::default()
        };
        // Left: 7 requests, 1000 input, 400 output, 800 cost, 15 tool calls.
        let (share, used) = share_of_remaining(&parent, &spent, 2).unwrap();
        let carved = carve_budget(&share, &used, 1_000, 3_000, &RoleConfig::default()).unwrap();
        assert_eq!(carved.max_requests, 3, "7 / 2, rounded down");
        assert_eq!((carved.max_input_tokens, carved.max_output_tokens), (500, 200));
        // Two of the 15 tool calls are held back for the two spawn calls.
        assert_eq!((carved.max_cost_micros, carved.max_tool_calls), (400, 6));
        assert_eq!(carved.max_wall_ms, 8_000, "wall time is not split");
        assert_eq!(carved.max_delegations, 0);
        // A role cap lowers the share and never raises it.
        let capped = RoleConfig { max_requests: Some(2), max_tokens: Some(50), model: None };
        let carved = carve_budget(&share, &used, 1_000, 3_000, &capped).unwrap();
        assert_eq!((carved.max_requests, carved.max_input_tokens), (2, 50));
        let loose = RoleConfig { max_requests: Some(99), ..RoleConfig::default() };
        assert_eq!(carve_budget(&share, &used, 1_000, 3_000, &loose).unwrap().max_requests, 3);
        // Three ways: the whole tree's limits still bound the sum of the shares.
        let (third, _) = share_of_remaining(&parent, &spent, 3).unwrap();
        assert_eq!((third.max_requests, third.max_tool_calls), (2, 4));
        assert!(third.max_requests * 3 <= 7 && third.max_cost_micros * 3 <= 800);
        assert!(third.max_tool_calls * 3 + 3 <= 15, "the children and their spawn calls fit");
        // One child gets exactly what the parent has left, as before.
        let (whole, same) = share_of_remaining(&parent, &spent, 1).unwrap();
        let carved = carve_budget(&whole, &same, 1_000, 3_000, &RoleConfig::default()).unwrap();
        assert_eq!((carved.max_requests, carved.max_cost_micros), (7, 800));
    }

    #[test]
    fn a_child_that_waited_for_a_place_gets_only_the_wall_time_the_parent_has_left() {
        // Carved 8 s at 3 s into a run that ends at 11 s.
        assert_eq!(wall_left(8_000, 11_000, 3_000), Some(8_000), "started at once");
        assert_eq!(wall_left(8_000, 11_000, 9_500), Some(1_500), "started after a wait");
        assert_eq!(wall_left(8_000, 11_000, 11_000), None, "the parent's time is up");
        assert_eq!(wall_left(8_000, 11_000, 20_000), None);
    }

    #[test]
    fn a_share_of_nothing_is_an_error_and_never_an_unlimited_budget() {
        let spent = |requests, tool_calls, cost| Usage {
            requests,
            tool_calls,
            estimated_cost_micros: cost,
            ..Usage::default()
        };
        let parent =
            Budget { max_requests: 3, max_tool_calls: 10, max_cost_micros: 5, ..Budget::default() };
        // One request left cannot be shared by two.
        assert!(share_of_remaining(&parent, &spent(2, 0, 0), 2).unwrap_err().contains("request"));
        assert!(share_of_remaining(&parent, &spent(0, 9, 0), 2).unwrap_err().contains("tool call"));
        // Two tool calls left are the two spawn calls themselves.
        assert!(share_of_remaining(&parent, &spent(0, 8, 0), 2).unwrap_err().contains("tool call"));
        // A share of no cost under a cost limit is refused.
        assert!(share_of_remaining(&parent, &spent(0, 0, 4), 2).unwrap_err().contains("cost"));
        // A parent with a cost limit of 0 hands that same limit on.
        let free = Budget { max_cost_micros: 0, ..parent };
        assert_eq!(share_of_remaining(&free, &spent(0, 0, 0), 2).unwrap().0.max_cost_micros, 0);
    }

    #[test]
    fn a_diff_the_applier_would_only_half_handle_is_refused_whole() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("there.txt"), "x\n").unwrap();
        let plain = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n";
        assert_eq!(unsupported_shape(plain, dir.path()), None);
        for marker in [
            "rename from a.txt\nrename to b.txt\n",
            "deleted file mode 100644\n",
            "old mode 100644\nnew mode 100755\n",
            "Binary files a/x.png and b/x.png differ\n",
        ] {
            let diff = format!("diff --git a/a b/a\n{marker}");
            assert!(unsupported_shape(&diff, dir.path()).is_some(), "{marker}");
        }
        let creates = "--- /dev/null\n+++ b/there.txt\n@@ -0,0 +1 @@\n+y\n";
        assert!(unsupported_shape(creates, dir.path()).unwrap().contains("already exists"));
        let fresh = "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+y\n";
        assert_eq!(unsupported_shape(fresh, dir.path()), None);
        // A removed line that reads like a header is content, not a header.
        let content = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-rename from x\n+y\n";
        assert_eq!(unsupported_shape(content, dir.path()), None);
    }

    #[test]
    fn a_diff_that_touches_a_file_an_earlier_agent_changed_names_that_agent() {
        let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n";
        let earlier = vec![
            ("agent-1".to_string(), vec!["x.txt".to_string()]),
            ("agent-2".to_string(), vec!["a.txt".to_string(), "y.txt".to_string()]),
        ];
        let note = overlap_note(diff, &earlier).unwrap();
        assert!(note.contains("agent-2") && note.contains("a.txt"), "{note}");
        assert!(!note.contains("agent-1"), "{note}");
        assert_eq!(overlap_note(diff, &earlier[..1]), None);
        assert_eq!(overlap_note(diff, &[]), None);
    }

    #[test]
    fn repeated_work_is_the_same_role_and_task_with_the_space_around_it_cut() {
        let call = |role: &str, task: &str| json!({"role": role, "task": task});
        let key = key_of(&call("reviewer", "  look  ")).unwrap();
        assert_eq!(key, (AgentRole::Reviewer, "look".to_string()));
        assert_eq!(key_of(&call("reviewer", "   ")), None);
        assert_eq!(key_of(&call("nobody", "look")), None);
        assert_eq!(key_of(&json!({"role": "reviewer"})), None);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.db")).unwrap();
        let session = crate::new_session_row(dir.path(), "mock", "mock");
        store.create_session(&session).unwrap();
        assert!(repeat_of(&store, &session.id, &key, &[]).unwrap().is_none());
        let earlier = [None, Some(key.clone())];
        assert!(matches!(
            repeat_of(&store, &session.id, &key, &earlier).unwrap(),
            Some(Repeat::Call(1))
        ));
        let id = store.create_agent(&session.id, "reviewer", "look").unwrap();
        store.start_agent(&id, None).unwrap();
        store.finish_agent(&id, "failed", "x").unwrap();
        match repeat_of(&store, &session.id, &key, &[]).unwrap() {
            Some(Repeat::Agent(found)) => assert_eq!(found, id, "any state counts"),
            _ => panic!("the recorded agent is the repeat"),
        }
        let other = (AgentRole::Investigator, "look".to_string());
        assert!(repeat_of(&store, &session.id, &other, &[]).unwrap().is_none());
    }

    #[test]
    fn a_seeded_worktree_reads_only_its_own_change_and_leaves_the_parent_repository_alone() {
        let dir = tempfile::tempdir().unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}");
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        git(dir.path(), &["init", "-q"]);
        std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
        std::fs::write(dir.path().join("a.txt"), "1\n2\n").unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "seed"]);
        let state = |dir: &Path| {
            [
                &["rev-parse", "HEAD"][..],
                &["for-each-ref"],
                &["stash", "list"],
                &["diff", "--cached"],
                &["status", "--porcelain"],
            ]
            .map(|args| git(dir, args))
            .concat()
        };
        let before = state(dir.path());
        let worktree = create_experiment_worktree(dir.path(), "seeded").unwrap();
        let policy = Policy::workspace_default(worktree.path.clone());
        let created =
            "diff --git a/n.txt b/n.txt\n--- /dev/null\n+++ b/n.txt\n@@ -0,0 +1 @@\n+one\n";
        let edited =
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n-1\n+ONE\n 2\n";
        let tree =
            seed_worktree(&policy, "s", &worktree.path, &[created.into(), edited.into()]).unwrap();
        assert_eq!(std::fs::read_to_string(worktree.path.join("n.txt")).unwrap(), "one\n");
        assert_eq!(std::fs::read_to_string(worktree.path.join("a.txt")).unwrap(), "ONE\n2\n");
        // The seeded state is the base: nothing differs from it yet.
        let own = ["--no-renames", "--src-prefix=a/", "--dst-prefix=b/"];
        assert_eq!(workspace_diff_with(&worktree.path, &tree, &own), Some(String::new()));
        // Against HEAD the same worktree would show the dependency's change too.
        let against_head = workspace_diff_with(&worktree.path, &worktree.revision, &own).unwrap();
        assert!(against_head.contains("ONE"), "{against_head}");
        std::fs::write(worktree.path.join("n.txt"), "one\ntwo\n").unwrap();
        std::fs::write(worktree.path.join("fresh.txt"), "f\n").unwrap();
        let diff = workspace_diff_with(&worktree.path, &tree, &own).unwrap();
        assert!(diff.contains("+two") && diff.contains("fresh.txt"), "{diff}");
        assert!(!diff.contains("ONE") && !diff.contains("--- /dev/null\n+++ b/n.txt"), "{diff}");
        // No commit, ref, stash, or staged change reached the parent repository.
        assert_eq!(state(dir.path()), before);
        remove_experiment_worktree(dir.path(), &worktree.path).unwrap();
        assert_eq!(state(dir.path()), before);
        assert_eq!(git(dir.path(), &["log", "--all", "--oneline"]).lines().count(), 1);
        // A diff that does not fit is an error, not a partial seed.
        let stale = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-zzz\n+y\n";
        let second = create_experiment_worktree(dir.path(), "stale").unwrap();
        let policy = Policy::workspace_default(second.path.clone());
        let error = seed_worktree(&policy, "s", &second.path, &[stale.into()]).unwrap_err();
        assert!(error.contains("did not apply"), "{error}");
        remove_experiment_worktree(dir.path(), &second.path).unwrap();
    }

    #[test]
    fn long_text_is_cut_on_a_character_and_says_how_much_is_missing() {
        assert_eq!(cap("short", 10), "short");
        let cut = cap(&"é".repeat(30), 10);
        assert!(cut.starts_with(&"é".repeat(10)));
        assert!(cut.contains("20 more characters"));
    }
}
