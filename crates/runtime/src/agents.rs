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
use futures::StreamExt;
use serde_json::{json, Value};

use crate::engine::{execute, keep_lease, workspace_diff_with, RunReport, RunRequest};
use crate::extensions::{claim_before_write, run_with_hooks, Extensions, PreClaim};
use crate::{BeastConfig, RoleConfig};

pub(crate) const SPAWN_AGENT: &str = "spawn_agent";

/// The most characters of the child's final message the parent is shown.
const REPLY_CHARS: usize = 8_000;
/// The most characters of an unapplied diff the parent is shown.
const DIFF_CHARS: usize = 20_000;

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
         start agents itself. Several spawn_agent calls in one turn run as one batch, as many at \
         a time as the configuration allows (possibly one), and your remaining budget is split \
         equally among them. They cannot see each \
         other's changes, so tasks that depend on each other must go in separate turns. A call \
         with the same role and task as an earlier sub-agent is refused.",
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

fn unavailable(policy: &Policy, budget: &Budget) -> String {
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

/// Read a call's arguments. A call that cannot run is an error result.
fn parse_call(arguments: &Value) -> std::result::Result<Key, ToolOutput> {
    if let Some(problem) = schema_error(SPAWN_AGENT, &schema(), arguments) {
        return Err(ToolOutput::error(problem));
    }
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    let role = text("role").parse::<AgentRole>().map_err(|e| ToolOutput::error(e.to_string()))?;
    let task = text("task").trim();
    if task.is_empty() {
        return Err(ToolOutput::error("spawn_agent: task must not be empty"));
    }
    Ok((role, task.to_string()))
}

/// The key of a call whose arguments are valid.
pub(crate) fn key_of(arguments: &Value) -> Option<Key> {
    parse_call(arguments).ok()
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
}

/// How each call of a batch is to be answered.
struct Planned {
    /// Calls answered without a child: an error result.
    answered: Vec<Option<ToolOutput>>,
    repeats: Vec<(usize, Repeat)>,
    plans: Vec<Plan>,
}

/// A planned child once its row exists, and its worktree if one could be made.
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
/// store failure or a lost session lease, which end the parent run too; the
/// rows and worktrees of the batch are then ended best-effort first.
///
/// The calls that can run form a batch. Their rows, `agent_spawned` events,
/// and worktrees are made in call order before any child starts. The children
/// then run at the same time, at most `[agents] max_parallel` at once, each
/// with an equal share of what the parent has left. Only after every child
/// has ended are the worktrees removed, the parent's files checked, and the
/// diffs applied, one at a time in call order.
pub(crate) async fn run_batch(
    parent: Parent<'_>,
    usage: &mut Usage,
    calls: &[&Value],
) -> Result<Vec<ToolOutput>> {
    let (store, session_id) = (parent.store, parent.session_id);
    let planned = plan_batch(&parent, usage, calls)?;
    let Planned { mut answered, repeats, plans } = planned;

    // Rows and events first, in call order, so that the Nth spawn of the
    // session takes the Nth scripted run whatever the children then do.
    let mut children: Vec<Child> = Vec::with_capacity(plans.len());
    for plan in plans {
        // The row of this call, once it exists, so a failure after it ends it too.
        let mut made = None;
        let recorded = (|| -> Result<(usize, String)> {
            let ordinal = store.agents_of(session_id)?.len();
            let agent = store.create_agent(session_id, plan.role.as_str(), &redact(&plan.task))?;
            made = Some(agent.clone());
            store.append_event(
                session_id,
                "agent_spawned",
                json!({"agent": agent, "role": plan.role.as_str(), "task": redact(&plan.task)}),
            )?;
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
        });
    }
    let max_parallel = usize::try_from(parent.config.agents.max_parallel.max(1)).unwrap_or(1);
    if children.len() > 1 {
        let ids: Vec<&str> = children.iter().map(|child| child.agent.as_str()).collect();
        store.append_event(
            session_id,
            "agent_batch",
            json!({"agents": ids, "max_parallel": max_parallel}),
        )?;
    }
    for child in &mut children {
        child.worktree = create_experiment_worktree(parent.workspace, &child.agent);
    }

    // The worktrees sit inside the parent checkout, and a shell command is
    // not confined to them. The parent's policy files and acceptance criteria
    // are put back if a child changed them, and any other change to the
    // parent's files while the batch ran fails every agent of it: one
    // snapshot around the whole batch cannot tell which child did it.
    let outside = |root: &Path| (worktree_base(root).ok(), workspace_diff_with(root, "HEAD", &[]));
    let guard =
        children.first().map(|child| Guard::before(&child.role.child_policy(parent.policy)));
    let outside_before = outside(parent.workspace);

    let ended: Vec<(usize, Result<Ended>)> = futures::stream::iter(
        children
            .iter()
            .enumerate()
            .map(|(at, child)| async move { (at, run_one(parent, child).await) }),
    )
    .buffer_unordered(max_parallel)
    .collect()
    .await;

    // Every worktree of the batch is removed whatever happened to its child.
    let removed: Vec<std::result::Result<(), String>> = children
        .iter()
        .map(|child| match &child.worktree {
            Ok(worktree) => remove_experiment_worktree(parent.workspace, &worktree.path),
            Err(_) => Ok(()),
        })
        .collect();
    let mut breach = guard.map(|guard| guard.after()).unwrap_or_default();
    if outside(parent.workspace) != outside_before {
        breach.push("files of the parent workspace changed while the sub-agents ran".into());
    }

    let mut results: Vec<Option<Result<Ended>>> = children.iter().map(|_| None).collect();
    for (at, result) in ended {
        results[at] = Some(result);
    }
    let mut settled = Vec::with_capacity(children.len());
    let mut failure = None;
    for result in results {
        match result {
            Some(Ok(ended)) => settled.push(ended),
            Some(Err(error)) => {
                failure.get_or_insert(error);
            }
            None => {
                failure.get_or_insert(BeastError::Invalid("a sub-agent was never run".into()));
            }
        }
    }
    let settled = match failure {
        Some(error) => Err(error),
        None => settle_all(&parent, usage, &children, settled, &removed, &breach).await,
    };
    let outputs = match settled {
        Ok(outputs) => outputs,
        Err(error) => {
            // Rows that already ended are left as they are: the call fails.
            for child in &children {
                let _ = store.finish_agent(
                    &child.agent,
                    AgentState::Failed.as_str(),
                    &error.to_string(),
                );
            }
            return Err(error);
        }
    };
    for (child, output) in children.iter().zip(outputs) {
        answered[child.call] = Some(output);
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

/// Sort the calls of a batch into the ones answered at once, the repeats, and
/// the children to run, and give each child its share of the budget.
fn plan_batch(parent: &Parent<'_>, usage: &Usage, calls: &[&Value]) -> Result<Planned> {
    let mut answered: Vec<Option<ToolOutput>> = calls.iter().map(|_| None).collect();
    let mut repeats = Vec::new();
    let mut plans = Vec::new();
    let mut earlier: Vec<Option<Key>> = Vec::with_capacity(calls.len());
    for (call, arguments) in calls.iter().enumerate() {
        if !offered(parent.policy, parent.env.budget) {
            answered[call] = Some(ToolOutput::error(unavailable(parent.policy, parent.env.budget)));
            earlier.push(None);
            continue;
        }
        let key = match parse_call(arguments) {
            Ok(key) => key,
            Err(output) => {
                answered[call] = Some(output);
                earlier.push(None);
                continue;
            }
        };
        let repeat = repeat_of(parent.store, parent.session_id, &key, &earlier)?;
        earlier.push(Some(key.clone()));
        if let Some(repeat) = repeat {
            repeats.push((call, repeat));
            continue;
        }
        let (role, task) = key;
        let role_config = parent.config.agents.roles.get(&role).cloned().unwrap_or_default();
        plans.push(Plan { call, role, role_config, task, budget: Budget::default() });
    }
    if plans.is_empty() {
        return Ok(Planned { answered, repeats, plans });
    }

    let refuse_all = |plans: Vec<Plan>, answered: &mut Vec<Option<ToolOutput>>, text: String| {
        for plan in plans {
            answered[plan.call] = Some(ToolOutput::error(text.clone()));
        }
    };
    let ways = u32::try_from(plans.len()).unwrap_or(u32::MAX);
    let (shared, shared_spent) =
        match share_of_remaining(parent.env.budget, &usage.since(parent.env.allowance), ways) {
            Ok(shared) => shared,
            Err(reason) => {
                refuse_all(plans, &mut answered, format!("spawn_agent: {reason}"));
                return Ok(Planned { answered, repeats, plans: Vec::new() });
            }
        };
    let mut runnable = Vec::with_capacity(plans.len());
    for mut plan in plans {
        match carve_budget(&shared, &shared_spent, usage.started_ms, now_ms(), &plan.role_config) {
            Ok(budget) => {
                plan.budget = budget;
                runnable.push(plan);
            }
            Err(reason) => {
                answered[plan.call] = Some(ToolOutput::error(format!("spawn_agent: {reason}")));
            }
        }
    }
    // The worktrees are made from the parent's HEAD, so the parent must be the
    // top of a git checkout with a commit. Nothing is recorded before this.
    if !runnable.is_empty()
        && (!parent.workspace.join(".git").exists() || worktree_base(parent.workspace).is_err())
    {
        refuse_all(
            runnable,
            &mut answered,
            "spawn_agent needs the workspace to be the top of a git checkout with at least one \
             commit: a sub-agent runs in a git worktree of it. No agent was started."
                .to_string(),
        );
        return Ok(Planned { answered, repeats, plans: Vec::new() });
    }
    Ok(Planned { answered, repeats, plans: runnable })
}

/// Run one child of a batch to its end and read the change it left. `Err` is a
/// store failure or a lost lease.
async fn run_one(parent: Parent<'_>, child: &Child) -> Result<Ended> {
    let (store, session_id) = (parent.store, parent.session_id);
    let worktree = match &child.worktree {
        Ok(worktree) => worktree,
        Err(error) => {
            return Ok(Ended::CouldNotRun(format!("the worktree could not be created: {error}")));
        }
    };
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
         make comes back to the parent as a patch, and only if your role may write.\n\nTask: {}",
        role.brief(),
        child.task
    ));
    request.script = parent.env.request.child_scripts.get(child.ordinal).cloned();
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
    let (dir, base) = (worktree.path.clone(), worktree.revision.clone());
    let taking = tokio::task::spawn_blocking(move || {
        workspace_diff_with(&dir, &base, &["--no-renames", "--src-prefix=a/", "--dst-prefix=b/"])
    });
    let diff = match keep_lease(store, session_id, parent.lease_owner, taking).await {
        Ok(Ok(Some(diff))) => Ok(diff),
        _ => Err("git could not read the change in the sub-agent's worktree".to_string()),
    };
    Ok(Ended::Ran { report: Box::new(report), diff })
}

/// Charge, settle, and record every child of a batch, in call order. Only now
/// are diffs applied, one at a time, so a diff that an earlier child's change
/// made stale is refused instead of half-applied.
async fn settle_all(
    parent: &Parent<'_>,
    usage: &mut Usage,
    children: &[Child],
    ended: Vec<Ended>,
    removed: &[std::result::Result<(), String>],
    breach: &[String],
) -> Result<Vec<ToolOutput>> {
    let store = parent.store;
    let batch = children.len() > 1;
    let mut applied: Vec<(String, Vec<String>)> = Vec::new();
    let mut outputs = Vec::with_capacity(children.len());
    for ((child, ended), removed) in children.iter().zip(ended).zip(removed) {
        let (role, agent) = (child.role, child.agent.as_str());
        let output = match ended {
            Ended::NotStarted => {
                let (state, detail) = if breach.is_empty() {
                    (AgentState::Cancelled, "the parent was stopped before it started".to_string())
                } else {
                    (AgentState::Failed, unrun_breach("it never started", breach))
                };
                finish_unrun(*parent, role, agent, &detail, state)?
            }
            Ended::CouldNotRun(detail) => {
                let detail = if breach.is_empty() { detail } else { unrun_breach(&detail, breach) };
                finish_unrun(*parent, role, agent, &detail, AgentState::Failed)?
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
                let change = settle(parent, role, &report, state, diff, &applied).await?;
                if matches!(change, Change::Applied(_)) {
                    applied.push((agent.to_string(), paths));
                }
                finish(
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
                    },
                )?
            }
        };
        outputs.push(output);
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
            "this diff changes {}, which agent {} of the same batch changed first in call order \
             and had applied: the two sub-agents could not see each other's change",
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
fn unsupported_shape(diff: &str, workspace: &Path) -> Option<String> {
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
}

/// Record the end of a child that ran and build the parent's tool result.
fn finish(parent: Parent<'_>, ended: FinishedChild<'_>) -> Result<ToolOutput> {
    let FinishedChild { role, agent, report, state, change, removed, breach, batch } = ended;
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
    fn long_text_is_cut_on_a_character_and_says_how_much_is_missing() {
        assert_eq!(cap("short", 10), "short");
        let cut = cap(&"é".repeat(30), 10);
        assert!(cut.starts_with(&"é".repeat(10)));
        assert!(cut.contains("20 more characters"));
    }
}
