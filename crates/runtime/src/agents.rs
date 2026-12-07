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
    schema_error, worktree_base, Guard, ToolOutput,
};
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
         start agents itself. Sub-agents run one after another.",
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

/// Run the child the model asked for and answer with its result.
///
/// A call that cannot run is an error result, not an `Err`. `Err` is only a
/// store failure or a lost session lease, which end the parent run too.
pub(crate) async fn handle(
    parent: Parent<'_>,
    usage: &mut Usage,
    arguments: &Value,
) -> Result<ToolOutput> {
    if !offered(parent.policy, parent.env.budget) {
        return Ok(ToolOutput::error(unavailable(parent.policy, parent.env.budget)));
    }
    if let Some(problem) = schema_error(SPAWN_AGENT, &schema(), arguments) {
        return Ok(ToolOutput::error(problem));
    }
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    let role = match text("role").parse::<AgentRole>() {
        Ok(role) => role,
        Err(error) => return Ok(ToolOutput::error(error.to_string())),
    };
    let task = text("task").trim().to_string();
    if task.is_empty() {
        return Ok(ToolOutput::error("spawn_agent: task must not be empty"));
    }
    let role_config = parent.config.agents.roles.get(&role).cloned().unwrap_or_default();
    let child_budget = match carve_budget(
        parent.env.budget,
        &usage.since(parent.env.allowance),
        usage.started_ms,
        now_ms(),
        &role_config,
    ) {
        Ok(budget) => budget,
        Err(reason) => return Ok(ToolOutput::error(format!("spawn_agent: {reason}"))),
    };
    // The worktree is made from the parent's HEAD, so the parent must be the
    // top of a git checkout with a commit. Nothing is recorded before this.
    if !parent.workspace.join(".git").exists() || worktree_base(parent.workspace).is_err() {
        return Ok(ToolOutput::error(
            "spawn_agent needs the workspace to be the top of a git checkout with at least one \
             commit: a sub-agent runs in a git worktree of it. No agent was started.",
        ));
    }
    run_child(parent, usage, role, role_config, child_budget, &task).await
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
    let nothing = |what: &str| format!("nothing is left of the {what} budget for a sub-agent");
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

async fn run_child(
    parent: Parent<'_>,
    usage: &mut Usage,
    role: AgentRole,
    role_config: RoleConfig,
    child_budget: Budget,
    task: &str,
) -> Result<ToolOutput> {
    let (store, session_id) = (parent.store, parent.session_id);
    // The Nth child of this session takes the Nth scripted run, if there is one.
    let ordinal = store.agents_of(session_id)?.len();
    let agent = store.create_agent(session_id, role.as_str(), &redact(task))?;
    store.append_event(
        session_id,
        "agent_spawned",
        json!({"agent": agent, "role": role.as_str(), "task": redact(task)}),
    )?;
    let worktree = match create_experiment_worktree(parent.workspace, &agent) {
        Ok(worktree) => worktree,
        Err(error) => {
            let detail = format!("the worktree could not be created: {error}");
            return finish_unrun(parent, role, &agent, &detail);
        }
    };
    store.start_agent(&agent, Some(&worktree.path.display().to_string()))?;

    let mut child_policy = role.child_policy(parent.policy);
    child_policy.workspace.clone_from(&worktree.path);
    let mut child = RunRequest::task(format!(
        "{}\n\nYou work in an isolated copy of the repository at its last commit. A change you \
         make comes back to the parent as a patch, and only if your role may write.\n\nTask: {task}",
        role.brief()
    ));
    child.script = parent.env.request.child_scripts.get(ordinal).cloned();
    child.profile = Some(parent.env.profile.clone());
    child.budget = Some(child_budget);
    child.policy_override = Some(child_policy);
    child.workspace_override = Some(worktree.path.clone());
    // The worktree has no .beast of its own: hooks, filter packs, and standing
    // contracts are the parent's.
    child.extensions_root =
        Some(parent.env.request.extensions_root.clone().unwrap_or_else(|| parent.workspace.into()));
    child.cancel.clone_from(&parent.env.request.cancel);
    if !role.writes() {
        // A subscription CLI that runs its own agent is held read-only too.
        child.permission_mode = Some("plan".into());
    }
    let mut child_config = parent.config.clone();
    if let Some(model) = &role_config.model {
        child_config.model.clone_from(model);
    }

    // The worktree sits inside the parent checkout, and a shell command is
    // not confined to it. The parent's policy files and acceptance criteria
    // are put back if the child changed them, and any other change to the
    // parent's files while the child ran fails the agent.
    let outside = |root: &Path| (worktree_base(root).ok(), workspace_diff_with(root, "HEAD", &[]));
    let guard = Guard::before(&role.child_policy(parent.policy));
    let outside_before = outside(parent.workspace);

    // The worktree is removed whatever happens to the child.
    let ran = keep_lease(
        store,
        session_id,
        parent.lease_owner,
        Box::pin(execute(store, &child_config, child)),
    )
    .await;
    let change_source = match &ran {
        Ok(Ok(_)) => {
            let (dir, base) = (worktree.path.clone(), worktree.revision.clone());
            let taking = tokio::task::spawn_blocking(move || {
                workspace_diff_with(
                    &dir,
                    &base,
                    &["--no-renames", "--src-prefix=a/", "--dst-prefix=b/"],
                )
            });
            Some(keep_lease(store, session_id, parent.lease_owner, taking).await)
        }
        _ => None,
    };
    let removed = remove_experiment_worktree(parent.workspace, &worktree.path);
    let mut breach = guard.after();
    if outside(parent.workspace) != outside_before {
        breach.push("files of the parent workspace changed while the sub-agent ran".into());
    }
    let ran = match ran {
        Ok(ran) => ran,
        Err(error) => {
            let _ = store.finish_agent(&agent, AgentState::Failed.as_str(), &error.to_string());
            return Err(error);
        }
    };
    let report = match ran {
        Ok(report) => report,
        Err(error) => {
            let detail = format!("the sub-agent could not run: {error}");
            return finish_unrun(parent, role, &agent, &detail);
        }
    };
    charge(usage, &report.usage);
    store.set_agent_session(&agent, &report.session_id)?;
    let cancelled = parent
        .env
        .request
        .cancel
        .as_ref()
        .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));
    // An agent that reached outside its worktree failed, whatever it reports.
    let state = if breach.is_empty() { state_of(&report, cancelled) } else { AgentState::Failed };
    let diff = match change_source {
        Some(Ok(Ok(Some(diff)))) => Ok(diff),
        _ => Err("git could not read the change in the sub-agent's worktree".to_string()),
    };
    let change = settle(&parent, role, &report, state, diff).await;
    let change = match change {
        Ok(change) => change,
        Err(error) => {
            let _ = store.finish_agent(&agent, state.as_str(), &error.to_string());
            return Err(error);
        }
    };
    finish(
        parent,
        FinishedChild { role, agent: &agent, report: &report, state, change, removed, breach },
    )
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
async fn settle(
    parent: &Parent<'_>,
    role: AgentRole,
    report: &RunReport,
    state: AgentState,
    diff: std::result::Result<String, String>,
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
    if let Some(reason) = unsupported_shape(&diff, parent.workspace) {
        return refuse(reason);
    }
    apply_to_parent(parent, &diff).await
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
    /// What the child changed outside its worktree.
    breach: Vec<String>,
}

/// Record the end of a child that ran and build the parent's tool result.
fn finish(parent: Parent<'_>, ended: FinishedChild<'_>) -> Result<ToolOutput> {
    let FinishedChild { role, agent, report, state, change, removed, breach } = ended;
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
        detail.push_str(&format!("; changed files outside its worktree: {}", breach.join(", ")));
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
    if !breach.is_empty() {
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

/// End an agent that never ran: record it as failed and tell the parent.
fn finish_unrun(
    parent: Parent<'_>,
    role: AgentRole,
    agent: &str,
    detail: &str,
) -> Result<ToolOutput> {
    parent.store.finish_agent(agent, AgentState::Failed.as_str(), detail)?;
    parent.store.append_event(
        parent.session_id,
        "agent_finished",
        json!({
            "agent": agent,
            "role": role.as_str(),
            "session": Value::Null,
            "state": AgentState::Failed.as_str(),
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
    fn long_text_is_cut_on_a_character_and_says_how_much_is_missing() {
        assert_eq!(cap("short", 10), "short");
        let cut = cap(&"é".repeat(30), 10);
        assert!(cut.starts_with(&"é".repeat(10)));
        assert!(cut.contains("20 more characters"));
    }
}
