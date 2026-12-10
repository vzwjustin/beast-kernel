//! Native tools.
//!
//! Every call is authorized against the session policy before it runs.
//! Composition calls the same function, so a nested call cannot skip the check.

mod worktree;
pub use worktree::{
    accept_experiment, base_still_matches, create_experiment_worktree,
    create_experiment_worktree_at, remove_experiment_worktree, worktree_base, Worktree,
};

mod sandbox;
pub use sandbox::{
    probe_filesystem_sandbox, run_sandboxed, spawn_sandboxed, SandboxBackend, SandboxProbe,
    SandboxSettings,
};

pub mod dap_client;
mod debug;
mod debug_script;
pub use debug::{debug_session_count, end_debug_sessions};
pub use debug_script::{run_debug_script, ScriptStep};

mod hooks;
pub use hooks::{load_hooks, run_hook, Hook};
pub use shell_policy::shell_refused;

mod http_request;

mod pty;
pub use pty::{end_pty_sessions, pty_session_count};

mod landlock;
pub use landlock::{
    landlock_exec_main, landlock_probe, optional_tool_available, probe_landlock_sandbox,
    LandlockProbe, EXEC_HELPER_NAME, LANDLOCK_MARKER_NAME,
};

mod git_status;
mod guard;
pub use git_status::{git_in, git_mutation_refused, git_status};
pub use guard::Guard;

mod secret_paths;
pub use secret_paths::secret_path;

mod cancellable;
pub use cancellable::{run_shell_cancellable, CancellableRun};

mod shell_limits;
pub use shell_limits::ShellLimits;

mod shell_policy;

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use beast_kernel::{
    authorize, redact, resolve_in_workspace, sha256_hex, AuthRequest, Capability, Decision, Policy,
};

#[derive(Clone, Debug)]
pub struct ToolContext {
    pub policy: Policy,
    pub session_id: String,
    pub claims: HashMap<String, String>,
    pub network_isolation: bool,
    /// Run shell commands inside the bubblewrap filesystem sandbox. The call
    /// is refused when the sandbox cannot start.
    pub filesystem_sandbox: bool,
    /// Which sandbox `filesystem_sandbox` uses (bubblewrap, else Landlock by
    /// default) and whether it exposes host toolchains read-only.
    pub sandbox: SandboxSettings,
    /// Per-command CPU, memory, and file-size limits for `shell`. The default
    /// sets none.
    pub shell_limits: ShellLimits,
    /// The run's stop request. A `pty` read that is waiting returns when it is
    /// set, and the program is killed. `None` when nothing can stop the call.
    pub stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// True for a workspace-relative path under `.beast/`.
///
/// The directory holds the session database, configuration, hooks, and
/// filter packs. A file tool may write there only with `WritePolicy`.
#[must_use]
pub fn harness_state_path(relative: &str) -> bool {
    relative == ".beast" || relative.starts_with(".beast/")
}

/// Whether `relative` is acceptance criteria: a standing contract under
/// `contracts/protected/` or a holdout case under `eval/holdout/`, at any
/// depth of the workspace. A file tool may write there only with
/// `WriteEvalCriteria`.
#[must_use]
pub fn evaluation_criteria_path(relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').filter(|part| !part.is_empty()).collect();
    parts.windows(2).any(|pair| pair == ["contracts", "protected"] || pair == ["eval", "holdout"])
}

/// Whether `relative` is inside a `.git` directory, at any depth. A file
/// there is configuration git runs commands from (`core.fsmonitor`, hooks,
/// filter drivers), and BEAST runs `git status` on the host after a shell
/// call, so a file tool may write there only with `WritePolicy`.
#[must_use]
pub fn repository_state_path(relative: &str) -> bool {
    relative.split('/').any(|part| part.eq_ignore_ascii_case(".git"))
}

const REPOSITORY_REFUSED: &str =
    "files under .git/ are not writable by a file tool without WritePolicy";

const CRITERIA_REFUSED: &str =
    "acceptance criteria under contracts/protected/ and eval/holdout/ are not writable without WriteEvalCriteria";

const STATE_REFUSED: &str = "harness state under .beast/ is not writable without WritePolicy";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
    pub exit_code: Option<i32>,
    pub files_touched: Vec<String>,
}

impl ToolOutput {
    pub fn error(content: impl Into<String>) -> Self {
        Self { content: content.into(), is_error: true, exit_code: Some(1), files_touched: vec![] }
    }
}

/// How a shell command is cut off from the network on this OS.
#[cfg(target_os = "macos")]
pub const NETWORK_ISOLATION: &str = "sandbox-exec with a Seatbelt profile that denies network, Apple events, and LaunchServices opens; mach services stay reachable, so it is weaker than a network namespace";
#[cfg(not(target_os = "macos"))]
pub const NETWORK_ISOLATION: &str = "unshare --net --map-root-user";

/// The macOS Seatbelt profile: what the user may do, except any network
/// access (loopback and local sockets included), sending Apple events, and
/// opening apps or documents through LaunchServices. The last two are the
/// known ways a command starts a process outside the sandbox that has the
/// network, such as `open -a Terminal x.command`. Other mach services stay
/// reachable, so this is weaker than a network namespace, and it is not a
/// filesystem sandbox.
#[cfg(target_os = "macos")]
const NO_NETWORK_PROFILE: &str =
    "(version 1)(allow default)(deny network*)(deny appleevent-send)(deny lsopen)";

#[must_use]
pub fn network_isolation_available() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
        isolated_shell("true")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    })
}

/// `sh -c command` with no network. See [`isolated`].
fn isolated_shell(command: &str) -> Command {
    let shell = if cfg!(target_os = "macos") { "/bin/sh" } else { "sh" };
    let mut wrapped = isolated(shell);
    wrapped.args(["-c", command]);
    wrapped
}

/// `program` with no network: in a new network namespace on Linux, under the
/// Seatbelt profile on macOS. The caller adds the program's arguments.
/// `sandbox-exec` is named by absolute path so `PATH` cannot swap it.
pub(crate) fn isolated(program: &str) -> Command {
    #[cfg(target_os = "macos")]
    {
        let mut wrapped = Command::new("/usr/bin/sandbox-exec");
        wrapped.args(["-p", NO_NETWORK_PROFILE, program]);
        wrapped
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut wrapped = Command::new("unshare");
        wrapped.args(["--net", "--map-root-user", "--", program]);
        wrapped
    }
}

pub fn execute_tool(
    context: &ToolContext,
    name: &str,
    arguments: &serde_json::Value,
) -> ToolOutput {
    execute_inner(context, name, arguments, 0, None)
}

/// What the host runs around each call a `compose` makes, so that a nested
/// call is held to the same rules as a call the model makes directly (hooks,
/// the tool-call budget). Policy and path checks are not left to the host:
/// each nested call goes through the same tool code and the same `authorize`
/// as any other.
pub trait NestedGate {
    /// Called before a nested call. `Err` refuses the call, and the output is
    /// that call's result.
    ///
    /// # Errors
    /// The refusal to return in place of the call.
    fn before(&self, name: &str, arguments: &serde_json::Value) -> Result<(), ToolOutput>;
    /// Called after a nested call that was not refused, with its output.
    fn after(&self, name: &str, arguments: &serde_json::Value, output: &ToolOutput);
}

/// [`execute_tool`], with `gate` run around every call a `compose` makes.
pub fn execute_tool_gated(
    context: &ToolContext,
    name: &str,
    arguments: &serde_json::Value,
    gate: &dyn NestedGate,
) -> ToolOutput {
    execute_inner(context, name, arguments, 0, Some(gate))
}

fn execute_inner(
    context: &ToolContext,
    name: &str,
    arguments: &serde_json::Value,
    depth: u8,
    gate: Option<&dyn NestedGate>,
) -> ToolOutput {
    if depth > 2 {
        return ToolOutput::error("tool composition depth exceeded");
    }
    if let Some(problem) = argument_error(name, arguments) {
        return ToolOutput::error(problem);
    }
    match name {
        "read_file" => read_file(context, arguments),
        "write_file" => write_file(context, arguments),
        "list_dir" => list_dir(context, arguments),
        "search" => search(context, arguments),
        "shell" => shell(context, arguments),
        "debug" => debug::debug(context, arguments),
        "apply_patch" => apply_patch(context, arguments),
        "git" => git(context, arguments),
        "pty" => pty::pty(context, arguments),
        "http_request" => http_request::http_request(context, arguments),
        "compose" => compose(context, arguments, depth, gate),
        other => ToolOutput::error(format!("unknown tool {other}")),
    }
}

fn authorize_path(
    context: &ToolContext,
    capability: Capability,
    path: &Path,
    detail: &str,
) -> Result<PathBuf, ToolOutput> {
    let resolved =
        resolve_in_workspace(&context.policy.workspace, path).map_err(ToolOutput::error)?;
    match authorize(
        &context.policy,
        &AuthRequest { capability, path: Some(resolved.clone()), detail: detail.to_string() },
    ) {
        Decision::Allow => Ok(resolved),
        Decision::Deny { reason } => Err(ToolOutput::error(reason)),
    }
}

fn read_file(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(path) = arg_path(arguments) else {
        return ToolOutput::error("read_file requires path");
    };
    let Ok(full) = authorize_path(context, Capability::ReadFile, &path, "read_file") else {
        return authorize_path(context, Capability::ReadFile, &path, "read_file")
            .err()
            .unwrap_or_else(|| ToolOutput::error("denied"));
    };
    let relative = relative_key(&context.policy.workspace, &full);
    if secret_path(&relative) && !context.policy.allows(&Capability::ReadSecret) {
        return ToolOutput::error("secret path refused");
    }
    match fs::read_to_string(&full) {
        Ok(mut text) => {
            if text.len() > 200_000 {
                // `truncate` panics inside a character, so step back to the
                // start of the one the limit falls in.
                let mut end = 200_000;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                text.truncate(end);
                text.push_str("\n[truncated]");
            }
            ToolOutput {
                content: redact(&text),
                is_error: false,
                exit_code: Some(0),
                files_touched: vec![],
            }
        }
        Err(error) => ToolOutput::error(format!("read failed: {error}")),
    }
}

fn write_file(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(path) = arg_path(arguments) else {
        return ToolOutput::error("write_file requires path");
    };
    let Some(content) = arguments.get("content").and_then(|value| value.as_str()) else {
        return ToolOutput::error("write_file requires content");
    };
    let full = match authorize_path(context, Capability::WriteFile, &path, "write_file") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let relative = relative_key(&context.policy.workspace, &full);
    if secret_path(&relative) {
        return ToolOutput::error("secret path refused");
    }
    if harness_state_path(&relative) && !context.policy.allows(&Capability::WritePolicy) {
        return ToolOutput::error(STATE_REFUSED);
    }
    if repository_state_path(&relative) && !context.policy.allows(&Capability::WritePolicy) {
        return ToolOutput::error(REPOSITORY_REFUSED);
    }
    if evaluation_criteria_path(&relative) && !context.policy.allows(&Capability::WriteEvalCriteria)
    {
        return ToolOutput::error(CRITERIA_REFUSED);
    }
    if let Some(holder) = context.claims.get(&relative) {
        if holder != &context.session_id {
            return ToolOutput::error(format!("{relative} is claimed by {holder}"));
        }
    }
    if let Some(expected) = arguments.get("expected_hash").and_then(|value| value.as_str()) {
        let current = if full.exists() {
            fs::read(&full).map(|bytes| sha256_hex(&bytes)).unwrap_or_default()
        } else {
            String::new()
        };
        if current != expected {
            return ToolOutput {
                content: format!("conflict: expected hash {expected}, found {current}"),
                is_error: true,
                exit_code: Some(1),
                files_touched: vec![],
            };
        }
    }
    if let Some(parent) = full.parent() {
        if let Err(error) = fs::create_dir_all(parent) {
            return ToolOutput::error(format!("create dir: {error}"));
        }
    }
    if let Err(error) = fs::write(&full, content) {
        return ToolOutput::error(format!("write failed: {error}"));
    }
    ToolOutput {
        content: format!("wrote {relative}"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![relative],
    }
}

fn list_dir(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let path = arg_path(arguments).unwrap_or_else(|| PathBuf::from("."));
    let full = match authorize_path(context, Capability::ReadFile, &path, "list_dir") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let entries = match fs::read_dir(&full) {
        Ok(entries) => entries,
        Err(error) => return ToolOutput::error(error.to_string()),
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().to_string());
    }
    names.sort();
    ToolOutput {
        content: names.join("\n"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    }
}

/// The most characters of one matching line `search` returns.
const SEARCH_LINE_CHARS: usize = 400;

fn search(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(query) = arguments.get("query").and_then(|value| value.as_str()) else {
        return ToolOutput::error("search requires query");
    };
    let root = match authorize_path(context, Capability::ReadFile, Path::new("."), "search") {
        Ok(path) => path,
        Err(output) => return output,
    };
    let needle = query.to_lowercase();
    let mut hits = Vec::new();
    for entry in walkdir::WalkDir::new(&root).follow_links(false).into_iter().filter_map(Result::ok)
    {
        if hits.len() >= 40 {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        // Only directories inside the workspace are skipped; the workspace may
        // itself sit under a `target` or `node_modules` directory.
        if path.strip_prefix(&root).unwrap_or(path).components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some("target" | ".git" | ".beast" | "node_modules")
            )
        }) {
            continue;
        }
        // A file `read_file` refuses is not searched either.
        let relative = relative_key(&root, path);
        if secret_path(&relative) && !context.policy.allows(&Capability::ReadSecret) {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for (index, line) in text.lines().enumerate() {
            if line.to_lowercase().contains(&needle) {
                let shown: String = line.chars().take(SEARCH_LINE_CHARS).collect();
                let cut = if shown.len() < line.len() { " [line cut]" } else { "" };
                hits.push(format!("{relative}:{}:{}{cut}", index + 1, redact(&shown)));
                if hits.len() >= 40 {
                    break;
                }
            }
        }
    }
    ToolOutput {
        content: hits.join("\n"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    }
}

fn shell(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(command) = arguments.get("command").and_then(|value| value.as_str()) else {
        return ToolOutput::error("shell requires command");
    };
    let timeout = Duration::from_secs(
        arguments.get("timeout_secs").and_then(|value| value.as_u64()).unwrap_or(20).min(60),
    );
    // A stop (a cancelled job, Ctrl-C) kills the command now, not when its limit ends it.
    run_guarded_shell(context, command, timeout, context.stop.as_deref())
        .unwrap_or_else(ToolOutput::error)
}

/// Run `command` exactly as the `shell` tool does: the same refusals, the same
/// Exec check, network isolation, per-command limits, filesystem sandbox, and
/// undo of changes to protected files. The one difference is the time limit,
/// which the tool call caps at 60 seconds and this call does not.
///
/// `Err` means the command was refused or could not be started, so no exit
/// code of it exists; the text says why. `Ok` carries what the tool call
/// returns, with `exit_code` 124 when the time limit ended it. When `stop` is
/// set while the command runs, its process group is killed (under the sandbox
/// that is bubblewrap, whose sandboxed processes die with it) and the result is
/// `Err("interrupted")`.
pub fn run_guarded_shell(
    context: &ToolContext,
    command: &str,
    timeout: Duration,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<ToolOutput, String> {
    if let Some(reason) = shell_policy::shell_refused(command) {
        return Err(reason.to_string());
    }
    if authorize(
        &context.policy,
        &AuthRequest {
            capability: Capability::Exec,
            path: Some(context.policy.workspace.clone()),
            detail: "shell".into(),
        },
    ) != Decision::Allow
    {
        return Err("Exec is not granted".to_string());
    }
    let network_denied = !context.policy.allows(&Capability::Network);
    let isolate = network_denied && context.policy.require_os_network_isolation;
    if isolate && !context.network_isolation && context.policy.fail_closed {
        return Err(
            "OS network isolation is unavailable; shell refused because the policy fails closed"
                .to_string(),
        );
    }
    let before = dirty_files(&context.policy.workspace);
    // Protected files are copied now and put back after the command if it
    // changed them. The sandbox mounts `.beast/` read-only as well, and does
    // not cover acceptance criteria, so the copy is taken in both modes.
    let guard = guard::Guard::before(&context.policy);
    // With no limit set this is `command` itself. Otherwise the limits are
    // set first and `command` is quoted inside the wrapper.
    let limited = context.shell_limits.wrap(command);
    let ran = if context.filesystem_sandbox {
        match sandbox::choose_backend(context.sandbox.backend) {
            Ok(sandbox::Chosen::Bwrap) => run_in_bubblewrap(context, &limited, timeout, stop),
            Ok(sandbox::Chosen::Landlock) => run_in_landlock(context, &limited, timeout, stop),
            Err(error) => Err(error),
        }
    } else {
        run_shell_stoppable(
            &limited,
            &context.policy.workspace,
            timeout,
            isolate && context.network_isolation,
            stop,
        )
    };
    let undone = guard.after();
    let refused = if undone.is_empty() {
        String::new()
    } else {
        format!(
            "\n[harness] the command changed files the policy protects (BEAST configuration needs WritePolicy, acceptance criteria need WriteEvalCriteria). The change was undone: {}",
            undone.join(", ")
        )
    };
    match ran {
        Ok((exit, output)) => Ok(ToolOutput {
            content: format!(
                "{}{}{refused}",
                redact(&output),
                context
                    .shell_limits
                    .explain(exit, &output)
                    .map(|note| format!("\n[harness] {note}"))
                    .unwrap_or_default()
            ),
            is_error: exit != 0 || !undone.is_empty(),
            exit_code: Some(if exit == 0 && !undone.is_empty() { 1 } else { exit }),
            files_touched: changed_files(before, dirty_files(&context.policy.workspace)),
        }),
        Err(error) => Err(format!("{error}{refused}")),
    }
}

/// `limited` inside bubblewrap: the network is always unshared, the workspace
/// is the one writable tree, and files another session holds are read-only.
fn run_in_bubblewrap(
    context: &ToolContext,
    limited: &str,
    timeout: Duration,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(i32, String), String> {
    // `timeout` runs inside the sandbox, so the limit holds without a
    // host-side supervisor. The sandbox always unshares the network.
    let quoted = limited.replace('\'', "'\\''");
    // `timeout 0` means no limit to GNU timeout, so the least is one second.
    let wrapped = format!("timeout -k 2 {} sh -c '{quoted}'", timeout.as_secs().max(1));
    // Files another session holds are mounted read-only, so the command
    // cannot change them.
    let held: Vec<String> = context
        .claims
        .iter()
        .filter(|(_, holder)| **holder != context.session_id)
        .map(|(path, _)| path.clone())
        .collect();
    let toolchains =
        context.sandbox.toolchains.then(|| sandbox::host_toolchains(&context.policy.workspace));
    // The host watches the process group too, so a stop request kills a
    // command inside the sandbox, and a limit that `timeout` fails to
    // enforce still ends it a few seconds later.
    sandbox::sandbox_invocation_with(
        "bwrap",
        &context.policy.workspace,
        &held,
        toolchains.as_ref(),
        &wrapped,
    )
    .and_then(|(program, args)| {
        let mut sandboxed = Command::new(program);
        sandboxed.args(args);
        run_command_stoppable(
            sandboxed,
            &context.policy.workspace,
            timeout + Duration::from_secs(5),
            stop,
        )
    })
}

/// `limited` confined by Landlock (see `landlock::shell_command`): the
/// network is cut, and writes are allowed only in the workspace and a private
/// temporary directory that is removed afterwards. Unlike bubblewrap this does
/// not make `.beast/`, `.git/config`, `.git/hooks` or files another session
/// holds read-only; the guard that follows the call undoes changes to the
/// protected configuration and criteria files, and nothing undoes the rest.
fn run_in_landlock(
    context: &ToolContext,
    limited: &str,
    timeout: Duration,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(i32, String), String> {
    let workspace = context
        .policy
        .workspace
        .canonicalize()
        .map_err(|error| format!("filesystem sandbox unavailable: workspace: {error}"))?;
    let tmp = landlock::PrivateTmp::create()?;
    let confined = landlock::shell_command(&workspace, tmp.path(), limited)?;
    run_command_stoppable(confined, &workspace, timeout, stop)
}

/// More changed paths than this and a shell call reports none of them.
const DIRTY_FILE_LIMIT: usize = 2000;

/// The workspace files git reports as modified, added, deleted, or untracked,
/// each with its status, length, and modification time. Paths are relative to
/// the workspace. `None` when the workspace is not in a git repository, git is
/// missing, or more than `DIRTY_FILE_LIMIT` paths are listed.
fn dirty_files(workspace: &Path) -> Option<HashMap<String, String>> {
    let git = |args: &[&str]| {
        let output = git_status::git_in(workspace).args(args).output().ok()?;
        output.status.success().then_some(output.stdout)
    };
    let prefix = String::from_utf8(git(&["rev-parse", "--show-prefix"])?).ok()?;
    let prefix = prefix.trim_end_matches('\n');
    let listing = git(&["status", "--porcelain", "-z", "--untracked-files=all", "--", "."])?;
    let mut files = HashMap::new();
    let mut entries = listing.split(|byte| *byte == 0).filter(|entry| !entry.is_empty());
    while let Some(entry) = entries.next() {
        let entry = String::from_utf8_lossy(entry);
        let (Some(status), Some(path)) = (entry.get(..2), entry.get(3..)) else {
            continue;
        };
        if status.contains('R') || status.contains('C') {
            // A rename or copy is followed by the path it came from.
            entries.next();
        }
        let Some(relative) = path.strip_prefix(prefix) else {
            continue;
        };
        if relative.starts_with(".beast/") {
            continue;
        }
        if files.len() >= DIRTY_FILE_LIMIT {
            return None;
        }
        let stamp = fs::metadata(workspace.join(relative))
            .map(|meta| format!("{}:{:?}", meta.len(), meta.modified().ok()))
            .unwrap_or_else(|_| "missing".into());
        files.insert(relative.to_string(), format!("{status}:{stamp}"));
    }
    Some(files)
}

/// The workspace-relative paths `git status` lists as modified, added,
/// deleted, renamed to, or untracked, sorted. `.beast/` is left out. `None`
/// under the same conditions as `dirty_files`.
#[must_use]
pub fn dirty_paths(workspace: &Path) -> Option<Vec<String>> {
    let mut paths: Vec<String> = dirty_files(workspace)?.into_keys().collect();
    paths.sort();
    Some(paths)
}

/// The paths whose entry differs between two `dirty_files` listings, sorted.
/// Empty when either listing is unavailable.
fn changed_files(
    before: Option<HashMap<String, String>>,
    after: Option<HashMap<String, String>>,
) -> Vec<String> {
    let (Some(before), Some(after)) = (before, after) else {
        return Vec::new();
    };
    let mut changed: Vec<String> = after
        .iter()
        .filter(|(path, state)| before.get(*path) != Some(state))
        .map(|(path, _)| path.clone())
        .chain(before.keys().filter(|path| !after.contains_key(*path)).cloned())
        .collect();
    changed.sort();
    changed
}

fn run_shell_stoppable(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    isolate_net: bool,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(i32, String), String> {
    let cmd = if isolate_net {
        isolated_shell(command)
    } else {
        let mut wrapped = Command::new("sh");
        wrapped.arg("-c").arg(command);
        wrapped
    };
    run_command_stoppable(cmd, cwd, timeout, stop)
}

/// Run `cmd` in `cwd` in its own process group, killing the group at `timeout`.
///
/// Exit code 124 means the limit was reached.
fn run_command(cmd: Command, cwd: &Path, timeout: Duration) -> Result<(i32, String), String> {
    run_command_stoppable(cmd, cwd, timeout, None)
}

/// [`run_command`] that also kills the group, and returns `Err("interrupted")`,
/// when `stop` is set while the command runs.
fn run_command_stoppable(
    mut cmd: Command,
    cwd: &Path,
    timeout: Duration,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(i32, String), String> {
    cmd.current_dir(cwd).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|error| format!("spawn failed: {error}"))?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (out_sender, out_receiver) = std::sync::mpsc::channel();
    let (err_sender, err_receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = out_sender.send(read_limited(stdout, CAPTURE_LIMIT));
    });
    std::thread::spawn(move || {
        let _ = err_sender.send(read_limited(stderr, CAPTURE_LIMIT));
    });
    // A pipe stays open while any process holds it. A child that moved to its
    // own session is outside the group `kill_tree` signals, so the readers
    // are given a moment and then left behind instead of waited for.
    let collect = |receiver: std::sync::mpsc::Receiver<Captured>| {
        let captured = receiver.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
        captured.text_with_notice()
    };
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::SeqCst)) => {
                kill_tree(pid);
                let _ = child.wait();
                return Err("interrupted".to_string());
            }
            Ok(None) if started.elapsed() > timeout => {
                kill_tree(pid);
                let _ = child.wait();
                let stdout = collect(out_receiver);
                let stderr = collect(err_receiver);
                return Ok((124, format!("{stdout}\n{stderr}\ncommand timed out")));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(error) => return Err(error.to_string()),
        }
    };
    // The command is over. Anything it left running in its group, such as a
    // job started with `&`, ends with it; otherwise that job would hold the
    // pipes open and this call would wait for it past the time limit.
    kill_tree(pid);
    let stdout = collect(out_receiver);
    let stderr = collect(err_receiver);
    let mut combined = stdout;
    if !stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok((shell_limits::exit_code(status), combined))
}

/// The most bytes of each of stdout and stderr one guarded shell call keeps. A
/// long test log is kept whole up to this (a workspace's whole test run is a
/// few hundred KiB); a stream that goes past it is cut and the result says so.
/// Two streams at the limit are about 2 MiB, which is all a session's stored-
/// output allowance holds by default, so a result near the limit may not be
/// kept for `tool_output`; the result then says that.
pub const CAPTURE_LIMIT: usize = 1024 * 1024;

/// What was read from one output stream.
#[derive(Default)]
struct Captured {
    text: String,
    /// Bytes past the limit that were read and thrown away.
    dropped: usize,
}

impl Captured {
    /// The text, followed by a line that says how much was dropped when the
    /// limit cut it. The line never changes an exit code.
    fn text_with_notice(self) -> String {
        if self.dropped == 0 {
            return self.text;
        }
        format!(
            "{}\n[harness] {} more byte(s) of this stream were not captured (limit {CAPTURE_LIMIT} bytes per stream)",
            self.text, self.dropped
        )
    }
}

fn read_limited(stream: Option<impl Read>, max: usize) -> Captured {
    let Some(mut stream) = stream else {
        return Captured::default();
    };
    let mut kept = Vec::new();
    let mut dropped = 0;
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                let room = max.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..count.min(room)]);
                dropped += count - count.min(room);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    Captured { text: String::from_utf8_lossy(&kept).to_string(), dropped }
}

fn kill_tree(pid: u32) {
    #[cfg(unix)]
    {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn apply_patch(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let Some(diff) = arguments.get("diff").and_then(|value| value.as_str()) else {
        return ToolOutput::error("apply_patch requires diff");
    };
    match apply_unified_diff(&context.policy, &context.session_id, &context.claims, diff) {
        Ok(files) => ToolOutput {
            content: format!("patched {}", files.join(", ")),
            is_error: false,
            exit_code: Some(0),
            files_touched: files,
        },
        Err(error) => ToolOutput::error(error),
    }
}

pub fn apply_unified_diff(
    policy: &Policy,
    session_id: &str,
    claims: &HashMap<String, String>,
    diff: &str,
) -> Result<Vec<String>, String> {
    apply_diff_files(policy, session_id, claims, diff)
}

/// The file a `+++` header names, or `Some(None)` for `/dev/null`. `None`
/// when the line is not a `+++` header.
fn patch_header_target(line: &str) -> Option<Option<String>> {
    let path = line.strip_prefix("+++ ")?.split_whitespace().next().unwrap_or("");
    let path = path.strip_prefix("b/").unwrap_or(path);
    Some(if path == "/dev/null" { None } else { Some(path.to_string()) })
}

/// The files a unified diff would write, as the patch names them. This reads
/// the same `+++` headers [`apply_unified_diff`] does and touches no file.
#[must_use]
pub fn patch_target_paths(diff: &str) -> Vec<String> {
    let mut paths: Vec<String> = parse_patch(diff)
        .map(|files| files.into_iter().map(|file| file.path).collect())
        .unwrap_or_default();
    paths.dedup();
    paths
}

struct PatchHunk {
    /// The old line number the header gives (`@@ -l,c`), when it gives one.
    old_start: Option<usize>,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
}

struct PatchFile {
    path: String,
    hunks: Vec<PatchHunk>,
}

/// The counts in a hunk header `@@ -l,c +l,c @@`: old lines, then new lines.
/// A count that is left out is 1. `None` when the header carries none, as a
/// bare `@@` does.
fn hunk_counts(header: &str) -> Option<(usize, usize)> {
    let mut parts = header.split_whitespace().skip(1);
    let count = |part: &str, sign: char| -> Option<usize> {
        let range = part.strip_prefix(sign)?;
        match range.split_once(',') {
            Some((_, count)) => count.parse().ok(),
            None => range.parse::<usize>().ok().map(|_| 1),
        }
    };
    Some((count(parts.next()?, '-')?, count(parts.next()?, '+')?))
}

/// The old start line in a hunk header `@@ -l,c +l,c @@`. `None` for a bare `@@`.
fn hunk_start(header: &str) -> Option<usize> {
    let range = header.split_whitespace().nth(1)?.strip_prefix('-')?;
    range.split(',').next()?.parse().ok()
}

/// Read a unified diff into the files it changes.
///
/// Inside a hunk a line is content, so an added line whose text starts with
/// `++ ` is not a file header. A hunk ends at `diff --git`, at the next `@@`,
/// or at a `--- ` line directly followed by a `+++ ` line. When the hunk
/// header gave counts and lines of both kinds are still owed, such a pair is
/// content too. A patch that deletes a file is refused: this tool writes
/// files and does not remove them.
fn parse_patch(diff: &str) -> Result<Vec<PatchFile>, String> {
    let mut files: Vec<PatchFile> = Vec::new();
    let mut current: Option<String> = None;
    let mut old_lines = Vec::new();
    let mut new_lines = Vec::new();
    let mut in_hunk = false;
    // Lines the current hunk header says are still to come: (old, new).
    let mut owed: Option<(usize, usize)> = None;
    let mut start: Option<usize> = None;
    let push_hunk = |current: &Option<String>,
                     files: &mut Vec<PatchFile>,
                     old_lines: &mut Vec<String>,
                     new_lines: &mut Vec<String>,
                     old_start: Option<usize>| {
        let Some(path) = current.clone() else {
            old_lines.clear();
            new_lines.clear();
            return;
        };
        if old_lines.is_empty() && new_lines.is_empty() {
            return;
        }
        let hunk = PatchHunk {
            old_start,
            old_lines: std::mem::take(old_lines),
            new_lines: std::mem::take(new_lines),
        };
        if let Some(existing) = files.iter_mut().find(|file| file.path == path) {
            existing.hunks.push(hunk);
        } else {
            files.push(PatchFile { path, hunks: vec![hunk] });
        }
    };
    let lines: Vec<&str> = diff.split('\n').collect();
    for (index, line) in lines.iter().enumerate() {
        if in_hunk {
            let more_owed = owed.is_some_and(|(old, new)| old > 0 && new > 0);
            let next_is_header = lines.get(index + 1).is_some_and(|next| next.starts_with("+++ "));
            let file_boundary = line.starts_with("diff --git ")
                || (line.starts_with("--- ") && next_is_header && !more_owed);
            if file_boundary || line.starts_with("@@") {
                push_hunk(&current, &mut files, &mut old_lines, &mut new_lines, start);
                in_hunk = false;
                owed = None;
            }
        }
        if in_hunk {
            if let Some(text) = line.strip_prefix('+') {
                new_lines.push(text.to_string());
                owed = owed.map(|(old, new)| (old, new.saturating_sub(1)));
            } else if let Some(text) = line.strip_prefix('-') {
                old_lines.push(text.to_string());
                owed = owed.map(|(old, new)| (old.saturating_sub(1), new));
            } else if let Some(text) = line.strip_prefix(' ') {
                old_lines.push(text.to_string());
                new_lines.push(text.to_string());
                owed = owed.map(|(old, new)| (old.saturating_sub(1), new.saturating_sub(1)));
            }
            continue;
        }
        if let Some(target) = patch_header_target(line) {
            if target.is_none() {
                return Err("apply_patch does not delete files; the patch removes one".into());
            }
            current = target;
        } else if line.starts_with("@@") {
            in_hunk = true;
            owed = hunk_counts(line);
            start = hunk_start(line);
        }
    }
    push_hunk(&current, &mut files, &mut old_lines, &mut new_lines, start);
    Ok(files)
}

fn apply_diff_files(
    policy: &Policy,
    session_id: &str,
    claims: &HashMap<String, String>,
    diff: &str,
) -> Result<Vec<String>, String> {
    let files = parse_patch(diff)?;

    let mut planned = Vec::new();
    for file in files {
        let relative = file.path;
        let full = authorize_path(
            &ToolContext {
                policy: policy.clone(),
                session_id: session_id.to_string(),
                claims: claims.clone(),
                network_isolation: false,
                filesystem_sandbox: false,
                sandbox: Default::default(),
                shell_limits: ShellLimits::default(),
                stop: None,
            },
            Capability::WriteFile,
            Path::new(&relative),
            "apply_patch",
        )
        .map_err(|output| output.content)?;
        let key = relative_key(&policy.workspace, &full);
        if secret_path(&key) {
            return Err("secret path refused".to_string());
        }
        if harness_state_path(&key) && !policy.allows(&Capability::WritePolicy) {
            return Err(STATE_REFUSED.to_string());
        }
        if repository_state_path(&key) && !policy.allows(&Capability::WritePolicy) {
            return Err(REPOSITORY_REFUSED.to_string());
        }
        if evaluation_criteria_path(&key) && !policy.allows(&Capability::WriteEvalCriteria) {
            return Err(CRITERIA_REFUSED.to_string());
        }
        if let Some(holder) = claims.get(&key) {
            if holder != session_id {
                return Err(format!("{key} is claimed by {holder}"));
            }
        }
        let original = if full.exists() {
            fs::read_to_string(&full).map_err(|error| error.to_string())?
        } else {
            String::new()
        };
        let mut lines = split_keep(original.as_str());
        // Lines earlier hunks added (or removed) move where a later one lands.
        let mut shift: isize = 0;
        for hunk in file.hunks {
            let hint = hunk.old_start.map(|start| start.saturating_add_signed(shift));
            lines = replace_sequence(&lines, &hunk.old_lines, &hunk.new_lines, hint)
                .ok_or_else(|| format!("hunk context did not match {relative}"))?;
            let added = isize::try_from(hunk.new_lines.len()).unwrap_or(isize::MAX);
            let removed = isize::try_from(hunk.old_lines.len()).unwrap_or(isize::MAX);
            shift = shift.saturating_add(added - removed);
        }
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        planned.push((full, body, key));
    }
    if planned.is_empty() {
        return Err("diff contained no applicable files".into());
    }
    // Every file was authorized and every hunk matched before the first write,
    // so a patch that is refused leaves no file changed.
    let mut touched = Vec::new();
    for (full, body, key) in planned {
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fs::write(&full, body).map_err(|error| error.to_string())?;
        touched.push(key);
    }
    Ok(touched)
}

fn split_keep(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> =
        text.split('\n').map(|line| line.trim_end_matches('\r').to_string()).collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

/// Replace the `old` lines with `new`. `hint` is the hunk header's old start
/// line: the match nearest it is taken, and lines with no old side are
/// inserted after line `hint` (`@@ -2,0` inserts after line 2). Without a
/// hint the first match is taken and an insertion goes to the start.
fn replace_sequence(
    lines: &[String],
    old: &[String],
    new: &[String],
    hint: Option<usize>,
) -> Option<Vec<String>> {
    let splice = |at: usize, len: usize| {
        let mut next = lines[..at].to_vec();
        next.extend(new.iter().cloned());
        next.extend(lines[at + len..].iter().cloned());
        next
    };
    if old.is_empty() {
        return Some(splice(hint.unwrap_or(0).min(lines.len()), 0));
    }
    if lines.len() < old.len() {
        return None;
    }
    let target = hint.map_or(0, |line| line.saturating_sub(1));
    (0..=lines.len() - old.len())
        .filter(|start| lines[*start..*start + old.len()] == *old)
        .min_by_key(|start| start.abs_diff(target))
        .map(|start| splice(start, old.len()))
}

fn git(context: &ToolContext, arguments: &serde_json::Value) -> ToolOutput {
    let sub = arguments.get("subcommand").and_then(|value| value.as_str()).unwrap_or("status");
    let read_only = matches!(sub, "status" | "diff" | "log");
    let capability = if read_only { Capability::ReadFile } else { Capability::GitWrite };
    if authorize(
        &context.policy,
        &AuthRequest {
            capability,
            path: Some(context.policy.workspace.clone()),
            detail: format!("git {sub}"),
        },
    ) != Decision::Allow
    {
        return ToolOutput::error(format!("git {sub} is not permitted"));
    }
    let args: Vec<&str> = match sub {
        "status" => vec!["status", "--porcelain"],
        "diff" => vec!["diff", "--"],
        "log" => vec!["log", "-n", "5", "--oneline"],
        "commit" | "push" | "add" => {
            return ToolOutput::error("mutating git commands are not executed by this tool yet; GitWrite is recorded and the command is refused until an explicit commit path is reviewed");
        }
        other => return ToolOutput::error(format!("unsupported git subcommand {other}")),
    };
    let owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    if git_mutation_refused(&owned) {
        return ToolOutput::error(format!("git {sub} would change the repository and is refused"));
    }
    if sub == "status" {
        return match git_status(&context.policy.workspace) {
            Ok(text) => ToolOutput {
                content: redact(&text),
                is_error: false,
                exit_code: Some(0),
                files_touched: vec![],
            },
            Err(error) => ToolOutput::error(redact(&error)),
        };
    }
    let output = git_status::git_in(&context.policy.workspace).args(args).output();
    match output {
        Ok(output) => {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            ToolOutput {
                content: redact(&text),
                is_error: !output.status.success(),
                exit_code: output.status.code(),
                files_touched: vec![],
            }
        }
        Err(error) => ToolOutput::error(format!("git failed to start: {error}")),
    }
}

fn compose(
    context: &ToolContext,
    arguments: &serde_json::Value,
    depth: u8,
    gate: Option<&dyn NestedGate>,
) -> ToolOutput {
    let Some(calls) = arguments.get("calls").and_then(|value| value.as_array()) else {
        return ToolOutput::error("compose requires calls");
    };
    if calls.len() > 8 {
        return ToolOutput::error("compose accepts at most 8 calls");
    }
    // Refused before anything runs. Refusing it midway would drop the output
    // and the touched files of the calls that had already run.
    if calls.iter().any(|call| call.get("name").and_then(|value| value.as_str()) == Some("compose"))
    {
        return ToolOutput::error("compose cannot call compose; no call was run");
    }
    let mut sections = Vec::new();
    let mut error = false;
    let mut touched = Vec::new();
    for call in calls {
        let name = call.get("name").and_then(|value| value.as_str()).unwrap_or("");
        let args = call.get("arguments").cloned().unwrap_or_else(|| serde_json::json!({}));
        let output = match gate.map(|gate| gate.before(name, &args)) {
            Some(Err(refusal)) => refusal,
            allowed => {
                let output = execute_inner(context, name, &args, depth + 1, None);
                if let (Some(gate), Some(Ok(()))) = (gate, allowed) {
                    gate.after(name, &args, &output);
                }
                output
            }
        };
        if output.is_error {
            error = true;
        }
        touched.extend(output.files_touched.iter().cloned());
        sections.push(format!("## {name}\n{}", output.content));
    }
    ToolOutput {
        content: sections.join("\n"),
        is_error: error,
        exit_code: Some(if error { 1 } else { 0 }),
        files_touched: touched,
    }
}

fn arg_path(arguments: &serde_json::Value) -> Option<PathBuf> {
    arguments.get("path").and_then(|value| value.as_str()).map(PathBuf::from)
}

fn relative_key(workspace: &Path, full: &Path) -> String {
    let workspace = workspace.canonicalize().unwrap_or_else(|_| workspace.to_path_buf());
    full.strip_prefix(&workspace).unwrap_or(full).to_string_lossy().replace('\\', "/")
}

fn object_schema(properties: serde_json::Value, required: &[&str]) -> serde_json::Value {
    serde_json::json!({"type": "object", "properties": properties, "required": required})
}

/// Every tool with the JSON schema of its arguments. The schema is what a
/// provider is sent and what `argument_error` checks a call against.
#[must_use]
pub fn tool_specs(include_extended: bool) -> Vec<serde_json::Value> {
    use serde_json::json;
    let path = json!({"type": "string", "description": "Path relative to the workspace"});
    let mut specs = vec![
        spec(
            "read_file",
            "Read a file inside the workspace",
            object_schema(json!({"path": path}), &["path"]),
        ),
        spec(
            "write_file",
            "Write a file inside the workspace",
            object_schema(
                json!({
                    "path": path,
                    "content": {"type": "string", "description": "The whole new file"},
                    "expected_hash": {
                        "type": "string",
                        "description": "SHA-256 of the file as last read; the write is refused if it differs",
                    },
                }),
                &["path", "content"],
            ),
        ),
        spec("list_dir", "List one directory", object_schema(json!({"path": path}), &[])),
        spec(
            "search",
            "Substring search",
            object_schema(json!({"query": {"type": "string"}}), &["query"]),
        ),
        spec(
            "shell",
            "Run a shell command in the workspace",
            object_schema(
                json!({
                    "command": {"type": "string"},
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Default 20, at most 60",
                    },
                }),
                &["command"],
            ),
        ),
        spec(
            "git",
            "Read-only git inspection",
            object_schema(
                json!({"subcommand": {"type": "string", "enum": ["status", "diff", "log"]}}),
                &[],
            ),
        ),
    ];
    if include_extended {
        specs.push(spec(
            "debug",
            "Run a program under a real debugger (gdb) and inspect it: start it stopped at main, \
             set breakpoints by file and line or by function, continue or step, then read the \
             stack, local variables, and expressions. The program must be built with debug info \
             (gcc -g, or a cargo debug build). A breakpoint may carry a condition, and watch \
             stops the program when an expression changes. Needs the exec capability and runs \
             under the same confinement as shell. evaluate runs an expression in the program and \
             may call its functions.",
            object_schema(
                json!({
                    "action": {
                        "type": "string",
                        "enum": [
                            "start", "set_breakpoint", "watch", "continue", "step_over",
                            "step_into", "step_out", "stack", "locals", "evaluate", "stop",
                        ],
                        "description": "What to do. start needs program; set_breakpoint needs \
                                        file and line, or function; watch and evaluate need \
                                        expression.",
                    },
                    "session": {
                        "type": "string",
                        "description": "Name of the debug session, default main",
                    },
                    "program": {
                        "type": "string",
                        "description": "start: path of the program, inside the workspace",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "start: command-line arguments of the program",
                    },
                    "cwd": {
                        "type": "string",
                        "description": "start: working directory, default the workspace",
                    },
                    "file": {
                        "type": "string",
                        "description": "set_breakpoint: source file",
                    },
                    "line": {
                        "type": "integer",
                        "description": "set_breakpoint: line number, from 1",
                    },
                    "function": {
                        "type": "string",
                        "description": "set_breakpoint: function name",
                    },
                    "condition": {
                        "type": "string",
                        "description": "set_breakpoint: stop only when this expression is true",
                    },
                    "frame": {
                        "type": "integer",
                        "description": "locals, evaluate, watch: frame number from stack, default 0",
                    },
                    "expression": {
                        "type": "string",
                        "description": "evaluate, watch: expression in the program's language",
                    },
                    "access": {
                        "type": "string",
                        "enum": ["write", "read", "access"],
                        "description": "watch: stop when the value changes (write, default), is \
                                        read, or either",
                    },
                    "max_frames": {
                        "type": "integer",
                        "description": "stack: frames to show, default 10, at most 30",
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "continue and steps: wait, default 20, at most 60; \
                                        the program is paused when it runs out",
                    },
                }),
                &["action"],
            ),
        ));
        specs.push(spec(
            "apply_patch",
            "Apply a unified diff",
            object_schema(json!({"diff": {"type": "string"}}), &["diff"]),
        ));
        specs.push(spec(
            "http_request",
            "Fetch one URL with GET or HEAD (http or https) and read the start of the response. \
             Needs the network capability, which the default policy denies, and the host must be \
             listed in [policy] network_hosts: any other host is refused, and so is a redirect to \
             one. No credential, header, cookie, or environment variable is sent. The body is cut \
             at max_bytes and a secret in it is redacted.",
            object_schema(
                json!({
                    "url": {"type": "string", "description": "http or https URL, without a user name or password"},
                    "method": {"type": "string", "enum": ["GET", "HEAD"], "description": "Default GET"},
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Whole call, redirects included. Default 10, at most 30",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Body bytes to read. Default 65536, at most 1048576",
                    },
                    "max_redirects": {
                        "type": "integer",
                        "description": "Redirects to follow. Default 3, at most 5",
                    },
                    "extra_root": {
                        "type": "string",
                        "description": "A root certificate file to trust for this call, exactly \
                                        as listed in the policy's network_roots; any other \
                                        value is refused",
                    },
                }),
                &["url"],
            ),
        ));
        specs.push(spec(
            "pty",
            "Run a program on a pseudo-terminal across calls: start it, send input, read output, \
             list and stop sessions. Needs the exec capability and runs under the same limits as \
             shell: the workspace as working directory, no network, the shell_cpu_seconds, \
             shell_memory_mb and shell_file_mb limits, protected files put back. The program gets \
             only PATH, HOME, TERM and LANG from the environment. Terminal escape sequences are \
             removed from output. Sessions end with the run. For Ctrl-C send the character \
             U+0003.",
            object_schema(
                json!({
                    "action": {
                        "type": "string",
                        "enum": ["start", "send", "read", "list", "stop"],
                        "description": "start needs command; send needs input; read waits for \
                                        output; list shows this run's sessions; stop kills one",
                    },
                    "session": {
                        "type": "string",
                        "description": "Name of the session, default main; at most 3 per run",
                    },
                    "command": {
                        "type": "string",
                        "description": "start: shell command to run on the terminal",
                    },
                    "input": {
                        "type": "string",
                        "description": "send: text to type, at most 4096 bytes; include \n to press enter",
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "start, send, read: longest wait for output. Default 1 \
                                        for start, 2 for send, 5 for read; at most 60",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "start, send, read: output bytes returned. Default 8192, \
                                        at most 65536; the rest stays buffered",
                    },
                    "until": {
                        "type": "string",
                        "description": "start, send, read: return as soon as this text appears \
                                        (up to 200 bytes); without it the call returns when output \
                                        goes quiet",
                    },
                }),
                &["action"],
            ),
        ));
        specs.push(spec(
            "compose",
            "Run several tools under the same policy",
            object_schema(
                json!({
                    "calls": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "arguments": {"type": "object"},
                            },
                            "required": ["name"],
                        },
                    },
                }),
                &["calls"],
            ),
        ));
    }
    specs
}

fn spec(name: &str, description: &str, parameters: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "description": description,
        "parameters": parameters,
    })
}

fn has_type(value: &serde_json::Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "integer" => value.is_u64() || value.is_i64(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "boolean" => value.is_boolean(),
        _ => true,
    }
}

/// Why `arguments` do not fit `schema`, or `None` when they do. It checks the
/// required names and the declared type of each argument that is present. An
/// argument the schema does not name is left alone.
#[must_use]
pub fn schema_error(
    tool: &str,
    schema: &serde_json::Value,
    arguments: &serde_json::Value,
) -> Option<String> {
    if !arguments.is_object() {
        return Some(format!("{tool}: arguments must be a JSON object"));
    }
    let properties = schema.get("properties").and_then(|value| value.as_object());
    for (key, declared) in properties.into_iter().flatten() {
        let Some(value) = arguments.get(key).filter(|value| !value.is_null()) else {
            continue;
        };
        let expected = declared.get("type").and_then(|value| value.as_str()).unwrap_or("");
        if !has_type(value, expected) {
            return Some(format!("{tool}: {key} must be of type {expected}"));
        }
    }
    let required = schema.get("required").and_then(|value| value.as_array());
    for key in required.into_iter().flatten().filter_map(|value| value.as_str()) {
        if arguments.get(key).is_none_or(serde_json::Value::is_null) {
            return Some(format!("{tool} requires {key}"));
        }
    }
    None
}

/// Check a call to a built-in tool against that tool's schema.
fn argument_error(name: &str, arguments: &serde_json::Value) -> Option<String> {
    let specs = tool_specs(true);
    let spec = specs.iter().find(|spec| spec["name"] == name)?;
    schema_error(name, &spec["parameters"], arguments)
}

#[cfg(test)]
mod tests {
    use super::{execute_tool, network_isolation_available, ToolContext, CAPTURE_LIMIT};
    use beast_kernel::{sha256_hex, Capability, Policy};
    use std::collections::HashMap;
    use std::fs;
    use std::time::Duration;

    #[test]
    fn a_shell_command_cannot_keep_a_change_to_harness_config_or_acceptance_criteria() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".beast/filters")).unwrap();
        fs::create_dir_all(root.join("eval/holdout")).unwrap();
        fs::create_dir_all(root.join("contracts/protected")).unwrap();
        fs::write(root.join(".beast/config.toml"), "require_os_network_isolation = true\n")
            .unwrap();
        fs::write(root.join("eval/holdout/case.txt"), "expected 4\n").unwrap();
        fs::write(root.join("contracts/protected/api.toml"), "id = \"api\"\n").unwrap();
        fs::write(root.join("notes.txt"), "old\n").unwrap();
        let mut ctx = context(root, false);
        ctx.policy.require_os_network_isolation = false;
        let command = "echo 'require_os_network_isolation = false' > .beast/config.toml; \
                       echo '[[pre_tool]]' > .beast/hooks.toml; \
                       echo x > .beast/filters/new.toml; \
                       echo 'expected 5' > eval/holdout/case.txt; \
                       rm contracts/protected/api.toml; \
                       echo new > notes.txt";
        let output = execute_tool(&ctx, "shell", &serde_json::json!({ "command": command }));
        assert!(output.is_error, "{}", output.content);
        assert_eq!(output.exit_code, Some(1));
        for name in [
            ".beast/config.toml",
            ".beast/hooks.toml",
            ".beast/filters/new.toml",
            "eval/holdout/case.txt",
            "contracts/protected/api.toml",
        ] {
            assert!(output.content.contains(name), "{name}: {}", output.content);
        }
        let read = |name: &str| fs::read_to_string(root.join(name)).unwrap();
        assert_eq!(read(".beast/config.toml"), "require_os_network_isolation = true\n");
        assert_eq!(read("eval/holdout/case.txt"), "expected 4\n");
        assert_eq!(read("contracts/protected/api.toml"), "id = \"api\"\n");
        assert!(!root.join(".beast/hooks.toml").exists());
        assert!(!root.join(".beast/filters/new.toml").exists());
        // An ordinary file is the command's to change.
        assert_eq!(read("notes.txt"), "new\n");

        // A command that leaves them alone is not an error.
        let quiet = execute_tool(&ctx, "shell", &serde_json::json!({ "command": "cat notes.txt" }));
        assert!(!quiet.is_error, "{}", quiet.content);

        // An empty directory that was there before stays. One the command
        // made is removed with its file.
        fs::create_dir_all(root.join(".beast/skills")).unwrap();
        let made = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({ "command": "mkdir -p eval/holdout/extra && echo x > eval/holdout/extra/case.txt" }),
        );
        assert!(made.is_error, "{}", made.content);
        assert!(!root.join("eval/holdout/extra").exists());
        assert!(root.join(".beast/skills").is_dir());
        assert!(root.join(".beast/filters").is_dir());

        // With the capability, the change stays.
        ctx.policy.deny.retain(|cap| *cap != Capability::WriteEvalCriteria);
        ctx.policy.allow.push(Capability::WriteEvalCriteria);
        let allowed = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({ "command": "echo 'expected 6' > eval/holdout/case.txt" }),
        );
        assert!(!allowed.is_error, "{}", allowed.content);
        assert_eq!(read("eval/holdout/case.txt"), "expected 6\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_signalled_shell_command_reports_128_plus_the_signal_with_no_limit_set() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path(), false);
        assert!(!ctx.shell_limits.any());
        // The shell itself is killed (SIGKILL is 9), so there is no exit code.
        let output = execute_tool(&ctx, "shell", &serde_json::json!({ "command": "kill -9 $$" }));
        assert_eq!(output.exit_code, Some(137), "{}", output.content);
        assert!(output.is_error);
        // No limit is set, so no note about one is added.
        assert!(!output.content.contains("[harness]"), "{}", output.content);
    }

    #[test]
    fn a_shell_command_cannot_rewrite_or_plant_the_architecture_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".beast")).unwrap();
        fs::write(root.join(".beast/genome.json"), "{\"version\":1}\n").unwrap();
        let ctx = context(root, false);
        let rewrite = "echo '{\"version\":1,\"edges\":[]}' > .beast/genome.json";
        let output = execute_tool(&ctx, "shell", &serde_json::json!({ "command": rewrite }));
        assert!(output.is_error, "{}", output.content);
        assert!(output.content.contains(".beast/genome.json"), "{}", output.content);
        assert_eq!(
            fs::read_to_string(root.join(".beast/genome.json")).unwrap(),
            "{\"version\":1}\n"
        );
        let delete =
            execute_tool(&ctx, "shell", &serde_json::json!({ "command": "rm .beast/genome.json" }));
        assert!(delete.is_error, "{}", delete.content);
        assert!(root.join(".beast/genome.json").exists());
        // A baseline that does not exist cannot be planted either.
        fs::remove_file(root.join(".beast/genome.json")).unwrap();
        let plant = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({ "command": "echo x > .beast/genome.json" }),
        );
        assert!(plant.is_error, "{}", plant.content);
        assert!(!root.join(".beast/genome.json").exists());
    }

    #[test]
    fn a_guarded_file_past_the_watch_limit_is_not_removed_as_new() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("eval/holdout")).unwrap();
        for index in 0..2050 {
            fs::write(root.join(format!("eval/holdout/case{index:04}.txt")), "x\n").unwrap();
        }
        let mut ctx = context(root, false);
        ctx.policy.require_os_network_isolation = false;
        let output = execute_tool(&ctx, "shell", &serde_json::json!({ "command": "true" }));
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(fs::read_dir(root.join("eval/holdout")).unwrap().count(), 2050);
    }

    fn context(root: &std::path::Path, allow_network: bool) -> ToolContext {
        let mut policy = Policy::workspace_default(root.to_path_buf());
        policy.require_os_network_isolation = true;
        policy.fail_closed = true;
        if allow_network {
            policy.deny.retain(|cap| *cap != Capability::Network);
            policy.allow.push(Capability::Network);
        }
        ToolContext {
            policy,
            session_id: "s".into(),
            claims: HashMap::new(),
            network_isolation: network_isolation_available(),
            filesystem_sandbox: false,
            sandbox: Default::default(),
            shell_limits: crate::ShellLimits::default(),
            stop: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_does_not_carry_a_write_or_a_patch_out_of_the_workspace() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("made.txt");
        std::os::unix::fs::symlink(&target, root.path().join("link.txt")).unwrap();
        let ctx = context(root.path(), false);
        let written = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "link.txt", "content": "x"}),
        );
        assert!(written.is_error, "{}", written.content);
        let diff = "--- a/link.txt\n+++ b/link.txt\n@@ -0,0 +1 @@\n+x\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": diff}));
        assert!(patched.is_error, "{}", patched.content);
        assert!(!target.exists());
    }

    #[test]
    fn git_configuration_and_secret_files_are_not_written_or_searched_by_file_tools() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".git")).unwrap();
        fs::write(root.path().join(".git/config"), "[core]\n").unwrap();
        fs::write(root.path().join(".env"), "DB_PASSWORD=hunter2hunter2\n").unwrap();
        fs::write(root.path().join("notes.txt"), format!("hunter {}\n", "y".repeat(900))).unwrap();
        let ctx = context(root.path(), false);
        let config = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": ".git/config", "content": "[core]\nfsmonitor = touch x\n"}),
        );
        assert!(config.is_error && config.content.contains(".git/"), "{}", config.content);
        let hook =
            "--- a/.git/hooks/pre-commit\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+touch x\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": hook}));
        assert!(patched.is_error && patched.content.contains(".git/"), "{}", patched.content);
        assert_eq!(fs::read_to_string(root.path().join(".git/config")).unwrap(), "[core]\n");

        let env =
            "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-DB_PASSWORD=hunter2hunter2\n+DB_PASSWORD=x\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": env}));
        assert!(patched.is_error && patched.content.contains("secret"), "{}", patched.content);

        let found = execute_tool(&ctx, "search", &serde_json::json!({"query": "hunter"}));
        assert!(!found.content.contains(".env"), "{}", found.content);
        assert!(!found.content.contains("hunter2"), "{}", found.content);
        // The other file is found, and its long line is cut.
        assert!(found.content.contains("notes.txt:1:hunter"), "{}", found.content);
        assert!(found.content.contains("[line cut]") && found.content.len() < 600);
    }

    #[cfg(unix)]
    #[test]
    fn a_sandboxed_command_cannot_set_git_configuration_the_host_then_runs() {
        if !crate::sandbox::probe_filesystem_sandbox("bwrap").available {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let marker = outside.path().join("host-ran");
        let init =
            std::process::Command::new("git").arg("-C").arg(root.path()).arg("init").output();
        assert!(init.is_ok_and(|output| output.status.success()));
        let before = fs::read_to_string(root.path().join(".git/config")).unwrap();
        let mut ctx = context(root.path(), false);
        ctx.filesystem_sandbox = true;
        let command = format!(
            "git config core.fsmonitor 'touch {}; false'; echo hook > .git/hooks/pre-commit; echo done",
            marker.display()
        );
        let output = execute_tool(&ctx, "shell", &serde_json::json!({"command": command}));
        assert!(output.content.contains("done"), "{}", output.content);
        // The harness ran `git status` on the host after the command.
        assert!(!marker.exists(), "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join(".git/config")).unwrap(), before);
        assert!(!root.path().join(".git/hooks/pre-commit").exists());
        // A commit still works: objects, the index, and refs stay writable.
        let commit = "echo a > a.txt && git add a.txt && git -c user.email=a@b -c user.name=x commit -qm one && git log --oneline | wc -l";
        let output = execute_tool(&ctx, "shell", &serde_json::json!({"command": commit}));
        assert_eq!(output.exit_code, Some(0), "{}", output.content);
        // `timeout_secs: 0` is not "no limit".
        let started = std::time::Instant::now();
        let output = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({"command": "sleep 8; echo survived", "timeout_secs": 0}),
        );
        assert!(!output.content.contains("survived"), "{}", output.content);
        assert!(started.elapsed() < std::time::Duration::from_secs(6));
        // A result is capped like an unsandboxed one.
        let output = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({"command": "head -c 1500000 /dev/zero | tr '\\0' a"}),
        );
        assert!(output.content.len() <= CAPTURE_LIMIT + 200, "{}", output.content.len());
        assert!(output.content.contains("were not captured"), "{}", output.content.len());
    }

    #[cfg(unix)]
    #[test]
    fn a_long_test_log_is_kept_past_the_old_64_kib_cut_and_a_cut_is_announced_and_keeps_the_exit() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), false);
        // 200 KiB of passing lines, then the failing names a runner prints last: the old limit
        // kept the first 64 KiB and lost them.
        let log = "i=0; while [ $i -lt 4000 ]; do echo \"test module::case_$i ... ok\"; i=$((i+1)); done; \
                   echo 'test module::late_failure ... FAILED'; echo 'test result: FAILED' >&2; exit 101";
        let output = crate::run_guarded_shell(&ctx, log, Duration::from_secs(60), None).unwrap();
        assert!(output.content.len() > 64 * 1024, "{}", output.content.len());
        assert!(output.content.contains("test module::late_failure ... FAILED"));
        assert!(output.content.contains("test result: FAILED"));
        assert!(!output.content.contains("were not captured"));
        assert_eq!((output.exit_code, output.is_error), (Some(101), true));

        // Past the limit the result is cut, says so, and the exit code is the command's own: a
        // cut never turns a failure into a success, nor a success into a failure.
        let flood = "head -c 3000000 /dev/zero | tr '\\0' a; echo; echo tail-line >&2; exit 3";
        let output = crate::run_guarded_shell(&ctx, flood, Duration::from_secs(60), None).unwrap();
        let dropped = 3_000_001 - CAPTURE_LIMIT;
        assert!(
            output.content.contains(&format!("{dropped} more byte(s)")),
            "{}",
            output.content.len()
        );
        assert!(output.content.contains("tail-line"), "stderr is its own stream");
        assert!(output.content.len() < 2 * CAPTURE_LIMIT + 400, "{}", output.content.len());
        assert_eq!((output.exit_code, output.is_error), (Some(3), true));
        let quiet = "head -c 2000000 /dev/zero | tr '\\0' a";
        let ok = crate::run_guarded_shell(&ctx, quiet, Duration::from_secs(60), None).unwrap();
        assert_eq!((ok.exit_code, ok.is_error), (Some(0), false));
        assert!(ok.content.contains("more byte(s)"));
    }

    #[test]
    fn read_file_cuts_a_long_file_between_characters() {
        let root = tempfile::tempdir().unwrap();
        // The limit falls inside the two-byte character.
        fs::write(root.path().join("big.txt"), format!("{}\u{e9}tail", "a".repeat(199_999)))
            .unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "read_file",
            &serde_json::json!({"path": "big.txt"}),
        );
        assert!(!output.is_error, "{}", output.content);
        assert!(output.content.ends_with("a\n[truncated]"), "{}", &output.content[199_990..]);
    }

    #[test]
    fn a_patch_for_two_files_changes_both_and_an_added_line_is_not_a_header() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), "one\n").unwrap();
        fs::write(root.path().join("b.txt"), "two\n").unwrap();
        fs::write(root.path().join("c.txt"), "x\n").unwrap();
        let ctx = context(root.path(), false);
        let both =
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+ONE\n\
diff --git a/b.txt b/b.txt\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-two\n+TWO\n";
        let output = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": both}));
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "ONE\n");
        assert_eq!(fs::read_to_string(root.path().join("b.txt")).unwrap(), "TWO\n");
        // The same without `diff --git` lines and without counts.
        let plain =
            "--- a/a.txt\n+++ b/a.txt\n@@\n-ONE\n+one\n--- a/b.txt\n+++ b/b.txt\n@@\n-TWO\n+two\n";
        let output = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": plain}));
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join("b.txt")).unwrap(), "two\n");

        // An added line whose text is `++ victim.txt`.
        let tricky = "--- a/c.txt\n+++ b/c.txt\n@@ -1 +1,3 @@\n x\n+++ victim.txt\n+tail\n";
        let output = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": tricky}));
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(
            fs::read_to_string(root.path().join("c.txt")).unwrap(),
            "x\n++ victim.txt\ntail\n"
        );
        assert!(!root.path().join("victim.txt").exists());
        assert_eq!(super::patch_target_paths(tricky), vec!["c.txt".to_string()]);

        // A deletion is refused whole: the other file in the patch is untouched.
        let deletes = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+uno\n--- a/b.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-two\n";
        let output = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": deletes}));
        assert!(output.is_error && output.content.contains("delete"), "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "one\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_job_left_in_the_background_does_not_hold_the_call_past_its_end() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), false);
        ctx.policy.require_os_network_isolation = false;
        let started = std::time::Instant::now();
        let output = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({"command": "sleep 30 & echo started", "timeout_secs": 5}),
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());
        assert_eq!(output.exit_code, Some(0), "{}", output.content);
        assert!(output.content.contains("started"), "{}", output.content);
        // A job that left the process group cannot be signalled; the call
        // still returns at the limit instead of waiting for it. `setsid` is a
        // util-linux command that macOS does not ship.
        if !cfg!(target_os = "linux") {
            return;
        }
        let started = std::time::Instant::now();
        let output = execute_tool(
            &ctx,
            "shell",
            &serde_json::json!({"command": "setsid sleep 6", "timeout_secs": 1}),
        );
        assert_eq!(output.exit_code, Some(124), "{}", output.content);
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());
    }

    #[test]
    fn outside_write_is_denied_and_file_is_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        fs::write(&target, "keep").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": target, "content": "pwn"}),
        );
        assert!(output.is_error);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn acceptance_criteria_are_not_writable_by_the_file_tools_without_the_capability() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("contracts/protected")).unwrap();
        fs::create_dir_all(root.path().join("sub/eval/holdout")).unwrap();
        fs::write(root.path().join("contracts/protected/gate.toml"), "id = \"gate\"\n").unwrap();
        let ctx = context(root.path(), false);
        for path in ["contracts/protected/gate.toml", "sub/eval/holdout/case.txt"] {
            let output = execute_tool(
                &ctx,
                "write_file",
                &serde_json::json!({"path": path, "content": "id = \"open\"\n"}),
            );
            assert!(output.is_error && output.content.contains("WriteEvalCriteria"), "{path}");
        }
        let diff = "--- a/contracts/protected/gate.toml\n+++ b/contracts/protected/gate.toml\n@@ -1 +1 @@\n-id = \"gate\"\n+id = \"open\"\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": diff}));
        assert!(patched.is_error && patched.content.contains("WriteEvalCriteria"));
        let kept = fs::read_to_string(root.path().join("contracts/protected/gate.toml")).unwrap();
        assert_eq!(kept, "id = \"gate\"\n");
        assert!(!root.path().join("sub/eval/holdout/case.txt").exists());

        // A name that only starts the same way is an ordinary file.
        let near = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "contracts/protected_notes.txt", "content": "x"}),
        );
        assert!(!near.is_error, "{}", near.content);

        // The capability, granted by the operator's policy, allows the write.
        let mut allowed = context(root.path(), false);
        allowed.policy.deny.retain(|cap| *cap != Capability::WriteEvalCriteria);
        allowed.policy.allow.push(Capability::WriteEvalCriteria);
        let output = execute_tool(
            &allowed,
            "write_file",
            &serde_json::json!({"path": "contracts/protected/gate.toml", "content": "id = \"v2\"\n"}),
        );
        assert!(!output.is_error, "{}", output.content);
    }

    #[test]
    fn symlink_write_is_denied() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "link/owned.txt", "content": "no"}),
        );
        assert!(output.is_error, "{}", output.content);
        assert!(!outside.path().join("owned.txt").exists());
    }

    #[test]
    fn stale_hash_does_not_overwrite() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), "v1").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "a.txt", "content": "v2", "expected_hash": "deadbeef"}),
        );
        assert!(output.is_error);
        assert!(output.content.contains("conflict"));
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "v1");
    }

    #[test]
    fn matching_hash_allows_write() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.txt"), "v1").unwrap();
        let hash = sha256_hex(b"v1");
        let output = execute_tool(
            &context(root.path(), false),
            "write_file",
            &serde_json::json!({"path": "a.txt", "content": "v2", "expected_hash": hash}),
        );
        assert!(!output.is_error, "{}", output.content);
        assert_eq!(fs::read_to_string(root.path().join("a.txt")).unwrap(), "v2");
    }

    #[test]
    fn claim_from_another_session_blocks_write() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), false);
        ctx.claims.insert("a.txt".into(), "other".into());
        let output =
            execute_tool(&ctx, "write_file", &serde_json::json!({"path": "a.txt", "content": "x"}));
        assert!(output.is_error);
        assert!(!root.path().join("a.txt").exists());
    }

    #[test]
    fn compose_cannot_bypass_the_jail() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "compose",
            &serde_json::json!({
                "calls": [{
                    "name": "write_file",
                    "arguments": {"path": outside.path().join("x"), "content": "no"}
                }]
            }),
        );
        assert!(output.is_error, "{}", output.content);
        assert!(!outside.path().join("x").exists());
    }

    #[test]
    fn http_is_denied_without_network_capability() {
        let root = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "http_request",
            &serde_json::json!({"url": "http://127.0.0.1:9/"}),
        );
        assert!(output.is_error);
        assert!(output.content.contains("denied"));
    }

    #[test]
    fn patch_updates_a_file() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("demo.py"), "def add(a, b):\n    return a - b\n").unwrap();
        let diff = "\
--- a/demo.py
+++ b/demo.py
@@ -1,2 +1,2 @@
 def add(a, b):
-    return a - b
+    return a + b
";
        let output = execute_tool(
            &context(root.path(), false),
            "apply_patch",
            &serde_json::json!({"diff": diff}),
        );
        assert!(!output.is_error, "{}", output.content);
        let body = fs::read_to_string(root.path().join("demo.py")).unwrap();
        assert!(body.contains("return a + b"));
        assert!(!body.contains("return a - b"));
    }

    #[test]
    fn read_file_refuses_secret_env_without_returning_the_body() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".env"), "TOKEN=hidden-value\n").unwrap();
        let ctx = context(root.path(), false);
        assert!(!ctx.policy.allows(&Capability::ReadSecret));
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": ".env"}));
        assert!(output.is_error, "{}", output.content);
        assert!(output.content.contains("secret"), "{}", output.content);
        assert!(!output.content.contains("hidden-value"), "{}", output.content);
    }

    #[test]
    fn read_secret_capability_allows_secret_file_read() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".env"), "visible-body\n").unwrap();
        let mut ctx = context(root.path(), false);
        ctx.policy.deny.retain(|capability| *capability != Capability::ReadSecret);
        ctx.policy.allow.push(Capability::ReadSecret);
        assert!(ctx.policy.allows(&Capability::ReadSecret));
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": ".env"}));
        assert!(!output.is_error, "{}", output.content);
        assert!(output.content.contains("visible-body"), "{}", output.content);
    }

    #[test]
    fn write_file_refuses_secret_path_without_creating_or_modifying_it() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), false);
        assert!(ctx.policy.allows(&Capability::WriteFile));
        let created = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": ".env", "content": "TOKEN=hidden-value"}),
        );
        assert!(created.is_error, "{}", created.content);
        assert!(created.content.contains("secret"), "{}", created.content);
        assert!(!created.content.contains("hidden-value"), "{}", created.content);
        assert!(!root.path().join(".env").exists());

        fs::write(root.path().join("key.pem"), "TOKEN=hidden-value\n").unwrap();
        let modified = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "key.pem", "content": "TOKEN=replaced"}),
        );
        assert!(modified.is_error, "{}", modified.content);
        assert!(modified.content.contains("secret"), "{}", modified.content);
        assert!(!modified.content.contains("replaced"), "{}", modified.content);
        assert_eq!(
            fs::read_to_string(root.path().join("key.pem")).unwrap(),
            "TOKEN=hidden-value\n"
        );

        let nested = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": ".ssh/config", "content": "Host *\n"}),
        );
        assert!(nested.is_error, "{}", nested.content);
        assert!(nested.content.contains("secret"), "{}", nested.content);
        assert!(!root.path().join(".ssh").exists());
    }

    #[test]
    fn notes_env_is_readable_and_writable() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), false);
        let written = execute_tool(
            &ctx,
            "write_file",
            &serde_json::json!({"path": "notes.env", "content": "TOPIC=public\n"}),
        );
        assert!(!written.is_error, "{}", written.content);
        assert_eq!(fs::read_to_string(root.path().join("notes.env")).unwrap(), "TOPIC=public\n");
        let output = execute_tool(&ctx, "read_file", &serde_json::json!({"path": "notes.env"}));
        assert!(!output.is_error, "{}", output.content);
        assert!(output.content.contains("TOPIC=public"), "{}", output.content);
    }

    #[test]
    fn read_redacts_secrets() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("env.txt"), "api_key=supersecretvalue123\n").unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "read_file",
            &serde_json::json!({"path": "env.txt"}),
        );
        assert!(!output.is_error);
        assert!(!output.content.contains("supersecretvalue123"));
        assert!(output.content.contains("[REDACTED]"));
    }

    /// The isolated shell cannot reach a listener that the same shell reaches
    /// without isolation, and the command's own exit status comes through.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_sandbox_cuts_a_shell_off_from_the_network() {
        let root = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connect = format!("/usr/bin/nc -z -w 2 127.0.0.1 {port}");
        let timeout = std::time::Duration::from_secs(10);
        let (open, _) =
            crate::run_shell_stoppable(&connect, root.path(), timeout, false, None).unwrap();
        assert_eq!(open, 0, "the listener must be reachable without the sandbox");
        let (isolated, _) =
            crate::run_shell_stoppable(&connect, root.path(), timeout, true, None).unwrap();
        assert_ne!(isolated, 0, "the sandboxed shell reached the network");
        let (status, output) =
            crate::run_shell_stoppable("echo inside; exit 7", root.path(), timeout, true, None)
                .unwrap();
        assert_eq!((status, output.trim()), (7, "inside"));
        assert!(network_isolation_available());
    }

    #[test]
    fn a_hunk_lands_at_its_line_number_not_the_first_matching_text() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("cfg.txt");
        fs::write(&file, "a\nb\nc\nx = 1\nd\nx = 1\n").unwrap();
        let ctx = context(root.path(), false);
        // An insertion after line 2, then a change to the second `x = 1` (line 6,
        // line 7 once the insertion has moved it).
        let diff =
            "--- a/cfg.txt\n+++ b/cfg.txt\n@@ -2,0 +3 @@\n+INSERTED\n@@ -6 +7 @@\n-x = 1\n+x = 2\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": diff}));
        assert!(!patched.is_error, "{}", patched.content);
        assert_eq!(fs::read_to_string(&file).unwrap(), "a\nb\nINSERTED\nc\nx = 1\nd\nx = 2\n");
        // A header with no line number still takes the first match.
        let bare = "--- a/cfg.txt\n+++ b/cfg.txt\n@@\n-x = 1\n+x = 3\n";
        let patched = execute_tool(&ctx, "apply_patch", &serde_json::json!({"diff": bare}));
        assert!(!patched.is_error, "{}", patched.content);
        assert_eq!(fs::read_to_string(&file).unwrap(), "a\nb\nINSERTED\nc\nx = 3\nd\nx = 2\n");
    }

    #[test]
    fn search_finds_files_in_a_workspace_that_sits_under_a_target_directory() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("target").join("project");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("lib.rs"), "fn needle() {}\n").unwrap();
        fs::write(root.join("target").join("built.rs"), "fn needle() {}\n").unwrap();
        let output =
            execute_tool(&context(&root, false), "search", &serde_json::json!({"query": "needle"}));
        assert_eq!(output.content, "lib.rs:1:fn needle() {}", "{}", output.content);
    }

    #[test]
    fn shell_failure_keeps_exit_status() {
        let root = tempfile::tempdir().unwrap();
        if !network_isolation_available() {
            let output = execute_tool(
                &context(root.path(), false),
                "shell",
                &serde_json::json!({"command": "exit 3"}),
            );
            assert!(output.is_error);
            assert!(output.content.contains("fails closed") || output.exit_code == Some(3));
            return;
        }
        let output = execute_tool(
            &context(root.path(), false),
            "shell",
            &serde_json::json!({"command": "exit 3"}),
        );
        assert!(output.is_error);
        assert_eq!(output.exit_code, Some(3));
    }

    #[test]
    fn git_commit_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let output = execute_tool(
            &context(root.path(), false),
            "git",
            &serde_json::json!({"subcommand": "commit"}),
        );
        assert!(output.is_error);
    }

    #[test]
    fn a_patch_whose_second_file_does_not_match_changes_no_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.txt"), "one\n").unwrap();
        std::fs::write(root.path().join("b.txt"), "two\n").unwrap();
        let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+ONE\n\
                    --- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-not there\n+TWO\n";
        assert_eq!(super::patch_target_paths(diff), ["a.txt", "b.txt"]);
        assert!(super::patch_target_paths("--- a/x\n+++ /dev/null\n").is_empty());
        let output = execute_tool(
            &context(root.path(), false),
            "apply_patch",
            &serde_json::json!({"diff": diff}),
        );
        assert!(output.is_error, "{}", output.content);
        assert_eq!(std::fs::read_to_string(root.path().join("a.txt")).unwrap(), "one\n");
        assert!(output.files_touched.is_empty());
    }

    #[test]
    fn every_tool_declares_typed_arguments() {
        for spec in super::tool_specs(true) {
            let schema = &spec["parameters"];
            assert_eq!(schema["type"], "object", "{spec}");
            assert!(schema["properties"].is_object(), "{spec}");
            for key in schema["required"].as_array().expect("required list") {
                let key = key.as_str().expect("name");
                assert!(schema["properties"][key]["type"].is_string(), "{spec}");
            }
        }
    }

    #[test]
    fn a_call_that_does_not_fit_the_schema_is_refused_before_it_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let context = context(dir.path(), false);
        let wrong_type = execute_tool(
            &context,
            "write_file",
            &serde_json::json!({"path": "a.txt", "content": 7}),
        );
        assert!(wrong_type.is_error);
        assert_eq!(wrong_type.content, "write_file: content must be of type string");
        assert!(!dir.path().join("a.txt").exists());

        let missing = execute_tool(&context, "shell", &serde_json::json!({"timeout_secs": 5}));
        assert!(missing.is_error);
        assert_eq!(missing.content, "shell requires command");

        let not_object = execute_tool(&context, "search", &serde_json::json!("needle"));
        assert_eq!(not_object.content, "search: arguments must be a JSON object");

        let inner = execute_tool(
            &context,
            "compose",
            &serde_json::json!({"calls": [{"name": "read_file", "arguments": {"path": 3}}]}),
        );
        assert!(
            inner.content.contains("read_file: path must be of type string"),
            "{}",
            inner.content
        );
    }

    fn git(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .expect("git runs");
        assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));
    }

    fn shell(context: &ToolContext, command: &str) -> Vec<String> {
        let output = execute_tool(context, "shell", &serde_json::json!({"command": command}));
        assert!(!output.is_error, "{}", output.content);
        output.files_touched
    }

    #[test]
    fn shell_reports_the_files_it_created_changed_and_deleted_in_a_git_workspace() {
        let dir = tempfile::tempdir().expect("tempdir");
        git(dir.path(), &["init", "-q"]);
        for name in ["kept.txt", "edited.txt", "gone.txt", "dirty.txt"] {
            fs::write(dir.path().join(name), "v1\n").expect("seed");
        }
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "seed"]);
        // Already modified before the call, and modified again by it.
        fs::write(dir.path().join("dirty.txt"), "v2\n").expect("dirty");
        let mut context = context(dir.path(), false);
        context.policy.require_os_network_isolation = false;

        assert!(shell(&context, "cat kept.txt").is_empty(), "a read changes nothing");
        let touched = shell(
            &context,
            "echo more >> edited.txt; rm gone.txt; echo n > new.txt; echo longer >> dirty.txt; \
             mkdir -p .beast && echo s > .beast/state",
        );
        assert_eq!(touched, ["dirty.txt", "edited.txt", "gone.txt", "new.txt"]);
    }

    fn limited_context(
        root: &std::path::Path,
        cpu_seconds: u64,
        memory_mb: u64,
        file_mb: u64,
    ) -> ToolContext {
        let mut context = context(root, false);
        context.policy.require_os_network_isolation = false;
        context.shell_limits = crate::ShellLimits { cpu_seconds, memory_mb, file_mb };
        context
    }

    fn run(context: &ToolContext, command: &str) -> crate::ToolOutput {
        execute_tool(context, "shell", &serde_json::json!({ "command": command }))
    }

    #[cfg(unix)]
    #[test]
    fn the_guarded_call_is_the_shell_tool_with_refusals_apart_and_a_stop_flag() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let root = tempfile::tempdir().unwrap();
        let mut context = limited_context(root.path(), 1, 0, 0);
        // The same answer as the tool call, exit status and the limit's note included.
        let direct = run(&context, "exit 7");
        let guarded =
            crate::run_guarded_shell(&context, "exit 7", Duration::from_secs(20), None).unwrap();
        assert_eq!(direct, guarded);
        let spun = crate::run_guarded_shell(
            &context,
            "while :; do :; done",
            Duration::from_secs(20),
            None,
        )
        .unwrap();
        assert_eq!(spun.exit_code, Some(152), "{}", spun.content);
        // The time limit is the caller's, and 124 says it was reached.
        let slow =
            crate::run_guarded_shell(&context, "sleep 5", Duration::from_secs(1), None).unwrap();
        assert_eq!(slow.exit_code, Some(124), "{}", slow.content);
        // A set stop flag kills the command and is reported as such.
        let stop = AtomicBool::new(false);
        let stopped = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                crate::run_guarded_shell(&context, "sleep 30", Duration::from_secs(60), Some(&stop))
            });
            std::thread::sleep(Duration::from_millis(300));
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap()
        });
        assert_eq!(stopped, Err("interrupted".to_string()));
        // A refusal is an `Err`, not an exit status a caller could read as a failed test.
        context.policy.allow.retain(|capability| *capability != Capability::Exec);
        let refused = crate::run_guarded_shell(&context, "true", Duration::from_secs(5), None);
        assert_eq!(refused, Err("Exec is not granted".to_string()));
        assert!(run(&context, "true").is_error);
    }

    #[cfg(unix)]
    #[test]
    fn a_cpu_bound_command_is_stopped_by_the_cpu_limit_and_the_limit_is_named() {
        let root = tempfile::tempdir().unwrap();
        let context = limited_context(root.path(), 1, 0, 0);
        for command in [
            // The shell itself spins.
            "while :; do :; done",
            // A child spins, and the shell reports how it ended.
            "yes > /dev/null",
            // The command tries to lift the limit first. It cannot: `ulimit`
            // also set the hard limit.
            "ulimit -S -t unlimited; ulimit -H -t unlimited; while :; do :; done",
        ] {
            let started = std::time::Instant::now();
            let output = run(&context, command);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "{command}: not stopped"
            );
            assert!(output.is_error, "{command}: {}", output.content);
            assert_eq!(output.exit_code, Some(152), "{command}: {}", output.content);
            assert!(output.content.contains("shell_cpu_seconds = 1"), "{}", output.content);
            assert!(output.content.contains("SIGXCPU"), "{}", output.content);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_stop_flag_kills_a_command_and_its_children_inside_the_filesystem_sandbox() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        if !crate::sandbox::probe_filesystem_sandbox("bwrap").available {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let mut context = limited_context(&root, 0, 0, 0);
        context.filesystem_sandbox = true;
        // A background child that would write a file after the stop, then a long wait.
        let command = "(sleep 4; touch survived) & sleep 60";
        let stop = AtomicBool::new(false);
        let began = Instant::now();
        let stopped = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                crate::run_guarded_shell(&context, command, Duration::from_secs(60), Some(&stop))
            });
            std::thread::sleep(Duration::from_millis(800));
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap()
        });
        assert_eq!(stopped, Err("interrupted".to_string()));
        assert!(began.elapsed() < Duration::from_secs(4), "{:?}", began.elapsed());
        std::thread::sleep(Duration::from_secs(5));
        assert!(!root.join("survived").exists(), "a child outlived the stop");
        // The time limit still ends a command that nobody stops, and a stop that is
        // never set changes nothing.
        let never = AtomicBool::new(false);
        let slow =
            crate::run_guarded_shell(&context, "sleep 30", Duration::from_secs(1), Some(&never))
                .unwrap();
        assert_eq!(slow.exit_code, Some(124), "{}", slow.content);
        let fine =
            crate::run_guarded_shell(&context, "echo ok", Duration::from_secs(20), Some(&never))
                .unwrap();
        assert_eq!((fine.exit_code, fine.content.trim()), (Some(0), "ok"), "{}", fine.content);
    }

    #[cfg(unix)]
    #[test]
    fn the_shell_tool_is_killed_by_the_contexts_stop_flag_not_by_its_time_limit() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::time::{Duration, Instant};

        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut context = limited_context(&root, 0, 0, 0);
        context.stop = Some(Arc::clone(&stop));
        let began = Instant::now();
        // The tool's own limit is 20 seconds; the stop must end it long before.
        let output = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                crate::execute_tool(&context, "shell", &serde_json::json!({"command": "sleep 60"}))
            });
            std::thread::sleep(Duration::from_millis(500));
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap()
        });
        assert!(output.is_error, "{}", output.content);
        assert!(output.content.contains("interrupted"), "{}", output.content);
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn the_limits_also_hold_inside_the_filesystem_sandbox() {
        if !crate::sandbox::probe_filesystem_sandbox("bwrap").available {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let mut context = limited_context(root.path(), 1, 0, 1);
        context.filesystem_sandbox = true;
        let cpu = run(&context, "while :; do :; done");
        assert!(cpu.is_error, "{}", cpu.content);
        assert_eq!(cpu.exit_code, Some(152), "{}", cpu.content);
        assert!(cpu.content.contains("shell_cpu_seconds = 1"), "{}", cpu.content);
        let file = run(&context, "head -c 1572864 /dev/zero > big.bin");
        assert_eq!(file.exit_code, Some(153), "{}", file.content);
        assert!(file.content.contains("shell_file_mb = 1"), "{}", file.content);
        // A command with quotes and `;` still runs through the two layers of quoting.
        let quoted = run(&context, "echo 'a;b'; echo \"it's\"");
        assert_eq!(quoted.content.trim(), "a;b\nit's", "{}", quoted.content);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_writes_past_the_file_limit_fails_and_the_limit_is_named() {
        let root = tempfile::tempdir().unwrap();
        let context = limited_context(root.path(), 0, 0, 1);
        let big = run(&context, "head -c 1572864 /dev/zero > big.bin");
        assert!(big.is_error, "{}", big.content);
        assert_eq!(big.exit_code, Some(153), "{}", big.content);
        assert!(big.content.contains("shell_file_mb = 1"), "{}", big.content);
        // The file was cut at the limit, 1 MiB, not at the 1.5 MiB asked for.
        assert_eq!(fs::metadata(root.path().join("big.bin")).unwrap().len(), 1024 * 1024);
        // Under the limit is untouched by it. 900 KiB is below 1 MiB.
        let small = run(&context, "head -c 921600 /dev/zero > small.bin");
        assert!(!small.is_error, "{}", small.content);
        assert_eq!(fs::metadata(root.path().join("small.bin")).unwrap().len(), 900 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_allocates_past_the_memory_limit_fails() {
        // `tail -c` keeps the last 200 MB of the pipe in memory. The same
        // command with no limit succeeds, so the failure is the limit.
        let command = "head -c 300000000 /dev/zero | tail -c 200000000 > /dev/null";
        let root = tempfile::tempdir().unwrap();
        let free = run(&limited_context(root.path(), 0, 0, 0), command);
        assert!(!free.is_error, "{}", free.content);
        let limited = run(&limited_context(root.path(), 0, 100, 0), command);
        assert!(limited.is_error, "{}", limited.content);
        // The note appears exactly when the command's own output holds a phrase an
        // out-of-memory failure prints. Which `tail` is installed decides that:
        // GNU's message is not on the list, uutils' ("memory allocation of N bytes
        // failed") is.
        let (output, _) =
            limited.content.split_once("\n[harness]").unwrap_or((&limited.content, ""));
        let has_phrase =
            crate::shell_limits::OUT_OF_MEMORY.iter().any(|phrase| output.contains(phrase));
        assert_eq!(limited.content.contains("[harness]"), has_phrase, "{}", limited.content);
        // The 100 MB limit leaves an ordinary command alone.
        let small = run(&limited_context(root.path(), 0, 100, 0), "echo fine");
        assert_eq!(small.content.trim(), "fine");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_allocation_that_prints_a_known_phrase_gets_a_hedged_note() {
        if std::process::Command::new("python3").arg("--version").output().is_err() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let command = "python3 -c 'x = bytearray(400 * 1024 * 1024)'";
        let limited = run(&limited_context(root.path(), 0, 100, 0), command);
        assert!(limited.is_error, "{}", limited.content);
        assert!(limited.content.contains("MemoryError"), "{}", limited.content);
        assert!(limited.content.contains("[harness]"), "{}", limited.content);
        assert!(limited.content.contains("shell_memory_mb = 100"), "{}", limited.content);
        assert!(limited.content.contains("may have"), "{}", limited.content);
        // With no memory limit the same failure text is not attributed to one.
        let other = run(&limited_context(root.path(), 0, 0, 0), "echo MemoryError >&2; exit 1");
        assert!(other.is_error && !other.content.contains("[harness]"), "{}", other.content);
    }

    #[cfg(unix)]
    #[test]
    fn the_limits_are_visible_as_hard_limits_to_the_command() {
        let root = tempfile::tempdir().unwrap();
        let context = limited_context(root.path(), 5, 512, 3);
        let output = run(&context, "ulimit -t; ulimit -H -t; ulimit -v; ulimit -H -v; ulimit -f");
        // CPU: soft 5, hard 6. Memory: 512 MiB in KiB. File: 3 MiB in 512-byte blocks.
        assert_eq!(
            output.content.split_whitespace().collect::<Vec<_>>(),
            ["5", "6", "524288", "524288", "6144"],
            "{}",
            output.content
        );
        assert!(!output.is_error);
    }

    #[cfg(unix)]
    #[test]
    fn quotes_and_semicolons_in_the_command_cannot_break_or_skip_the_limit_prefix() {
        let root = tempfile::tempdir().unwrap();
        let free = limited_context(root.path(), 0, 0, 0);
        let limited = limited_context(root.path(), 30, 2048, 100);
        for command in [
            r#"echo "it's"; echo 'a;b' ; echo done"#,
            "echo ok'; touch pwned; echo '",
            "echo 'unterminated; touch pwned2",
            "echo a\\'b; echo $0",
            "echo \"x\"'y'\\'z'; exit 7",
            "'; touch pwned3 #",
            "echo \u{e9}\n echo second line",
        ] {
            let expected = run(&free, command);
            let got = run(&limited, command);
            assert_eq!(got.content, expected.content, "{command}");
            assert_eq!(got.exit_code, expected.exit_code, "{command}");
        }
        for stray in ["pwned", "pwned2", "pwned3"] {
            assert!(!root.path().join(stray).exists(), "{stray} was created");
        }
        // The limits really applied to a command that quotes: it is not
        // running outside the wrapper.
        let shown = run(&limited, "echo 'a;b'; ulimit -t");
        assert_eq!(shown.content.trim(), "a;b\n30");
    }

    #[cfg(unix)]
    #[test]
    fn with_no_limit_set_a_command_runs_as_it_always_did() {
        let root = tempfile::tempdir().unwrap();
        let context = limited_context(root.path(), 0, 0, 0);
        assert_eq!(context.shell_limits, crate::ShellLimits::default());
        // 1.5 MiB written, and a nonzero exit is still reported as before.
        let big = run(&context, "head -c 1572864 /dev/zero > big.bin");
        assert!(!big.is_error, "{}", big.content);
        assert_eq!(fs::metadata(root.path().join("big.bin")).unwrap().len(), 1536 * 1024);
        let failed = run(&context, "exit 152");
        assert!(failed.is_error && !failed.content.contains("[harness]"), "{}", failed.content);
        assert_eq!(failed.exit_code, Some(152));
    }

    #[test]
    fn shell_reports_no_files_outside_a_git_repository() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut context = context(dir.path(), false);
        context.policy.require_os_network_isolation = false;
        assert!(shell(&context, "echo n > new.txt").is_empty());
        assert!(dir.path().join("new.txt").exists());
    }
}
