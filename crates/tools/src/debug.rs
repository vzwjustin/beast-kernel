//! The `debug` tool: drive a real debugger across tool calls.
//!
//! A session is a `gdb -i dap` process (see [`crate::dap_client`]) that the
//! model starts, stops at breakpoints, steps, and reads. Starting one runs a
//! program, so it needs the same `Exec` capability as `shell` and runs under
//! the same confinement: inside the bubblewrap sandbox when the context asks
//! for it (and the call is refused when that sandbox cannot start), and
//! otherwise with the network cut off as `shell` does it. Every later action
//! checks `Exec` again.
//!
//! Sessions live in a process-wide table keyed by the BEAST session id and a
//! name the model chooses (default `main`). [`end_debug_sessions`] drops them
//! when a run ends, which kills the debugger and the program under it.
//!
//! What the model can do through it, stated plainly: `evaluate` runs an
//! expression in the debuggee, and an expression can call a function of the
//! program or assign to its variables. That is code execution inside the
//! program, which the `Exec` capability and the sandbox bound the same way
//! they bound `shell`. gdb's own command line is never exposed: evaluate is
//! sent with the `watch` context, never `repl`, and gdb's `$_shell` function
//! is refused.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beast_kernel::{authorize, redact, AuthRequest, Capability, Decision};
use serde_json::{json, Value};

use crate::dap_client::{DapClient, DapError, Event};
use crate::guard::Guard;
use crate::sandbox::spawn_sandboxed;
use crate::{authorize_path, changed_files, dirty_files, isolated, ToolContext, ToolOutput};

/// The adapter command line. `-nx -nh` read no init files, so a `.gdbinit` in
/// the workspace cannot run commands.
const ADAPTER_ARGS: [&str; 4] = ["-nx", "-nh", "-q", "-i=dap"];
const ADAPTER_SHELL: &str = "exec gdb -nx -nh -q -i=dap";
/// Live sessions one run may hold.
const SESSIONS_PER_RUN: usize = 3;
/// The most characters one call returns.
const OUTPUT_CAP: usize = 6000;
/// The most characters of the program's own output one call returns.
const PROGRAM_OUTPUT_CAP: usize = 2000;
/// What is kept of the program's output between two calls.
const OUTPUT_KEPT: usize = 8000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const START_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ARGS: usize = 64;
const MAX_FRAMES: i64 = 30;
const MAX_CHILDREN: usize = 12;
const MAX_VARIABLES: usize = 40;

const INSTALL_HINT: &str =
    "gdb 14 or later with Python support is required (Debian and Ubuntu: apt-get install gdb)";

const ACTIONS: [&str; 11] = [
    "start",
    "set_breakpoint",
    "watch",
    "continue",
    "step_over",
    "step_into",
    "step_out",
    "stack",
    "locals",
    "evaluate",
    "stop",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Stopped,
    /// A resume that did not stop in time and could not be paused.
    Running,
    Exited(Option<i64>),
}

struct Session {
    client: DapClient,
    state: State,
    thread: i64,
    workspace: PathBuf,
    /// Lines with a breakpoint (and its condition), by source path.
    /// `setBreakpoints` replaces the whole list of one source, so the lists are
    /// kept here.
    lines: BTreeMap<String, BTreeMap<i64, Option<String>>>,
    /// Function breakpoints and their conditions, by name.
    functions: BTreeMap<String, Option<String>>,
    /// Watchpoint numbers and what each one watches, for the stop report.
    watches: BTreeMap<i64, String>,
    /// What the program wrote since the last call.
    output: String,
    guard: Guard,
    dirty: Option<HashMap<String, String>>,
}

type Shared = Arc<Mutex<Session>>;

static SESSIONS: Mutex<BTreeMap<(String, String), Shared>> = Mutex::new(BTreeMap::new());

fn table() -> std::sync::MutexGuard<'static, BTreeMap<(String, String), Shared>> {
    SESSIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// End every debug session of the BEAST session `session_id`: each debugger is
/// killed with the program under it. The run loop calls this when a run ends,
/// however it ends.
pub fn end_debug_sessions(session_id: &str) {
    let ended: Vec<Shared> = {
        let mut sessions = table();
        let keys: Vec<_> = sessions.keys().filter(|key| key.0 == session_id).cloned().collect();
        keys.iter().filter_map(|key| sessions.remove(key)).collect()
    };
    // Dropped outside the table lock: a drop waits for the debugger to die.
    drop(ended);
}

/// The number of live debug sessions of `session_id`.
#[must_use]
pub fn debug_session_count(session_id: &str) -> usize {
    table().keys().filter(|key| key.0 == session_id).count()
}

fn failure(message: impl Into<String>) -> ToolOutput {
    ToolOutput::error(message)
}

fn success(content: String, files_touched: Vec<String>) -> ToolOutput {
    ToolOutput {
        content: capped(&content, OUTPUT_CAP),
        is_error: false,
        exit_code: Some(0),
        files_touched,
    }
}

/// `text` cut to `limit` characters, with a note when it was cut.
fn capped(text: &str, limit: usize) -> String {
    let redacted = redact(text);
    if redacted.chars().count() <= limit {
        return redacted;
    }
    let kept: String = redacted.chars().take(limit).collect();
    format!("{kept}\n[output cut at {limit} characters]")
}

/// The last `limit` characters of `text`.
fn tail(text: &str, limit: usize) -> String {
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(limit)).collect()
}

fn text_arg<'a>(arguments: &'a Value, name: &str) -> Option<&'a str> {
    arguments.get(name).and_then(Value::as_str)
}

fn plain(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(char::is_control)
}

fn session_name(arguments: &Value) -> Result<String, ToolOutput> {
    let name = text_arg(arguments, "session").unwrap_or("main");
    if name.is_empty()
        || name.len() > 32
        || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(failure("debug: session must be 1 to 32 letters, digits, - or _"));
    }
    Ok(name.to_string())
}

fn timeout_arg(arguments: &Value) -> Duration {
    Duration::from_secs(
        arguments.get("timeout_secs").and_then(Value::as_u64).unwrap_or(20).clamp(1, 60),
    )
}

/// Entry point for `execute_inner`.
pub(crate) fn debug(context: &ToolContext, arguments: &Value) -> ToolOutput {
    let Some(action) = text_arg(arguments, "action") else {
        return failure("debug requires action");
    };
    if !ACTIONS.contains(&action) {
        return failure(format!("debug: unknown action {action}; one of {}", ACTIONS.join(", ")));
    }
    // Starting a debugger runs a program, and evaluate runs code in it: the
    // same capability as `shell`, checked on every action.
    if authorize(
        &context.policy,
        &AuthRequest {
            capability: Capability::Exec,
            path: Some(context.policy.workspace.clone()),
            detail: "debug".into(),
        },
    ) != Decision::Allow
    {
        return failure("Exec is not granted; debug runs the program under a debugger");
    }
    let name = match session_name(arguments) {
        Ok(name) => name,
        Err(refusal) => return refusal,
    };
    if action == "start" {
        return start(context, arguments, &name);
    }
    let found = table().get(&(context.session_id.clone(), name.clone())).cloned();
    let Some(shared) = found else {
        return failure(format!("debug: no session {name}; call debug with action start first"));
    };
    let mut session = shared.lock().unwrap_or_else(PoisonError::into_inner);
    let result = match action {
        "set_breakpoint" => set_breakpoint(&mut session, arguments),
        "watch" => watch(&mut session, arguments),
        "continue" => resume(&mut session, "continue", arguments),
        "step_over" => resume(&mut session, "next", arguments),
        "step_into" => resume(&mut session, "stepIn", arguments),
        "step_out" => resume(&mut session, "stepOut", arguments),
        "stack" => stack(&mut session, arguments),
        "locals" => locals(&mut session, arguments),
        "evaluate" => evaluate(&mut session, arguments),
        _ => {
            drop(session);
            return stop(context, &name, &shared);
        }
    };
    match result {
        Ok(text) => finish(&mut session, text, matches!(action, "stack" | "locals")),
        Err(problem) => failure(format!("debug {action}: {problem}")),
    }
}

/// Close out a call: put back protected files the program changed, and list
/// the files it changed. `quiet` calls only read the debuggee and skip that.
fn finish(session: &mut Session, text: String, quiet: bool) -> ToolOutput {
    if quiet {
        return success(text, vec![]);
    }
    let (content, undone) = with_guard_note(session, text);
    let now = dirty_files(&session.workspace);
    let files = changed_files(std::mem::replace(&mut session.dirty, now.clone()), now);
    let mut output = success(content, files);
    if undone {
        output.is_error = true;
        output.exit_code = Some(1);
    }
    output
}

fn with_guard_note(session: &Session, text: String) -> (String, bool) {
    let undone = session.guard.after();
    if undone.is_empty() {
        return (text, false);
    }
    (
        format!(
            "{text}\n[harness] the program changed files the policy protects (BEAST configuration needs WritePolicy, acceptance criteria need WriteEvalCriteria). The change was undone: {}",
            undone.join(", ")
        ),
        true,
    )
}

fn start(context: &ToolContext, arguments: &Value, name: &str) -> ToolOutput {
    let Some(program) = text_arg(arguments, "program") else {
        return failure("debug start requires program");
    };
    let workspace = &context.policy.workspace;
    let program = match authorize_path(context, Capability::ReadFile, Path::new(program), "debug") {
        Ok(path) => path,
        Err(refusal) => return refusal,
    };
    let cwd = match text_arg(arguments, "cwd") {
        Some(dir) => match authorize_path(context, Capability::ReadFile, Path::new(dir), "debug") {
            Ok(path) => path,
            Err(refusal) => return refusal,
        },
        None => workspace.clone(),
    };
    if !program.is_file() {
        return failure(format!("debug start: {} is not a file", program.display()));
    }
    if !cwd.is_dir() {
        return failure(format!("debug start: {} is not a directory", cwd.display()));
    }
    let mut magic = [0u8; 4];
    let elf = std::fs::File::open(&program)
        .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut magic))
        .is_ok()
        && &magic == b"\x7fELF";
    if !elf {
        return failure(format!(
            "debug start: {} is not a compiled (ELF) program; build it with debug info first",
            program.display()
        ));
    }
    // gdb builds `file <program>` and `cd <cwd>` as command text, so a line
    // break in either would run a second command.
    let (Some(program_text), Some(cwd_text)) = (program.to_str(), cwd.to_str()) else {
        return failure("debug start: paths must be UTF-8");
    };
    if !plain(program_text) || !plain(cwd_text) {
        return failure("debug start: a path may not contain control characters");
    }
    let mut program_args = Vec::new();
    for value in arguments.get("args").and_then(Value::as_array).into_iter().flatten() {
        match value.as_str() {
            Some(text) if !text.contains('\0') => program_args.push(text.to_string()),
            _ => return failure("debug start: args must be strings without NUL"),
        }
    }
    if program_args.len() > MAX_ARGS {
        return failure(format!("debug start: at most {MAX_ARGS} args"));
    }
    let key = (context.session_id.clone(), name.to_string());
    {
        let sessions = table();
        if sessions.contains_key(&key) {
            return failure(format!("debug: session {name} is already running; stop it first"));
        }
        if sessions.keys().filter(|held| held.0 == context.session_id).count() >= SESSIONS_PER_RUN {
            return failure(format!("debug: at most {SESSIONS_PER_RUN} sessions per run"));
        }
    }
    let child = match spawn_adapter(context) {
        Ok(child) => child,
        Err(reason) => return failure(reason),
    };
    let guard = Guard::before(&context.policy);
    let dirty = dirty_files(workspace);
    let mut client = match DapClient::from_child(child) {
        Ok(client) => client,
        Err(error) => return failure(format!("debug start: {error}")),
    };
    if let Err(error) = launch(&mut client, program_text, &program_args, cwd_text) {
        return failure(format!("debug start: {error}. {INSTALL_HINT}"));
    }
    let mut session = Session {
        client,
        state: State::Stopped,
        thread: 1,
        workspace: workspace.clone(),
        lines: BTreeMap::new(),
        functions: BTreeMap::new(),
        watches: BTreeMap::new(),
        output: String::new(),
        guard,
        dirty,
    };
    let outcome = match wait_for_stop(&mut session, START_TIMEOUT) {
        Ok(outcome) => outcome,
        Err(error) => return failure(format!("debug start: {error}")),
    };
    let mut text = format!(
        "session {name}: {} under gdb, stopped at the start of main. Set breakpoints, then continue.",
        relative(workspace, &program)
    );
    if let Outcome::Stopped { .. } = outcome {
        text.push('\n');
        text.push_str(&describe(&mut session, &outcome));
    } else {
        text = format!("session {name}: {}", describe(&mut session, &outcome));
    }
    if !matches!(session.state, State::Stopped) {
        text.push_str("\n(the session was closed)");
    }
    let output = finish(&mut session, text, false);
    if matches!(session.state, State::Stopped) {
        table().insert(key, Arc::new(Mutex::new(session)));
    }
    output
}

/// The adapter process, confined the way `shell` is.
fn spawn_adapter(context: &ToolContext) -> Result<Child, String> {
    let workspace = &context.policy.workspace;
    if context.filesystem_sandbox {
        // Files another session holds are read-only to the debuggee, as for
        // `shell`.
        let held: Vec<String> = context
            .claims
            .iter()
            .filter(|(_, holder)| **holder != context.session_id)
            .map(|(path, _)| path.clone())
            .collect();
        return spawn_sandboxed("bwrap", workspace, &held, ADAPTER_SHELL);
    }
    let network_denied = !context.policy.allows(&Capability::Network);
    let isolate = network_denied && context.policy.require_os_network_isolation;
    if isolate && !context.network_isolation && context.policy.fail_closed {
        return Err(
            "OS network isolation is unavailable; debug refused because the policy fails closed"
                .into(),
        );
    }
    let mut command =
        if isolate && context.network_isolation { isolated("gdb") } else { Command::new("gdb") };
    command
        .args(ADAPTER_ARGS)
        .current_dir(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("debug start: gdb was not found. {INSTALL_HINT}")
        } else {
            format!("debug start: could not start gdb: {error}")
        }
    })
}

/// `initialize`, `launch` and `configurationDone`. The launch asks gdb to stop
/// at the start of `main`, so breakpoints can be set before any of the
/// program's code has run.
///
/// gdb 15 runs the program as soon as `launch` arrives and answers it at the
/// stop; gdb 16 and later hold the launch until `configurationDone` and answer
/// it then. Sending `configurationDone` straight after `launch`, before
/// waiting for either response, works for both: this tool sets no breakpoints
/// before the program starts, so there is no configuration to wait for.
fn launch(
    client: &mut DapClient,
    program: &str,
    args: &[String],
    cwd: &str,
) -> Result<(), DapError> {
    client.request(
        "initialize",
        Some(json!({
            "clientID": "beast",
            "adapterID": "beast",
            "linesStartAt1": true,
            "columnsStartAt1": true,
            "pathFormat": "path",
        })),
        START_TIMEOUT,
    )?;
    let launched = client.send(
        "launch",
        Some(json!({
            "program": program,
            "args": args,
            "cwd": cwd,
            "stopOnEntry": false,
            "stopAtBeginningOfMainSubprogram": true,
        })),
    )?;
    let configured = client.send("configurationDone", None)?;
    client.await_response(configured, "configurationDone", START_TIMEOUT)?;
    client.await_response(launched, "launch", START_TIMEOUT)?;
    Ok(())
}

#[derive(Debug)]
enum Outcome {
    Stopped {
        reason: String,
        description: String,
        /// Numbers of the breakpoints and watchpoints that were hit.
        hit: Vec<i64>,
    },
    Exited(Option<i64>),
    /// No stop before the deadline. `paused` says whether the program was
    /// then stopped with a pause request.
    TimedOut {
        paused: bool,
    },
}

/// Wait for the program to stop or end. Output events on the way are kept.
fn wait_for_stop(session: &mut Session, timeout: Duration) -> Result<Outcome, DapError> {
    session.state = State::Running;
    let started = std::time::Instant::now();
    let mut exit_code = None;
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        match session.client.next_event(remaining) {
            Ok(event) => {
                if let Some(outcome) = on_event(session, &event, &mut exit_code) {
                    if matches!(outcome, Outcome::Exited(_)) {
                        settle_output(session);
                    }
                    return Ok(outcome);
                }
            }
            Err(DapError::Timeout(_)) => return Ok(pause(session)),
            Err(error) => return Err(error),
        }
    }
}

/// gdb reads the program's output on a thread of its own, so the last lines
/// can arrive after the event that says the program ended. Wait for them until
/// the stream has been quiet for a moment.
fn settle_output(session: &mut Session) {
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    let mut ignored = None;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        match session.client.next_event(left.min(Duration::from_millis(300))) {
            Ok(event) => {
                on_event(session, &event, &mut ignored);
            }
            Err(_) => return,
        }
    }
}

fn on_event(session: &mut Session, event: &Event, exit_code: &mut Option<i64>) -> Option<Outcome> {
    match event.name.as_str() {
        "output" => {
            if let Some(text) = event.body.get("output").and_then(Value::as_str) {
                if event.body.get("category").and_then(Value::as_str) != Some("telemetry") {
                    session.output.push_str(text);
                    session.output = tail(&session.output, OUTPUT_KEPT);
                }
            }
            None
        }
        "stopped" => {
            session.state = State::Stopped;
            if let Some(thread) = event.body.get("threadId").and_then(Value::as_i64) {
                session.thread = thread;
            }
            let field = |name: &str| {
                event.body.get(name).and_then(Value::as_str).unwrap_or_default().to_string()
            };
            let hit = event
                .body
                .get("hitBreakpointIds")
                .and_then(Value::as_array)
                .map(|ids| ids.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default();
            Some(Outcome::Stopped {
                reason: field("reason"),
                description: field("description"),
                hit,
            })
        }
        "exited" => {
            *exit_code = event.body.get("exitCode").and_then(Value::as_i64);
            None
        }
        "terminated" => {
            session.state = State::Exited(*exit_code);
            Some(Outcome::Exited(*exit_code))
        }
        _ => None,
    }
}

/// The program did not stop in time: ask for a stop, so the session stays
/// usable.
fn pause(session: &mut Session) -> Outcome {
    let asked = session.client.request(
        "pause",
        Some(json!({"threadId": session.thread})),
        Duration::from_secs(5),
    );
    if asked.is_ok() {
        // One deadline for the whole wait: a program that keeps printing
        // returns an event every few milliseconds, and a fresh timeout per event
        // would never run out.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut exit_code = None;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let Ok(event) = session.client.next_event(left) else { break };
            match on_event(session, &event, &mut exit_code) {
                Some(Outcome::Stopped { .. }) => return Outcome::TimedOut { paused: true },
                Some(outcome) => return outcome,
                None => {}
            }
        }
    }
    Outcome::TimedOut { paused: false }
}

/// What a stop looks like to the model: why, where, and what the program
/// printed on the way.
fn describe(session: &mut Session, outcome: &Outcome) -> String {
    let mut text = match outcome {
        Outcome::Stopped { reason, description, hit } => {
            let mut line =
                format!("stopped: {}", if reason.is_empty() { "unknown" } else { reason });
            if !description.is_empty() {
                line.push_str(&format!(" ({description})"));
            }
            for expression in hit.iter().filter_map(|id| session.watches.get(id)) {
                line.push_str(&format!(" [watchpoint on {expression}]"));
            }
            match top_frame(session) {
                Ok(frame) => format!("{line}\n{frame}"),
                Err(error) => format!("{line}\n[no frame: {error}]"),
            }
        }
        Outcome::Exited(Some(code)) => format!("the program exited with code {code}"),
        Outcome::Exited(None) => "the program ended".to_string(),
        Outcome::TimedOut { paused: true } => {
            let frame = top_frame(session).unwrap_or_default();
            format!("still running at the time limit; paused it\n{frame}")
        }
        Outcome::TimedOut { paused: false } => {
            "still running at the time limit and could not be paused; use stop".to_string()
        }
    };
    if matches!(outcome, Outcome::TimedOut { paused: false }) {
        session.state = State::Running;
    }
    let printed = std::mem::take(&mut session.output);
    if !printed.trim().is_empty() {
        text.push_str("\nprogram output:\n");
        text.push_str(&tail(printed.trim_end(), PROGRAM_OUTPUT_CAP));
    }
    text
}

fn relative(workspace: &Path, path: &Path) -> String {
    let base = workspace.canonicalize().unwrap_or_else(|_| workspace.to_path_buf());
    path.strip_prefix(&base)
        .or_else(|_| path.strip_prefix(workspace))
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn frame_line(workspace: &Path, index: usize, frame: &Value) -> String {
    let name = frame.get("name").and_then(Value::as_str).unwrap_or("?");
    let place = frame.get("source").and_then(|source| {
        let path = source
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| source.get("name").and_then(Value::as_str))?;
        let line = frame.get("line").and_then(Value::as_i64).unwrap_or(0);
        Some(format!("{}:{line}", relative(workspace, Path::new(path))))
    });
    format!("#{index} {name} at {}", place.unwrap_or_else(|| "(no source)".into()))
}

fn require_stopped(session: &Session) -> Result<(), String> {
    match session.state {
        State::Stopped => Ok(()),
        State::Running => Err("the program is running; use stop and start again".into()),
        State::Exited(code) => Err(format!(
            "the program has exited{}; use stop, then start again",
            code.map(|code| format!(" with code {code}")).unwrap_or_default()
        )),
    }
}

fn frames(session: &mut Session, start: i64, levels: i64) -> Result<Vec<Value>, String> {
    let body = session
        .client
        .request(
            "stackTrace",
            Some(json!({"threadId": session.thread, "startFrame": start, "levels": levels})),
            REQUEST_TIMEOUT,
        )
        .map_err(|error| error.to_string())?;
    Ok(body.get("stackFrames").and_then(Value::as_array).cloned().unwrap_or_default())
}

fn top_frame(session: &mut Session) -> Result<String, String> {
    let found = frames(session, 0, 1)?;
    let workspace = session.workspace.clone();
    found.first().map(|frame| frame_line(&workspace, 0, frame)).ok_or_else(|| "no frames".into())
}

fn frame_id(session: &mut Session, arguments: &Value) -> Result<i64, String> {
    let index = arguments.get("frame").and_then(Value::as_i64).unwrap_or(0).clamp(0, MAX_FRAMES);
    frames(session, index, 1)?
        .first()
        .and_then(|frame| frame.get("id").and_then(Value::as_i64))
        .ok_or_else(|| format!("there is no frame {index}"))
}

fn set_breakpoint(session: &mut Session, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    let workspace = session.workspace.clone();
    let line = arguments.get("line").and_then(Value::as_i64);
    // gdb evaluates the condition at every hit and stops only when it is true.
    let condition = match text_arg(arguments, "condition") {
        Some(_) => Some(checked_expression(arguments, "condition")?),
        None => None,
    };
    match (text_arg(arguments, "file"), line, text_arg(arguments, "function")) {
        (Some(file), Some(line), None) => {
            if !plain(file) || line < 1 {
                return Err("file must be plain text and line at least 1".into());
            }
            // A file in the workspace is named by its full path, which gdb
            // matches against the program's debug info.
            let source = match workspace.join(file).canonicalize() {
                Ok(full)
                    if full.starts_with(workspace.canonicalize().unwrap_or(workspace.clone())) =>
                {
                    full.to_string_lossy().into_owned()
                }
                _ => file.to_string(),
            };
            // The list is only kept when the debugger verified the new entry,
            // so a refused line or condition is not sent again with the next one.
            let mut lines = session.lines.get(&source).cloned().unwrap_or_default();
            lines.insert(line, condition.clone());
            let body = session
                .client
                .request(
                    "setBreakpoints",
                    Some(json!({
                        "source": {"path": source},
                        "breakpoints": lines
                            .iter()
                            .map(|(line, condition)| breakpoint_spec("line", json!(line), condition))
                            .collect::<Vec<_>>(),
                    })),
                    REQUEST_TIMEOUT,
                )
                .map_err(|error| error.to_string())?;
            let position = lines.keys().position(|held| *held == line).unwrap_or(0);
            let text = report_breakpoint(&body, position, &format!("{file}:{line}"), &condition)?;
            session.lines.insert(source, lines);
            Ok(text)
        }
        (None, None, Some(function)) => {
            if !plain(function) || function.len() > 200 {
                return Err("function must be plain text of at most 200 characters".into());
            }
            let mut functions = session.functions.clone();
            functions.insert(function.to_string(), condition.clone());
            let body = session
                .client
                .request(
                    "setFunctionBreakpoints",
                    Some(json!({
                        "breakpoints": functions
                            .iter()
                            .map(|(name, condition)| breakpoint_spec("name", json!(name), condition))
                            .collect::<Vec<_>>(),
                    })),
                    REQUEST_TIMEOUT,
                )
                .map_err(|error| error.to_string())?;
            let position = functions.keys().position(|held| held == function).unwrap_or(0);
            let text = report_breakpoint(&body, position, function, &condition)?;
            session.functions = functions;
            Ok(text)
        }
        _ => Err("give either file and line, or function".into()),
    }
}

/// One entry of a `setBreakpoints` or `setFunctionBreakpoints` list.
fn breakpoint_spec(key: &str, place: Value, condition: &Option<String>) -> Value {
    let mut spec = json!({ key: place });
    if let Some(condition) = condition {
        spec["condition"] = json!(condition);
    }
    spec
}

/// The expression in `arguments[name]`, checked the way `evaluate` checks one.
fn checked_expression(arguments: &Value, name: &str) -> Result<String, String> {
    let Some(expression) = text_arg(arguments, name) else {
        return Err(format!("{name} is required"));
    };
    if !plain(expression) || expression.len() > 2000 {
        return Err(format!("{name} must be plain text of at most 2000 characters"));
    }
    // gdb's `$_shell("...")` runs a host command, outside what `Exec` and the
    // shell checks were granted for.
    if expression.contains("$_shell") || expression.contains("$_gdb_") {
        return Err("that gdb convenience function is not allowed".into());
    }
    Ok(expression.to_string())
}

/// Set a watchpoint: the program stops when the value of an expression
/// changes (or is read, or either). gdb's DAP adapter has no data-breakpoint
/// request, so the tool sends gdb its own `watch`, `rwatch` or `awatch` command
/// with the checked expression as the only argument. The verb is fixed here;
/// no text of the model's reaches gdb's command line as a command.
fn watch(session: &mut Session, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    let expression = checked_expression(arguments, "expression")?;
    let (verb, kind) = match text_arg(arguments, "access").unwrap_or("write") {
        "write" => ("watch", "changes"),
        "read" => ("rwatch", "is read"),
        "access" => ("awatch", "is read or changes"),
        other => return Err(format!("access must be write, read or access, not {other}")),
    };
    let frame = frame_id(session, arguments)?;
    let body = session
        .client
        .request(
            "evaluate",
            Some(json!({"expression": format!("{verb} {expression}"), "frameId": frame, "context": "repl"})),
            REQUEST_TIMEOUT,
        )
        .map_err(|error| error.to_string())?;
    let said = body.get("result").and_then(Value::as_str).unwrap_or("").trim().to_string();
    // gdb answers "Hardware watchpoint 2: expr".
    let number = said
        .split_once("atchpoint ")
        .and_then(|(_, rest)| rest.split(':').next())
        .and_then(|number| number.trim().parse::<i64>().ok())
        .ok_or_else(|| format!("gdb did not set a watchpoint: {said}"))?;
    session.watches.insert(number, expression.clone());
    Ok(format!("watchpoint {number} set: stops when {expression} {kind} ({said})"))
}

fn report_breakpoint(
    body: &Value,
    position: usize,
    asked: &str,
    condition: &Option<String>,
) -> Result<String, String> {
    let entry = body
        .get("breakpoints")
        .and_then(Value::as_array)
        .and_then(|list| list.get(position))
        .ok_or("the debugger did not report the breakpoint")?;
    let id = entry.get("id").and_then(Value::as_i64).map(|id| format!(" {id}")).unwrap_or_default();
    if entry.get("verified").and_then(Value::as_bool) == Some(true) {
        let at = entry
            .get("line")
            .and_then(Value::as_i64)
            .map(|line| format!(" (resolved to line {line})"))
            .unwrap_or_default();
        let when = condition.as_ref().map(|text| format!(" if {text}")).unwrap_or_default();
        Ok(format!("breakpoint{id} set at {asked}{at}{when}"))
    } else {
        let why = entry.get("message").and_then(Value::as_str).unwrap_or("no reason given");
        Err(format!("breakpoint at {asked} is not verified: {why}"))
    }
}

fn resume(session: &mut Session, command: &str, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    // Anything still queued is from before this resume.
    let stale = session.client.take_events();
    let mut ignored = None;
    for event in &stale {
        on_event(session, event, &mut ignored);
    }
    session.state = State::Running;
    let sent =
        session.client.request(command, Some(json!({"threadId": session.thread})), REQUEST_TIMEOUT);
    if let Err(error) = sent {
        session.state = State::Stopped;
        return Err(error.to_string());
    }
    let outcome =
        wait_for_stop(session, timeout_arg(arguments)).map_err(|error| error.to_string())?;
    Ok(describe(session, &outcome))
}

fn stack(session: &mut Session, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    let limit =
        arguments.get("max_frames").and_then(Value::as_i64).unwrap_or(10).clamp(1, MAX_FRAMES);
    let found = frames(session, 0, limit)?;
    let workspace = session.workspace.clone();
    let mut lines: Vec<String> = found
        .iter()
        .enumerate()
        .map(|(index, frame)| frame_line(&workspace, index, frame))
        .collect();
    if lines.is_empty() {
        return Ok("no frames".into());
    }
    if i64::try_from(lines.len()).is_ok_and(|count| count >= limit) {
        lines.push(format!("[showing the first {limit} frames]"));
    }
    Ok(lines.join("\n"))
}

fn locals(session: &mut Session, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    let frame = frame_id(session, arguments)?;
    let scopes = session
        .client
        .request("scopes", Some(json!({"frameId": frame})), REQUEST_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let mut sections = Vec::new();
    for scope in scopes.get("scopes").and_then(Value::as_array).into_iter().flatten() {
        let name = scope.get("name").and_then(Value::as_str).unwrap_or("scope");
        // Registers are a long list that does not help find a bug.
        if scope.get("expensive").and_then(Value::as_bool) == Some(true)
            || name.eq_ignore_ascii_case("registers")
        {
            continue;
        }
        let Some(reference) = scope.get("variablesReference").and_then(Value::as_i64) else {
            continue;
        };
        let mut lines = Vec::new();
        variable_lines(session, reference, "", 1, &mut lines)?;
        sections.push(if lines.is_empty() {
            format!("{}: none", name.to_lowercase())
        } else {
            format!("{}:\n{}", name.to_lowercase(), lines.join("\n"))
        });
    }
    if sections.is_empty() {
        return Ok("no variables in this frame".into());
    }
    Ok(sections.join("\n"))
}

/// One `name=value` line per variable under `reference`; a structured value
/// is followed by its members, one level deep.
fn variable_lines(
    session: &mut Session,
    reference: i64,
    prefix: &str,
    depth: u8,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let body = session
        .client
        .request("variables", Some(json!({"variablesReference": reference})), REQUEST_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let all = body.get("variables").and_then(Value::as_array).cloned().unwrap_or_default();
    let limit = if depth == 0 { MAX_CHILDREN } else { MAX_VARIABLES };
    for variable in all.iter().take(limit) {
        let name = variable.get("name").and_then(Value::as_str).unwrap_or("?");
        let value = variable.get("value").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("  {prefix}{name}={value}"));
        let child = variable.get("variablesReference").and_then(Value::as_i64).unwrap_or(0);
        if child > 0 && depth > 0 {
            variable_lines(session, child, &format!("{prefix}{name}."), depth - 1, lines)?;
        }
    }
    if all.len() > limit {
        lines.push(format!("  {prefix}[{} more not shown]", all.len() - limit));
    }
    Ok(())
}

fn evaluate(session: &mut Session, arguments: &Value) -> Result<String, String> {
    require_stopped(session)?;
    let expression = checked_expression(arguments, "expression")?;
    let expression = expression.as_str();
    let frame = frame_id(session, arguments)?;
    let body = session
        .client
        .request(
            "evaluate",
            // `watch`, never `repl`: `repl` is gdb's command line. The only
            // `repl` use is `watch` above, with a command word fixed in code.
            Some(json!({"expression": expression, "frameId": frame, "context": "watch"})),
            REQUEST_TIMEOUT,
        )
        .map_err(|error| error.to_string())?;
    let result = body.get("result").and_then(Value::as_str).unwrap_or("");
    let kind = body
        .get("type")
        .and_then(Value::as_str)
        .map(|kind| format!(" ({kind})"))
        .unwrap_or_default();
    // The expression may have made the program print.
    let printed = {
        let events = session.client.take_events();
        let mut ignored = None;
        for event in &events {
            on_event(session, event, &mut ignored);
        }
        std::mem::take(&mut session.output)
    };
    let mut text = format!("{expression} = {result}{kind}");
    if !printed.trim().is_empty() {
        text.push_str("\nprogram output:\n");
        text.push_str(&tail(printed.trim_end(), PROGRAM_OUTPUT_CAP));
    }
    Ok(text)
}

fn stop(context: &ToolContext, name: &str, shared: &Shared) -> ToolOutput {
    let removed = table().remove(&(context.session_id.clone(), name.to_string()));
    let mut session = shared.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = session.client.request(
        "disconnect",
        Some(json!({"terminateDebuggee": true})),
        Duration::from_secs(5),
    );
    let events = session.client.take_events();
    let mut ignored = None;
    for event in &events {
        on_event(&mut session, event, &mut ignored);
    }
    let printed = std::mem::take(&mut session.output);
    let mut text = format!("session {name} stopped; the program was terminated");
    if !printed.trim().is_empty() {
        text.push_str("\nprogram output:\n");
        text.push_str(&tail(printed.trim_end(), PROGRAM_OUTPUT_CAP));
    }
    let output = finish(&mut session, text, false);
    // The debugger and the program are killed when the last owner lets go.
    drop(session);
    drop(removed);
    output
}

#[cfg(test)]
mod tests {
    use super::{debug_session_count, end_debug_sessions, pause, Outcome, Session, State};
    use crate::{execute_tool, network_isolation_available, ShellLimits, ToolContext};
    use beast_kernel::{Capability, Policy};
    use serde_json::json;
    use std::collections::HashMap;
    use std::path::Path;

    const PROGRAM: &str = "#include <stdio.h>\n\
static int compute(int a) {\n\
    int result = a * 2;\n\
    result += 2;\n\
    return result;\n\
}\n\
int main(void) {\n\
    int x = 42;\n\
    int y = compute(x);\n\
    printf(\"answer %d\\n\", y);\n\
    return 0;\n\
}\n";

    /// A program that keeps printing must not keep `pause` waiting: the adapter
    /// answers the pause request and then sends an output event every 50 ms and
    /// never a stop.
    #[cfg(unix)]
    #[test]
    fn pause_gives_up_at_one_deadline_while_the_program_keeps_printing() {
        use crate::dap_client::{encode_message, DapClient};
        use std::process::{Command, Stdio};
        let octal =
            |wire: Vec<u8>| -> String { wire.iter().map(|byte| format!("\\{byte:03o}")).collect() };
        let response =
            octal(encode_message(&json!({"type": "response", "request_seq": 1, "success": true})));
        let event = octal(encode_message(
            &json!({"type": "event", "event": "output", "body": {"output": "x"}}),
        ));
        let script =
            format!("printf '{response}'; while true; do printf '{event}'; sleep 0.05; done");
        let child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut session = Session {
            client: DapClient::from_child(child).unwrap(),
            state: State::Running,
            thread: 1,
            workspace: dir.path().to_path_buf(),
            lines: std::collections::BTreeMap::new(),
            functions: std::collections::BTreeMap::new(),
            watches: std::collections::BTreeMap::new(),
            output: String::new(),
            guard: crate::guard::Guard::before(&Policy::workspace_default(
                dir.path().to_path_buf(),
            )),
            dirty: None,
        };
        let started = std::time::Instant::now();
        let outcome = pause(&mut session);
        assert!(matches!(outcome, Outcome::TimedOut { paused: false }), "{outcome:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(9), "{:?}", started.elapsed());
        assert!(session.output.contains('x'), "the output was kept while waiting");
    }

    fn context(root: &Path, id: &str, sandbox: bool) -> ToolContext {
        ToolContext {
            policy: Policy::workspace_default(root.to_path_buf()),
            session_id: id.into(),
            claims: HashMap::new(),
            network_isolation: network_isolation_available(),
            filesystem_sandbox: sandbox,
            sandbox: Default::default(),
            shell_limits: ShellLimits::default(),
            stop: None,
        }
    }

    /// Compile `PROGRAM` with debug info into `root`. A machine without gdb or
    /// gcc fails here, loudly: the test does not pass by skipping.
    fn build(root: &Path) {
        let gdb = std::process::Command::new("gdb").arg("--version").output();
        assert!(
            gdb.is_ok_and(|out| out.status.success()),
            "gdb is not installed; install it (apt-get install gdb) to run the debug tests"
        );
        std::fs::write(root.join("prog.c"), PROGRAM).unwrap();
        let built = std::process::Command::new("gcc")
            .args(["-g", "-O0", "-o", "prog", "prog.c"])
            .current_dir(root)
            .output();
        let built = built.unwrap_or_else(|error| {
            panic!("gcc is not installed ({error}); install it (apt-get install gcc)")
        });
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    }

    fn call(context: &ToolContext, arguments: serde_json::Value) -> crate::ToolOutput {
        execute_tool(context, "debug", &arguments)
    }

    fn ok(context: &ToolContext, arguments: serde_json::Value) -> String {
        let out = call(context, arguments.clone());
        assert!(!out.is_error, "{arguments}: {}", out.content);
        out.content
    }

    /// The whole session of the model: break, continue, read, step, finish.
    fn drive_the_program(context: &ToolContext) {
        let started = ok(context, json!({"action": "start", "program": "prog"}));
        assert!(started.contains("stopped at the start of main"), "{started}");
        assert!(started.contains("#0 main at prog.c:8"), "{started}");

        let set = ok(context, json!({"action": "set_breakpoint", "file": "prog.c", "line": 4}));
        assert!(set.contains("prog.c:4"), "{set}");

        let hit = ok(context, json!({"action": "continue"}));
        assert!(hit.contains("stopped: breakpoint"), "{hit}");
        assert!(hit.contains("#0 compute at prog.c:4"), "{hit}");

        let stack = ok(context, json!({"action": "stack"}));
        assert!(stack.contains("#0 compute at prog.c:4"), "{stack}");
        assert!(stack.contains("#1 main at prog.c:9"), "{stack}");

        let inner = ok(context, json!({"action": "locals"}));
        assert!(inner.contains("a=42"), "{inner}");
        assert!(inner.contains("result=84"), "{inner}");
        let outer = ok(context, json!({"action": "locals", "frame": 1}));
        assert!(outer.contains("x=42"), "{outer}");

        let evaluated = ok(context, json!({"action": "evaluate", "expression": "a + result"}));
        assert!(evaluated.contains("a + result = 126"), "{evaluated}");

        let stepped = ok(context, json!({"action": "step_over"}));
        assert!(stepped.contains("#0 compute at prog.c:5"), "{stepped}");
        let after = ok(context, json!({"action": "locals"}));
        assert!(after.contains("result=86"), "{after}");

        let finished = ok(context, json!({"action": "continue"}));
        assert!(finished.contains("the program exited with code 0"), "{finished}");
        assert!(finished.contains("answer 86"), "{finished}");
        let refused = call(context, json!({"action": "stack"}));
        assert!(refused.is_error && refused.content.contains("exited"), "{}", refused.content);

        let stopped = ok(context, json!({"action": "stop"}));
        assert!(stopped.contains("stopped"), "{stopped}");
        assert_eq!(debug_session_count(&context.session_id), 0);
    }

    #[test]
    fn a_session_breaks_reads_values_steps_and_finishes() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        drive_the_program(&context(root.path(), "tools-plain", false));
    }

    // The sandbox needs bubblewrap, which only exists on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_same_session_works_inside_the_filesystem_sandbox() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        drive_the_program(&context(root.path(), "tools-sandboxed", true));
    }

    #[test]
    fn a_function_breakpoint_stops_in_that_function() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        let context = context(root.path(), "tools-function", false);
        ok(&context, json!({"action": "start", "program": "prog"}));
        let set = ok(&context, json!({"action": "set_breakpoint", "function": "compute"}));
        assert!(set.contains("compute"), "{set}");
        let hit = ok(&context, json!({"action": "continue"}));
        assert!(hit.contains("compute at prog.c:"), "{hit}");
        let into = ok(&context, json!({"action": "step_out"}));
        assert!(into.contains("#0 main at prog.c:"), "{into}");
        end_debug_sessions("tools-function");
        assert_eq!(debug_session_count("tools-function"), 0);
    }

    const LOOP: &str = "#include <stdio.h>\n\
int main(void) {\n\
    int total = 0;\n\
    for (int i = 0; i < 5; i++) {\n\
        total += i;\n\
    }\n\
    printf(\"total %d\\n\", total);\n\
    return 0;\n\
}\n";

    fn build_loop(root: &Path) {
        build(root);
        std::fs::write(root.join("loop.c"), LOOP).unwrap();
        let built = std::process::Command::new("gcc")
            .args(["-g", "-O0", "-o", "loop", "loop.c"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    }

    #[test]
    fn a_conditional_breakpoint_stops_only_when_its_condition_is_true() {
        let root = tempfile::tempdir().unwrap();
        build_loop(root.path());
        let context = context(root.path(), "tools-condition", false);
        ok(&context, json!({"action": "start", "program": "loop"}));
        let set = ok(
            &context,
            json!({"action": "set_breakpoint", "file": "loop.c", "line": 5, "condition": "i == 3"}),
        );
        assert!(set.contains("loop.c:5") && set.contains("if i == 3"), "{set}");
        let hit = ok(&context, json!({"action": "continue"}));
        assert!(hit.contains("#0 main at loop.c:5"), "{hit}");
        // Iterations 0, 1 and 2 did not stop: total is 0 + 1 + 2.
        let locals = ok(&context, json!({"action": "locals"}));
        assert!(locals.contains("i=3") && locals.contains("total=3"), "{locals}");
        // A condition that never holds lets the program run to its end.
        ok(
            &context,
            json!({"action": "set_breakpoint", "file": "loop.c", "line": 5, "condition": "i == 99"}),
        );
        let end = ok(&context, json!({"action": "continue"}));
        assert!(
            end.contains("the program exited with code 0") && end.contains("total 10"),
            "{end}"
        );
        end_debug_sessions("tools-condition");
    }

    #[test]
    fn a_bad_condition_is_refused_and_not_kept() {
        let root = tempfile::tempdir().unwrap();
        build_loop(root.path());
        let context = context(root.path(), "tools-badcond", false);
        ok(&context, json!({"action": "start", "program": "loop"}));
        let bad = call(
            &context,
            json!({"action": "set_breakpoint", "file": "loop.c", "line": 5, "condition": "nosuch ==="}),
        );
        assert!(bad.is_error, "{}", bad.content);
        let shell = call(
            &context,
            json!({"action": "set_breakpoint", "file": "loop.c", "line": 5, "condition": "$_shell(\"true\")"}),
        );
        assert!(shell.is_error && shell.content.contains("not allowed"), "{}", shell.content);
        // The refused condition was not kept: a good breakpoint works after it.
        ok(&context, json!({"action": "set_breakpoint", "file": "loop.c", "line": 7}));
        let hit = ok(&context, json!({"action": "continue"}));
        assert!(hit.contains("loop.c:7"), "{hit}");
        end_debug_sessions("tools-badcond");
    }

    #[test]
    fn a_watchpoint_stops_where_the_value_changes() {
        let root = tempfile::tempdir().unwrap();
        build_loop(root.path());
        let context = context(root.path(), "tools-watch", false);
        ok(&context, json!({"action": "start", "program": "loop"}));
        // Past `total = 0`, so the stack's old contents cannot make a stop.
        ok(&context, json!({"action": "set_breakpoint", "file": "loop.c", "line": 4}));
        let at = ok(&context, json!({"action": "continue"}));
        assert!(at.contains("loop.c:4"), "{at}");
        let set = ok(&context, json!({"action": "watch", "expression": "total"}));
        assert!(set.contains("watchpoint") && set.contains("total"), "{set}");
        // Adding 0 changes nothing, so the first stop is the iteration that adds 1.
        let first = ok(&context, json!({"action": "continue"}));
        assert!(first.contains("stopped: data breakpoint"), "{first}");
        assert!(first.contains("[watchpoint on total]"), "{first}");
        let value = ok(&context, json!({"action": "evaluate", "expression": "total"}));
        assert!(value.contains("total = 1"), "{value}");
        let second = ok(&context, json!({"action": "continue"}));
        assert!(second.contains("[watchpoint on total]"), "{second}");
        let value = ok(&context, json!({"action": "evaluate", "expression": "total"}));
        assert!(value.contains("total = 3"), "{value}");
        let bad = call(&context, json!({"action": "watch", "expression": "total", "access": "x"}));
        assert!(bad.is_error && bad.content.contains("access must be"), "{}", bad.content);
        let shell = call(&context, json!({"action": "watch", "expression": "$_shell(\"true\")"}));
        assert!(shell.is_error && shell.content.contains("not allowed"), "{}", shell.content);
        let nosuch = call(&context, json!({"action": "watch", "expression": "nosuch_variable"}));
        assert!(nosuch.is_error, "{}", nosuch.content);
        end_debug_sessions("tools-watch");
    }

    /// A Rust debug build: `rustc -g` is what a `cargo build` without
    /// `--release` does. Skipped, with the reason printed, where there is no
    /// `rustc`.
    #[test]
    fn a_rust_debug_build_stops_at_a_line_and_shows_its_locals() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        std::fs::write(
            root.path().join("rprog.rs"),
            "#[inline(never)]\n\
fn compute(a: i32) -> i32 {\n\
    let mut result = a * 2;\n\
    result += 2;\n\
    result\n\
}\n\
fn main() {\n\
    let x = std::hint::black_box(42);\n\
    let y = compute(x);\n\
    println!(\"answer {y}\");\n\
}\n",
        )
        .unwrap();
        let built = std::process::Command::new("rustc")
            .args(["-g", "-C", "opt-level=0", "-o", "rprog", "rprog.rs"])
            .current_dir(root.path())
            .output();
        let Ok(built) = built else {
            println!("skipped: rustc is not on PATH");
            return;
        };
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let context = context(root.path(), "tools-rust", false);
        let started = ok(&context, json!({"action": "start", "program": "rprog"}));
        assert!(started.contains("stopped"), "{started}");
        ok(&context, json!({"action": "set_breakpoint", "file": "rprog.rs", "line": 4}));
        let hit = ok(&context, json!({"action": "continue"}));
        assert!(hit.contains("compute at rprog.rs:4"), "{hit}");
        let locals = ok(&context, json!({"action": "locals"}));
        assert!(locals.contains("a=42") && locals.contains("result=84"), "{locals}");
        // A conditional breakpoint and a watchpoint work on Rust values too.
        let watched = ok(&context, json!({"action": "watch", "expression": "result"}));
        assert!(watched.contains("watchpoint"), "{watched}");
        let changed = ok(&context, json!({"action": "continue"}));
        assert!(changed.contains("[watchpoint on result]"), "{changed}");
        let value = ok(&context, json!({"action": "evaluate", "expression": "result"}));
        assert!(value.contains("result = 86"), "{value}");
        end_debug_sessions("tools-rust");
    }

    #[test]
    fn a_run_without_exec_gets_a_refusal_and_no_process() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("prog"), "not run").unwrap();
        let mut context = context(root.path(), "tools-no-exec", false);
        context.policy.allow.retain(|capability| *capability != Capability::Exec);
        let out = call(&context, json!({"action": "start", "program": "prog"}));
        assert!(out.is_error);
        assert!(out.content.contains("Exec is not granted"), "{}", out.content);
        assert_eq!(debug_session_count("tools-no-exec"), 0);
        // Denied outright is refused the same way.
        let mut denied = context.clone();
        denied.policy.allow.push(Capability::Exec);
        denied.policy.deny.push(Capability::Exec);
        let out = call(&denied, json!({"action": "start", "program": "prog"}));
        assert!(out.is_error && out.content.contains("Exec is not granted"), "{}", out.content);
    }

    #[test]
    fn bad_calls_are_refused_before_a_debugger_starts() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("prog"), "\x7fELFx").unwrap();
        std::fs::write(root.path().join("line\nbreak"), "\x7fELFx").unwrap();
        let context = context(root.path(), "tools-bad", false);
        let reason = |arguments: serde_json::Value| {
            let out = call(&context, arguments);
            assert!(out.is_error, "{}", out.content);
            out.content
        };
        assert!(reason(json!({"action": "fly"})).contains("unknown action"));
        assert!(reason(json!({"action": "stack"})).contains("no session main"));
        assert!(reason(json!({"action": "start"})).contains("requires program"));
        assert!(reason(json!({"action": "start", "program": "../escape"})).contains("escapes"));
        assert!(reason(json!({"action": "start", "program": "missing"})).contains("is not a file"));
        assert!(reason(json!({"action": "start", "program": "line\nbreak"}))
            .contains("control characters"));
        assert!(reason(json!({"action": "start", "program": "prog", "cwd": "prog"}))
            .contains("not a directory"));
        assert!(reason(json!({"action": "start", "program": "prog", "session": "a b"}))
            .contains("session must be"));
        assert!(reason(json!({"action": "start", "program": "prog", "args": [1]}))
            .contains("args must be strings"));
        assert_eq!(debug_session_count("tools-bad"), 0);
    }

    #[test]
    fn evaluate_refuses_gdbs_shell_function_and_never_uses_the_command_line() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        let context = context(root.path(), "tools-eval", false);
        ok(&context, json!({"action": "start", "program": "prog"}));
        let marker = root.path().join("marker");
        let shell = call(
            &context,
            json!({"action": "evaluate", "expression": format!("$_shell(\"touch {}\")", marker.display())}),
        );
        assert!(shell.is_error && shell.content.contains("not allowed"), "{}", shell.content);
        // A gdb command given as an expression is an expression error, not a
        // command: nothing runs.
        let command = call(
            &context,
            json!({"action": "evaluate", "expression": format!("shell touch {}", marker.display())}),
        );
        assert!(command.is_error, "{}", command.content);
        assert!(!marker.exists());
        end_debug_sessions("tools-eval");
    }

    #[test]
    fn a_program_that_does_not_stop_is_paused_at_the_time_limit() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        std::fs::write(
            root.path().join("spin.c"),
            "int main(void) {\n    volatile int n = 0;\n    while (1) {\n        n++;\n    }\n}\n",
        )
        .unwrap();
        let built = std::process::Command::new("gcc")
            .args(["-g", "-O0", "-o", "spin", "spin.c"])
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(built.status.success());
        let context = context(root.path(), "tools-spin", false);
        ok(&context, json!({"action": "start", "program": "spin"}));
        let started = std::time::Instant::now();
        let paused = ok(&context, json!({"action": "continue", "timeout_secs": 1}));
        assert!(paused.contains("still running at the time limit; paused it"), "{paused}");
        assert!(paused.contains("spin.c:"), "{paused}");
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
        // The session is still usable after the pause.
        let locals = ok(&context, json!({"action": "locals"}));
        assert!(locals.contains("n="), "{locals}");
        end_debug_sessions("tools-spin");
    }

    #[test]
    fn a_file_that_is_not_a_compiled_program_is_refused_at_once() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("script.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let context = context(root.path(), "tools-script", false);
        let out = call(&context, json!({"action": "start", "program": "script.sh"}));
        assert!(out.is_error && out.content.contains("not a compiled (ELF)"), "{}", out.content);
    }

    #[test]
    fn ending_a_run_kills_its_debuggers() {
        let root = tempfile::tempdir().unwrap();
        build(root.path());
        let context = context(root.path(), "tools-end", false);
        ok(&context, json!({"action": "start", "program": "prog"}));
        assert_eq!(debug_session_count("tools-end"), 1);
        let twice = call(&context, json!({"action": "start", "program": "prog"}));
        assert!(twice.is_error && twice.content.contains("already running"), "{}", twice.content);
        end_debug_sessions("tools-end");
        assert_eq!(debug_session_count("tools-end"), 0);
    }
}
