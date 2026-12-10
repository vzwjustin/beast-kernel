//! The `pty` tool: run a program on a pseudo-terminal across tool calls.
//!
//! A session is a shell command started on a pty (`portable-pty`), so a
//! program that wants a terminal (a REPL, an installer that prompts, a tool
//! that checks `isatty`) gets one. The model starts a session, sends input,
//! reads output with a deadline and a byte cap, lists sessions, and stops them.
//!
//! For policy it is `exec`, held to the rules of the `shell` tool:
//!
//! - `Exec` is checked on every action, and the command text goes through the
//!   same refusal list (`sudo`, `rm -rf /`, ...).
//! - The command runs in the workspace, with the network cut off as `shell`
//!   does it (a network namespace, or Seatbelt) and, when the context asks for
//!   it, inside the bubblewrap filesystem sandbox. A call is refused when the
//!   isolation is required and not available.
//! - The per-process limits (`shell_cpu_seconds`, `shell_memory_mb`,
//!   `shell_file_mb`) are applied with the same `ulimit` prefix.
//! - Files the policy protects are copied before the session starts and put
//!   back after each call if the program changed them.
//! - The environment is not inherited: the program gets `PATH`, `HOME` (the
//!   workspace), `TERM`, and `LANG`, and nothing else. The `shell` tool passes
//!   the whole environment through outside the sandbox; this tool is stricter.
//!
//! Sessions live in a process-wide table keyed by the BEAST session id and a
//! name. [`end_pty_sessions`] kills every one of a run, and the run loop calls
//! it when the run ends however it ends. A set stop request ends the sessions
//! of the run and cuts a read short.
//!
//! What it does not do: reap a program that left its process group (a daemon
//! that called `setsid` outlives the kill, as under `shell`), and bound the
//! total CPU of a process tree (a limit is per process). Windows is not tested.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beast_kernel::{authorize, redact, AuthRequest, Capability, Decision};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::Value;

use crate::guard::Guard;
use crate::sandbox::sandbox_invocation;
use crate::shell_policy::shell_refused;
use crate::{
    changed_files, dirty_files, isolated_shell, kill_tree, ShellLimits, ToolContext, ToolOutput,
};

/// Live sessions one run may hold, exited ones included until stopped.
const SESSIONS_PER_RUN: usize = 3;
/// What the reader thread buffers before it stops reading and the program
/// blocks on a full terminal.
const BUFFER_CAP: usize = 256 * 1024;
const DEFAULT_READ_BYTES: u64 = 8 * 1024;
const MAX_READ_BYTES: u64 = 64 * 1024;
const DEFAULT_READ_SECS: u64 = 5;
const MAX_READ_SECS: u64 = 60;
const MAX_INPUT_BYTES: usize = 4096;
const MAX_UNTIL_BYTES: usize = 200;
/// Output that arrives in a burst is collected for this long after the last
/// byte before the call returns, when it is not waiting for a marker.
const SETTLE: Duration = Duration::from_millis(80);
/// After the program exits, its last output is waited for this long.
const EXIT_GRACE: Duration = Duration::from_millis(250);
const POLL: Duration = Duration::from_millis(20);
const ROWS: u16 = 24;
const COLS: u16 = 100;

const ACTIONS: [&str; 5] = ["start", "send", "read", "list", "stop"];

/// Output the reader thread has taken from the terminal and the model has not
/// read yet.
struct Pipe {
    data: Vec<u8>,
    /// The terminal reached end of file: every holder of the slave side closed it.
    eof: bool,
    /// The session is gone; the reader thread returns.
    closed: bool,
}

struct Shared {
    pipe: Mutex<Pipe>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Pipe> {
        self.pipe.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Debug)]
struct Exit {
    code: i32,
    signal: Option<String>,
}

struct Session {
    command: String,
    child: Box<dyn Child + Send + Sync>,
    writer: Box<dyn Write + Send>,
    /// Held so the terminal stays open; dropping it hangs the program up.
    _master: Box<dyn MasterPty + Send>,
    shared: Arc<Shared>,
    pid: Option<u32>,
    exit: Option<Exit>,
    /// Set once the child has been waited for, so its pid is not signalled again.
    gone: Arc<AtomicBool>,
    started: Instant,
    workspace: PathBuf,
    guard: Guard,
    dirty: Option<HashMap<String, String>>,
    limits: ShellLimits,
}

impl Session {
    /// Kill the program's process group, reap it, and let the reader thread go.
    fn close(&mut self) {
        if !self.gone.swap(true, Ordering::SeqCst) {
            if let Some(pid) = self.pid {
                kill_tree(pid);
            }
            let _ = self.child.kill();
            if let Ok(status) = self.child.wait() {
                self.exit.get_or_insert_with(|| exit_of(&status));
            }
        }
        let mut pipe = self.shared.lock();
        pipe.closed = true;
        self.shared.changed.notify_all();
    }

    /// Record the exit status if the program has ended.
    fn observe_exit(&mut self) {
        if self.exit.is_some() {
            return;
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            self.gone.store(true, Ordering::SeqCst);
            self.exit = Some(exit_of(&status));
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

struct Entry {
    session: Arc<Mutex<Session>>,
    pid: Option<u32>,
    gone: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

static SESSIONS: Mutex<BTreeMap<(String, String), Entry>> = Mutex::new(BTreeMap::new());

fn table() -> MutexGuard<'static, BTreeMap<(String, String), Entry>> {
    SESSIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// End every pty session of the BEAST session `session_id`: each program's
/// process group is killed. The run loop calls this when a run ends, however
/// it ends, and a set stop request calls it too. A call still waiting on one of
/// them returns at its next poll.
pub fn end_pty_sessions(session_id: &str) {
    let ended: Vec<Entry> = {
        let mut sessions = table();
        let keys: Vec<_> = sessions.keys().filter(|key| key.0 == session_id).cloned().collect();
        keys.iter().filter_map(|key| sessions.remove(key)).collect()
    };
    for entry in &ended {
        // Killed here, without the session lock a call in flight may hold.
        if !entry.gone.load(Ordering::SeqCst) {
            if let Some(pid) = entry.pid {
                kill_tree(pid);
            }
        }
        entry.shared.lock().closed = true;
        entry.shared.changed.notify_all();
    }
    // Dropped outside the table lock: the last drop of a session waits for it.
    drop(ended);
}

/// The number of live pty sessions of `session_id`, exited ones included.
#[must_use]
pub fn pty_session_count(session_id: &str) -> usize {
    table().keys().filter(|key| key.0 == session_id).count()
}

fn failure(message: impl Into<String>) -> ToolOutput {
    ToolOutput::error(message)
}

fn text_arg<'a>(arguments: &'a Value, name: &str) -> Option<&'a str> {
    arguments.get(name).and_then(Value::as_str)
}

fn session_name(arguments: &Value) -> Result<String, ToolOutput> {
    let name = text_arg(arguments, "session").unwrap_or("main");
    if name.is_empty()
        || name.len() > 32
        || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(failure("pty: session must be 1 to 32 letters, digits, - or _"));
    }
    Ok(name.to_string())
}

/// What one call reads: how long to wait, how much to return, and an optional
/// text to wait for.
struct ReadSpec {
    timeout: Duration,
    max_bytes: usize,
    until: Option<String>,
}

fn read_spec(arguments: &Value, default_secs: u64) -> Result<ReadSpec, ToolOutput> {
    let number = |name: &str, default: u64, least: u64, most: u64| {
        arguments.get(name).and_then(Value::as_u64).unwrap_or(default).clamp(least, most)
    };
    let until = match text_arg(arguments, "until") {
        Some(text) if text.is_empty() || text.len() > MAX_UNTIL_BYTES => {
            return Err(failure(format!("pty: until must be 1 to {MAX_UNTIL_BYTES} bytes")));
        }
        Some(text) => Some(text.to_string()),
        None => None,
    };
    Ok(ReadSpec {
        timeout: Duration::from_secs(number("timeout_secs", default_secs, 0, MAX_READ_SECS)),
        max_bytes: usize::try_from(number("max_bytes", DEFAULT_READ_BYTES, 1, MAX_READ_BYTES))
            .unwrap_or(usize::MAX),
        until,
    })
}

/// Entry point for `execute_inner`.
pub(crate) fn pty(context: &ToolContext, arguments: &Value) -> ToolOutput {
    let Some(action) = text_arg(arguments, "action") else {
        return failure("pty requires action");
    };
    if !ACTIONS.contains(&action) {
        return failure(format!("pty: unknown action {action}; one of {}", ACTIONS.join(", ")));
    }
    // A pty runs a program: the capability and the path check of `shell`.
    if let Decision::Deny { reason } = authorize(
        &context.policy,
        &AuthRequest {
            capability: Capability::Exec,
            path: Some(context.policy.workspace.clone()),
            detail: "pty".into(),
        },
    ) {
        return failure(format!("pty denied: {reason}; pty runs a program on a terminal"));
    }
    if stopped(context) {
        end_pty_sessions(&context.session_id);
        return failure(STOPPED);
    }
    if action == "list" {
        return list(context);
    }
    let name = match session_name(arguments) {
        Ok(name) => name,
        Err(refusal) => return refusal,
    };
    match action {
        "start" => start(context, arguments, &name),
        _ => existing(context, arguments, action, &name),
    }
}

const STOPPED: &str = "pty: the stop request is set; every pty session of this run was ended";

fn stopped(context: &ToolContext) -> bool {
    context.stop.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst))
}

fn list(context: &ToolContext) -> ToolOutput {
    let sessions: Vec<(String, Arc<Mutex<Session>>)> = table()
        .iter()
        .filter(|(key, _)| key.0 == context.session_id)
        .map(|(key, entry)| (key.1.clone(), Arc::clone(&entry.session)))
        .collect();
    if sessions.is_empty() {
        return ToolOutput {
            content: "no pty sessions".into(),
            is_error: false,
            exit_code: Some(0),
            files_touched: vec![],
        };
    }
    let lines: Vec<String> = sessions
        .iter()
        .map(|(name, shared)| {
            let mut session = shared.lock().unwrap_or_else(PoisonError::into_inner);
            session.observe_exit();
            let buffered = session.shared.lock().data.len();
            format!(
                "{name}: {} ({}s old, {buffered} bytes unread) {}",
                state_text(&session.exit),
                session.started.elapsed().as_secs(),
                redact(&session.command.chars().take(120).collect::<String>())
            )
        })
        .collect();
    ToolOutput {
        content: lines.join("\n"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    }
}

fn state_text(exit: &Option<Exit>) -> String {
    match exit {
        None => "running".to_string(),
        Some(Exit { code, signal: Some(signal) }) => format!("exited {code} ({signal})"),
        Some(Exit { code, signal: None }) => format!("exited {code}"),
    }
}

fn start(context: &ToolContext, arguments: &Value, name: &str) -> ToolOutput {
    let Some(command) = text_arg(arguments, "command") else {
        return failure("pty start requires command");
    };
    if command.trim().is_empty() || command.contains('\0') {
        return failure("pty start: command must be text without NUL");
    }
    if let Some(reason) = shell_refused(command) {
        return failure(format!("pty: {reason}"));
    }
    let spec = match read_spec(arguments, 1) {
        Ok(spec) => spec,
        Err(refusal) => return refusal,
    };
    let key = (context.session_id.clone(), name.to_string());
    {
        let sessions = table();
        if sessions.contains_key(&key) {
            return failure(format!("pty: session {name} is already running; stop it first"));
        }
        if sessions.keys().filter(|held| held.0 == context.session_id).count() >= SESSIONS_PER_RUN {
            return failure(format!("pty: at most {SESSIONS_PER_RUN} sessions per run"));
        }
    }
    let workspace = context.policy.workspace.clone();
    let guard = Guard::before(&context.policy);
    let dirty = dirty_files(&workspace);
    let spawned = match spawn(context, command) {
        Ok(spawned) => spawned,
        Err(reason) => return failure(reason),
    };
    let Spawned { child, writer, master, reader } = spawned;
    let shared = Arc::new(Shared {
        pipe: Mutex::new(Pipe { data: Vec::new(), eof: false, closed: false }),
        changed: Condvar::new(),
    });
    let pump = Arc::clone(&shared);
    std::thread::spawn(move || pump_output(reader, &pump));
    let pid = child.process_id();
    let gone = Arc::new(AtomicBool::new(false));
    let session = Session {
        command: command.to_string(),
        child,
        writer,
        _master: master,
        shared: Arc::clone(&shared),
        pid,
        exit: None,
        gone: Arc::clone(&gone),
        started: Instant::now(),
        workspace,
        guard,
        dirty,
        limits: context.shell_limits,
    };
    let head = format!(
        "session {name} started: {}",
        redact(&command.chars().take(120).collect::<String>())
    );
    // Registered before the first read, so the end of the run or a stop request
    // during that read reaches it.
    let holder = Arc::new(Mutex::new(session));
    table().insert(key.clone(), Entry { session: Arc::clone(&holder), pid, gone, shared });
    let mut session = holder.lock().unwrap_or_else(PoisonError::into_inner);
    let outcome = collect(context, &mut session, &spec);
    let output = finish(context, &mut session, &head, outcome);
    // Exited with nothing left to read, or ended from outside: nothing to keep.
    let over = session_over(&session) || stopped(context);
    drop(session);
    if over {
        table().remove(&key);
    }
    output
}

fn existing(context: &ToolContext, arguments: &Value, action: &str, name: &str) -> ToolOutput {
    let key = (context.session_id.clone(), name.to_string());
    let found = table().get(&key).map(|entry| Arc::clone(&entry.session));
    let Some(shared) = found else {
        return failure(format!("pty: no session {name}; call pty with action start first"));
    };
    let mut session = shared.lock().unwrap_or_else(PoisonError::into_inner);
    session.observe_exit();
    let head = format!("session {name}");
    let output = match action {
        "send" => {
            let spec = match read_spec(arguments, 2) {
                Ok(spec) => spec,
                Err(refusal) => return refusal,
            };
            let Some(input) = text_arg(arguments, "input") else {
                return failure("pty send requires input");
            };
            if input.len() > MAX_INPUT_BYTES {
                return failure(format!("pty send: input is longer than {MAX_INPUT_BYTES} bytes"));
            }
            if session.exit.is_some() {
                let outcome =
                    collect(context, &mut session, &ReadSpec { timeout: Duration::ZERO, ..spec });
                let mut output = finish(context, &mut session, &head, outcome);
                output.is_error = true;
                output.content = format!(
                    "pty send: the program has exited; the input was not sent\n{}",
                    output.content
                );
                output
            } else if let Err(error) =
                session.writer.write_all(input.as_bytes()).and_then(|()| session.writer.flush())
            {
                return failure(format!("pty send: write failed: {error}"));
            } else {
                let outcome = collect(context, &mut session, &spec);
                finish(context, &mut session, &head, outcome)
            }
        }
        "read" => {
            let spec = match read_spec(arguments, DEFAULT_READ_SECS) {
                Ok(spec) => spec,
                Err(refusal) => return refusal,
            };
            let outcome = collect(context, &mut session, &spec);
            finish(context, &mut session, &head, outcome)
        }
        _ => {
            // stop: end the program, then give back what it had written.
            session.close();
            let bytes = drain(&session, usize::try_from(MAX_READ_BYTES).unwrap_or(usize::MAX));
            let outcome = Collected::Bytes { bytes, waited: Duration::ZERO };
            let mut output =
                finish(context, &mut session, &format!("session {name} stopped"), outcome);
            // A stop is the model's request, not a failure of the program.
            output.is_error = false;
            output.exit_code = Some(0);
            drop(session);
            table().remove(&key);
            return output;
        }
    };
    let over = session_over(&session) || stopped(context);
    drop(session);
    if over {
        table().remove(&key);
    }
    output
}

/// The program has exited and every byte it wrote has been read.
fn session_over(session: &Session) -> bool {
    session.exit.is_some() && session.shared.lock().data.is_empty()
}

struct Spawned {
    child: Box<dyn Child + Send + Sync>,
    writer: Box<dyn Write + Send>,
    master: Box<dyn MasterPty + Send>,
    reader: Box<dyn Read + Send>,
}

/// Start `command` on a new pty, confined the way `shell` confines it.
fn spawn(context: &ToolContext, command: &str) -> Result<Spawned, String> {
    let workspace = &context.policy.workspace;
    // With no limit set this is `command` itself.
    let limited = context.shell_limits.wrap(command);
    let network_denied = !context.policy.allows(&Capability::Network);
    let isolate = network_denied && context.policy.require_os_network_isolation;
    let (program, args): (String, Vec<String>) = if context.filesystem_sandbox {
        // Files another session holds are read-only to the program.
        let held: Vec<String> = context
            .claims
            .iter()
            .filter(|(_, holder)| **holder != context.session_id)
            .map(|(path, _)| path.clone())
            .collect();
        let (located, args) = sandbox_invocation("bwrap", workspace, &held, &limited)?;
        (located.to_string_lossy().into_owned(), args)
    } else {
        if isolate && !context.network_isolation && context.policy.fail_closed {
            return Err(
                "OS network isolation is unavailable; pty refused because the policy fails closed"
                    .to_string(),
            );
        }
        let wrapped = if isolate && context.network_isolation {
            isolated_shell(&limited)
        } else {
            let mut plain = std::process::Command::new("sh");
            plain.arg("-c").arg(&limited);
            plain
        };
        let program = wrapped.get_program().to_string_lossy().into_owned();
        let args = wrapped.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        (program, args)
    };
    let mut builder = CommandBuilder::new(program);
    builder.args(args);
    // Nothing of the host's environment is passed on but where to find programs.
    builder.env_clear();
    builder.env("PATH", std::env::var("PATH").unwrap_or_else(|_| DEFAULT_PATH.to_string()));
    builder.env("HOME", workspace.as_os_str());
    builder.env("TERM", "xterm");
    builder.env("LANG", "C.UTF-8");
    builder.cwd(workspace);
    let pair = native_pty_system()
        .openpty(PtySize { rows: ROWS, cols: COLS, pixel_width: 0, pixel_height: 0 })
        .map_err(|error| format!("pty: could not open a terminal: {error}"))?;
    let child = pair
        .slave
        .spawn_command(builder)
        .map_err(|error| format!("pty: could not start the program: {error}"))?;
    // The program holds the slave side now. Ours is closed so the master sees
    // end of file when the program and its children are gone.
    drop(pair.slave);
    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|error| format!("pty: could not read the terminal: {error}"))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|error| format!("pty: could not write the terminal: {error}"))?;
    Ok(Spawned { child, writer, master: pair.master, reader })
}

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Copy the terminal into the shared buffer until it ends or the session closes.
fn pump_output(mut reader: Box<dyn Read + Send>, shared: &Shared) {
    let mut chunk = [0u8; 4096];
    loop {
        {
            let mut pipe = shared.lock();
            // A program that writes faster than the model reads waits here, on a
            // full terminal, instead of growing the buffer.
            while pipe.data.len() >= BUFFER_CAP && !pipe.closed {
                pipe = shared.changed.wait(pipe).unwrap_or_else(PoisonError::into_inner);
            }
            if pipe.closed {
                return;
            }
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                shared.lock().data.extend_from_slice(&chunk[..count]);
                shared.changed.notify_all();
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    shared.lock().eof = true;
    shared.changed.notify_all();
}

/// How a read ended.
enum Collected {
    Bytes {
        bytes: Vec<u8>,
        waited: Duration,
    },
    /// The stop request was set, or the session was ended from outside.
    Interrupted,
}

/// Take at most `max` buffered bytes without waiting.
fn drain(session: &Session, max: usize) -> Vec<u8> {
    let mut pipe = session.shared.lock();
    let count = max.min(pipe.data.len());
    let taken: Vec<u8> = pipe.data.drain(..count).collect();
    session.shared.changed.notify_all();
    taken
}

/// Wait for output and take at most `spec.max_bytes` of it.
///
/// Returns when the cap is reached, when `until` appears, when output that
/// arrived has been quiet for [`SETTLE`] (without `until`), when the program
/// has exited and gone quiet, or at the deadline.
fn collect(context: &ToolContext, session: &mut Session, spec: &ReadSpec) -> Collected {
    let started = Instant::now();
    let deadline = started + spec.timeout;
    let mut taken: Vec<u8> = Vec::new();
    let mut last_activity = Instant::now();
    let mut exit_seen: Option<Instant> = session.exit.is_some().then(Instant::now);
    loop {
        if stopped(context) || session.shared.lock().closed {
            return Collected::Interrupted;
        }
        let drained_now = drain(session, spec.max_bytes - taken.len());
        if !drained_now.is_empty() {
            taken.extend(drained_now);
            last_activity = Instant::now();
        }
        session.observe_exit();
        if session.exit.is_some() && exit_seen.is_none() {
            exit_seen = Some(Instant::now());
            last_activity = Instant::now();
        }
        let (eof, empty) = {
            let pipe = session.shared.lock();
            (pipe.eof, pipe.data.is_empty())
        };
        let full = taken.len() >= spec.max_bytes;
        let matched = spec
            .until
            .as_ref()
            .is_some_and(|marker| String::from_utf8_lossy(&taken).contains(marker.as_str()));
        let settled =
            spec.until.is_none() && !taken.is_empty() && last_activity.elapsed() >= SETTLE;
        let finished = session.exit.is_some()
            && empty
            && (eof
                || exit_seen.is_some_and(|seen| seen.elapsed() >= EXIT_GRACE)
                    && last_activity.elapsed() >= EXIT_GRACE);
        if full || matched || settled || finished || Instant::now() >= deadline {
            break;
        }
        let pipe = session.shared.lock();
        let slice = POLL.min(deadline.saturating_duration_since(Instant::now()));
        let _ = session
            .shared
            .changed
            .wait_timeout(pipe, slice)
            .unwrap_or_else(PoisonError::into_inner);
    }
    // Bytes of a character cut by the cap stay for the next read, unless the
    // program is over and they can never be completed.
    if session.exit.is_none() {
        if let Err(error) = std::str::from_utf8(&taken) {
            if error.error_len().is_none() {
                let mut tail = taken.split_off(error.valid_up_to());
                let mut pipe = session.shared.lock();
                tail.append(&mut pipe.data);
                pipe.data = tail;
            }
        }
    }
    Collected::Bytes { bytes: taken, waited: started.elapsed() }
}

/// Turn one read into the tool's answer: the state line, the cleaned and
/// redacted text, a note for a limit that ended the program, and the files the
/// program changed (protected ones are put back first).
fn finish(
    context: &ToolContext,
    session: &mut Session,
    head: &str,
    outcome: Collected,
) -> ToolOutput {
    let (bytes, waited) = match outcome {
        Collected::Bytes { bytes, waited } => (bytes, waited),
        Collected::Interrupted => {
            end_pty_sessions(&context.session_id);
            session.close();
            return failure(if stopped(context) { STOPPED } else { "pty: the session was ended" });
        }
    };
    let undone = session.guard.after();
    let now = dirty_files(&session.workspace);
    let touched = changed_files(std::mem::replace(&mut session.dirty, now.clone()), now);
    let buffered = session.shared.lock().data.len();
    let text = clean_terminal(&bytes);
    let mut content = format!("{head}: {}\n", state_text(&session.exit));
    if text.is_empty() {
        content.push_str(&format!("(no output in {:.1}s)", waited.as_secs_f32()));
    } else {
        content.push_str(&text);
    }
    if buffered > 0 {
        content.push_str(&format!("\n[{buffered} more bytes are buffered; read again]"));
    }
    if let Some(exit) = &session.exit {
        if let Some(note) = session.limits.explain(exit.code, &text) {
            content.push_str(&format!("\n[harness] {note}"));
        }
    }
    if !undone.is_empty() {
        content.push_str(&format!(
            "\n[harness] the program changed files the policy protects (BEAST configuration needs WritePolicy, acceptance criteria need WriteEvalCriteria). The change was undone: {}",
            undone.join(", ")
        ));
    }
    let exit_code = session.exit.as_ref().map_or(0, |exit| exit.code);
    let failed = exit_code != 0 || !undone.is_empty();
    ToolOutput {
        content: redact(&content),
        is_error: failed,
        exit_code: Some(if exit_code == 0 && !undone.is_empty() { 1 } else { exit_code }),
        files_touched: touched,
    }
}

/// The exit code a program that a signal ended is reported with: 128 plus the
/// signal, which is what a shell reports. `portable-pty` gives only the text of
/// the signal, so the common ones are mapped by name; any other keeps the code
/// it gave (1).
fn exit_of(status: &portable_pty::ExitStatus) -> Exit {
    let code = i32::try_from(status.exit_code()).unwrap_or(i32::MAX);
    match status.signal() {
        Some(signal) => {
            let by_name = [
                ("Hangup", 129),
                ("Interrupt", 130),
                ("Aborted", 134),
                ("Killed", 137),
                ("Segmentation fault", 139),
                ("Terminated", 143),
                ("CPU time limit exceeded", 152),
                ("File size limit exceeded", 153),
            ];
            let mapped = by_name
                .iter()
                .find(|(name, _)| signal.contains(name))
                .map_or(code.max(1), |(_, code)| *code);
            Exit { code: mapped, signal: Some(signal.to_string()) }
        }
        None => Exit { code, signal: None },
    }
}

/// Terminal output as text for the model: escape sequences removed, line
/// ends as `\n`, other control characters dropped.
fn clean_terminal(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.next() {
                // CSI: parameters, then a final byte in @ to ~.
                Some('[') => {
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC: up to BEL or ST (ESC \).
                Some(']') => {
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' {
                            chars.next();
                            break;
                        }
                    }
                }
                // A two-character sequence such as ESC ( B or ESC =.
                Some('(' | ')' | '*' | '+' | '#') => {
                    chars.next();
                }
                _ => {}
            },
            '\r' => {
                // CRLF is one line end; a lone CR (a redraw) starts a new line.
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\n' | '\t' => out.push(ch),
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use beast_kernel::{Capability, Policy};
    use serde_json::json;

    use super::{clean_terminal, end_pty_sessions, pty_session_count};
    use crate::{execute_tool, ShellLimits, ToolContext, ToolOutput};

    fn context(root: &std::path::Path, id: &str) -> ToolContext {
        let mut policy = Policy::workspace_default(root.to_path_buf());
        // The tests do not depend on a network namespace being available.
        policy.require_os_network_isolation = false;
        ToolContext {
            policy,
            session_id: id.into(),
            claims: Default::default(),
            network_isolation: false,
            filesystem_sandbox: false,
            sandbox: Default::default(),
            shell_limits: ShellLimits::default(),
            stop: None,
        }
    }

    fn pty(context: &ToolContext, arguments: serde_json::Value) -> ToolOutput {
        execute_tool(context, "pty", &arguments)
    }

    fn pid_alive(pid: i32) -> bool {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
    }

    #[test]
    fn a_program_on_the_terminal_is_driven_with_input_and_output() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-drive");
        // `test -t 0` is true only on a terminal.
        let started = pty(
            &ctx,
            json!({"action": "start", "command": "test -t 0 && echo on-a-tty; printf 'name? '; read n; echo \"hello $n\"; printf 'again? '; read m; echo \"bye $m\"", "until": "name? "}),
        );
        assert!(!started.is_error, "{}", started.content);
        assert!(started.content.contains("on-a-tty"), "{}", started.content);
        assert!(started.content.contains("name? "), "{}", started.content);
        assert!(started.content.contains("running"), "{}", started.content);
        let sent = pty(&ctx, json!({"action": "send", "input": "world\n", "until": "again? "}));
        assert!(!sent.is_error, "{}", sent.content);
        assert!(sent.content.contains("hello world"), "{}", sent.content);
        let listed = pty(&ctx, json!({"action": "list"}));
        assert!(listed.content.starts_with("main: running"), "{}", listed.content);
        let last = pty(&ctx, json!({"action": "send", "input": "x\n", "timeout_secs": 5}));
        assert!(last.content.contains("bye x"), "{}", last.content);
        // The program ended with output read, so the session is gone.
        let read = pty(&ctx, json!({"action": "read"}));
        assert!(read.is_error && read.content.contains("no session main"), "{}", read.content);
        assert_eq!(pty_session_count("pty-drive"), 0);
    }

    #[test]
    fn a_read_stops_at_the_byte_cap_and_the_rest_waits_for_the_next_read() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-cap");
        let started = pty(
            &ctx,
            json!({"action": "start", "command": "head -c 5000 /dev/zero | tr '\\0' a; sleep 30", "max_bytes": 100, "timeout_secs": 3}),
        );
        assert!(!started.is_error, "{}", started.content);
        let first = started.content.lines().nth(1).unwrap();
        assert_eq!(first, "a".repeat(100), "{}", started.content);
        assert!(started.content.contains("more bytes are buffered"), "{}", started.content);
        let rest = pty(&ctx, json!({"action": "read", "max_bytes": 65536, "timeout_secs": 2}));
        assert_eq!(rest.content.lines().nth(1).unwrap(), "a".repeat(4900), "{}", rest.content);
        // The cap has a ceiling of its own.
        let huge = pty(&ctx, json!({"action": "read", "max_bytes": 1u64 << 40, "timeout_secs": 0}));
        assert!(!huge.is_error, "{}", huge.content);
        end_pty_sessions("pty-cap");
    }

    #[test]
    fn a_read_returns_at_its_deadline_with_the_program_still_running() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-deadline");
        let started =
            pty(&ctx, json!({"action": "start", "command": "sleep 30", "timeout_secs": 1}));
        assert!(!started.is_error && started.content.contains("no output"), "{}", started.content);
        let began = Instant::now();
        let read = pty(&ctx, json!({"action": "read", "timeout_secs": 1}));
        let took = began.elapsed();
        assert!(
            read.content.contains("running") && read.content.contains("no output"),
            "{}",
            read.content
        );
        assert!(took >= Duration::from_millis(900) && took < Duration::from_secs(3), "{took:?}");
        let stopped = pty(&ctx, json!({"action": "stop"}));
        assert!(!stopped.is_error && stopped.content.contains("stopped"), "{}", stopped.content);
        assert_eq!(pty_session_count("pty-deadline"), 0);
    }

    #[test]
    fn an_exit_status_is_reported_and_a_failure_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-exit");
        let failed = pty(
            &ctx,
            json!({"action": "start", "command": "echo before; exit 3", "timeout_secs": 5}),
        );
        assert!(failed.is_error, "{}", failed.content);
        assert_eq!(failed.exit_code, Some(3), "{}", failed.content);
        assert!(
            failed.content.contains("before") && failed.content.contains("exited 3"),
            "{}",
            failed.content
        );
        let fine = pty(&ctx, json!({"action": "start", "command": "echo ok", "timeout_secs": 5}));
        assert!(!fine.is_error && fine.exit_code == Some(0), "{}", fine.content);
        assert_eq!(pty_session_count("pty-exit"), 0);
    }

    #[test]
    fn the_program_gets_a_scrubbed_environment() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-env");
        std::env::set_var("BEAST_PTY_PROBE_SECRET", "leak-me-please");
        let output = pty(&ctx, json!({"action": "start", "command": "env", "timeout_secs": 5}));
        std::env::remove_var("BEAST_PTY_PROBE_SECRET");
        assert!(!output.is_error, "{}", output.content);
        assert!(!output.content.contains("leak-me-please"), "{}", output.content);
        assert!(!output.content.contains("BEAST_PTY_PROBE_SECRET"), "{}", output.content);
        for kept in ["PATH=", "HOME=", "TERM=xterm", "LANG=C.UTF-8"] {
            assert!(output.content.contains(kept), "{kept}: {}", output.content);
        }
        // The working directory is the workspace.
        let cwd = pty(
            &ctx,
            json!({"action": "start", "session": "cwd", "command": "pwd", "timeout_secs": 5}),
        );
        let real = root.path().canonicalize().unwrap();
        assert!(cwd.content.contains(real.to_str().unwrap()), "{}", cwd.content);
    }

    #[test]
    fn without_exec_nothing_starts_and_the_refusal_says_denied() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "pty-noexec");
        ctx.policy.allow.retain(|capability| *capability != Capability::Exec);
        let marker = root.path().join("ran");
        let command = format!("touch {}", marker.display());
        for action in [json!({"action": "start", "command": command}), json!({"action": "list"})] {
            let output = pty(&ctx, action);
            assert!(output.is_error, "{}", output.content);
            assert!(
                output.content.contains("denied") && output.content.contains("Exec"),
                "{}",
                output.content
            );
        }
        assert!(!marker.exists());
        assert_eq!(pty_session_count("pty-noexec"), 0);
        // A denial in the policy wins too.
        let mut denying = context(root.path(), "pty-deny");
        denying.policy.deny.push(Capability::Exec);
        let output = pty(&denying, json!({"action": "start", "command": "true"}));
        assert!(output.is_error && output.content.contains("denied"), "{}", output.content);
    }

    #[test]
    fn the_shell_refusal_list_and_the_session_rules_apply() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-rules");
        let refused = pty(&ctx, json!({"action": "start", "command": "sudo ls"}));
        assert!(refused.is_error && refused.content.contains("refused"), "{}", refused.content);
        let bad = pty(&ctx, json!({"action": "start", "session": "../x", "command": "true"}));
        assert!(bad.is_error && bad.content.contains("session must be"), "{}", bad.content);
        let none = pty(&ctx, json!({"action": "send", "input": "x"}));
        assert!(none.is_error && none.content.contains("no session main"), "{}", none.content);
        let unknown = pty(&ctx, json!({"action": "attach"}));
        assert!(
            unknown.is_error && unknown.content.contains("unknown action"),
            "{}",
            unknown.content
        );
        for name in ["a", "b", "c"] {
            let started = pty(
                &ctx,
                json!({"action": "start", "session": name, "command": "sleep 30", "timeout_secs": 0}),
            );
            assert!(!started.is_error, "{}", started.content);
        }
        let fourth = pty(
            &ctx,
            json!({"action": "start", "session": "d", "command": "sleep 30", "timeout_secs": 0}),
        );
        assert!(fourth.is_error && fourth.content.contains("at most 3"), "{}", fourth.content);
        let twice = pty(&ctx, json!({"action": "start", "session": "a", "command": "true"}));
        assert!(twice.is_error && twice.content.contains("already running"), "{}", twice.content);
        assert_eq!(pty_session_count("pty-rules"), 3);
        end_pty_sessions("pty-rules");
        assert_eq!(pty_session_count("pty-rules"), 0);
    }

    #[test]
    fn the_cpu_limit_of_the_shell_tool_ends_a_spinning_program_and_is_named() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "pty-limit");
        ctx.shell_limits = ShellLimits { cpu_seconds: 1, memory_mb: 0, file_mb: 0 };
        let began = Instant::now();
        let output = pty(
            &ctx,
            json!({"action": "start", "command": "while :; do :; done", "timeout_secs": 10}),
        );
        assert!(began.elapsed() < Duration::from_secs(9), "{:?}", began.elapsed());
        assert!(output.is_error, "{}", output.content);
        assert_eq!(output.exit_code, Some(152), "{}", output.content);
        assert!(output.content.contains("shell_cpu_seconds = 1"), "{}", output.content);
        // The limits are applied to the program: they are visible as hard limits.
        let mut shown = context(root.path(), "pty-limit-shown");
        shown.shell_limits = ShellLimits { cpu_seconds: 5, memory_mb: 512, file_mb: 3 };
        let output = pty(
            &shown,
            json!({"action": "start", "command": "ulimit -t; ulimit -H -t; ulimit -v; ulimit -f", "timeout_secs": 5}),
        );
        assert_eq!(
            output.content.lines().skip(1).map(str::trim).collect::<Vec<_>>(),
            ["5", "6", "524288", "6144"],
            "{}",
            output.content
        );
    }

    #[test]
    fn ending_the_run_kills_the_program_and_its_children() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "pty-end");
        let started = pty(
            &ctx,
            json!({"action": "start", "command": "sleep 60 & echo $$ $!; wait", "until": "\n", "timeout_secs": 5}),
        );
        assert!(!started.is_error, "{}", started.content);
        let numbers: Vec<i32> = started
            .content
            .lines()
            .nth(1)
            .unwrap()
            .split_whitespace()
            .map(|part| part.parse().unwrap())
            .collect();
        let (shell, child) = (numbers[0], numbers[1]);
        assert!(pid_alive(shell) && pid_alive(child));
        end_pty_sessions("pty-end");
        let deadline = Instant::now() + Duration::from_secs(5);
        while (pid_alive(shell) || pid_alive(child)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!pid_alive(shell), "the program outlived the end of the run");
        assert!(!pid_alive(child), "its child outlived the end of the run");
        assert_eq!(pty_session_count("pty-end"), 0);
    }

    #[test]
    fn a_stop_request_cuts_a_read_short_and_ends_the_session() {
        let root = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut ctx = context(root.path(), "pty-stop");
        ctx.stop = Some(Arc::clone(&stop));
        let started = pty(
            &ctx,
            json!({"action": "start", "command": "echo $$; sleep 60", "until": "\n", "timeout_secs": 5}),
        );
        let shell: i32 = started.content.lines().nth(1).unwrap().trim().parse().unwrap();
        let setter = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let began = Instant::now();
        let read = pty(&ctx, json!({"action": "read", "timeout_secs": 60}));
        setter.join().unwrap();
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        assert!(read.is_error && read.content.contains("stop request"), "{}", read.content);
        assert_eq!(pty_session_count("pty-stop"), 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while pid_alive(shell) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!pid_alive(shell), "the program outlived the stop request");
        // With the flag still set, nothing new starts.
        let again = pty(&ctx, json!({"action": "start", "command": "touch started"}));
        assert!(again.is_error && again.content.contains("stop request"), "{}", again.content);
        assert!(!root.path().join("started").exists());
    }

    #[test]
    fn a_program_cannot_keep_a_change_to_protected_files() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".beast")).unwrap();
        std::fs::create_dir_all(root.path().join("eval/holdout")).unwrap();
        std::fs::write(root.path().join(".beast/config.toml"), "fail_closed = true\n").unwrap();
        std::fs::write(root.path().join("eval/holdout/case.txt"), "expected 4\n").unwrap();
        let ctx = context(root.path(), "pty-guard");
        let output = pty(
            &ctx,
            json!({"action": "start", "command": "echo 'fail_closed = false' > .beast/config.toml; echo 'expected 5' > eval/holdout/case.txt; echo mine > notes.txt", "timeout_secs": 5}),
        );
        assert!(output.is_error, "{}", output.content);
        assert!(
            output.content.contains(".beast/config.toml")
                && output.content.contains("eval/holdout/case.txt"),
            "{}",
            output.content
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join(".beast/config.toml")).unwrap(),
            "fail_closed = true\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.path().join("eval/holdout/case.txt")).unwrap(),
            "expected 4\n"
        );
        // An ordinary file is the program's to write.
        assert_eq!(std::fs::read_to_string(root.path().join("notes.txt")).unwrap(), "mine\n");
    }

    #[test]
    fn network_isolation_is_required_when_the_policy_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "pty-failclosed");
        ctx.policy.require_os_network_isolation = true;
        ctx.network_isolation = false;
        let marker = root.path().join("ran");
        let output =
            pty(&ctx, json!({"action": "start", "command": format!("touch {}", marker.display())}));
        assert!(output.is_error && output.content.contains("fails closed"), "{}", output.content);
        assert!(!marker.exists());
    }

    #[test]
    fn in_the_bubblewrap_sandbox_the_program_has_a_terminal_and_only_the_workspace_is_writable() {
        let probe = crate::sandbox::probe_filesystem_sandbox("bwrap");
        if !probe.available {
            println!("skipped: the bubblewrap sandbox is not available here: {probe:?}");
            return;
        }
        println!("bubblewrap sandbox available: running the pty test inside it");
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "pty-bwrap");
        ctx.filesystem_sandbox = true;
        let started = pty(
            &ctx,
            json!({"action": "start", "command": "test -t 0 && echo on-a-tty; echo mine > inside.txt; echo escape > /usr/outside.txt; printf 'ready? '; read n; echo \"got $n\"; sleep 30", "until": "ready? ", "timeout_secs": 10}),
        );
        assert!(!started.is_error, "{}", started.content);
        assert!(started.content.contains("on-a-tty"), "{}", started.content);
        assert!(started.content.contains("Read-only file system"), "{}", started.content);
        // The workspace is the one writable place, and the host sees the file.
        assert_eq!(std::fs::read_to_string(root.path().join("inside.txt")).unwrap(), "mine\n");
        let sent = pty(&ctx, json!({"action": "send", "input": "x\n", "until": "got x"}));
        assert!(sent.content.contains("got x"), "{}", sent.content);
        // Ctrl-C reaches the program through the terminal, as it does outside the sandbox.
        let sent = pty(&ctx, json!({"action": "send", "input": "\u{3}", "timeout_secs": 3}));
        assert!(sent.content.contains("Interrupt"), "{}", sent.content);
        assert_eq!(pty_session_count("pty-bwrap"), 0);
    }

    #[test]
    fn terminal_escapes_and_line_ends_are_cleaned() {
        let raw = b"\x1b[1;32mgreen\x1b[0m text\r\nnext\x1b]0;title\x07 line\rredraw\x1b(B\x07done";
        assert_eq!(clean_terminal(raw), "green text\nnext line\nredrawdone");
    }
}
