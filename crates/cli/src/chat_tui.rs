//! `beast tui`: a chat view over the run loop.
//!
//! The run future is polled from this loop, so the screen and the engine share
//! one thread. The transcript comes from the events the engine stores, the same
//! ones `beast session show` reads. While a reply is being written, a
//! [`Watch`] streams its text and, for a provider that runs its own tools such
//! as the Claude Code CLI, its tool calls. That live view is replaced by the
//! stored reply when it lands.
//!
//! shortcut: leaving mid-run drops the future. The session lease stays held
//! until it expires (60 s), and a subscription CLI that was already started
//! keeps running. The event list is re-read each tick while a run is active,
//! which is fine for the sizes seen so far.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use beast_kernel::{BeastError, Event, Result};
use beast_provider::{subscription_spec, INTERRUPTED};
use beast_runtime::{Activity, App, RunReport, Watch};
use beast_tui::{
    draw_chat, handle_chat_key, handle_chat_mouse, handle_chat_paste, ChatAction, ChatView, Entry,
    COMMANDS,
};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event as Input,
};
use crossterm::execute;
use serde_json::Value;

const TICK: Duration = Duration::from_millis(50);
const HELP: &str = "\
/help              this list
/clear             start a new session
/sessions          list this workspace's recent sessions
/resume <id>       open a stored session; a unique prefix is enough
/model [id]        show or set the model for the next turn
/quit              leave

enter sends · alt+enter or ctrl+j adds a line · ↑/↓ history · @ completes a file
ctrl+a/e line start/end · ctrl+w word · ctrl+u/k to start/end
ctrl+o expand tool output · pgup/pgdn or the wheel scroll
esc stops a run · typing during a run queues the prompt
shift+tab turns Codex's plan mode on and off: a read-only sandbox
ctrl+c clears the prompt, stops a run, and quits on a second press";

/// The most workspace files `@` offers.
const MAX_FILES: usize = 20_000;

type Running = Pin<Box<dyn Future<Output = Result<RunReport>>>>;

pub(crate) struct Options {
    pub(crate) session: Option<String>,
    pub(crate) contract: Option<PathBuf>,
    pub(crate) script: Option<PathBuf>,
}

pub(crate) async fn run(workspace: &Path, app: App, options: Options) -> Result<u8> {
    if !io::stdin().is_terminal() {
        return Err(BeastError::Other("no terminal is attached".to_string()));
    }
    let mut terminal = crate::mission::open_terminal()?;
    let outcome = match execute!(io::stdout(), EnableBracketedPaste, EnableMouseCapture) {
        Ok(()) => {
            let mut chat = Chat::new(workspace, app, options);
            let outcome = chat.drive(&mut terminal).await;
            // Leaving stops a run still going, so its CLI does not outlive the screen.
            chat.interrupt();
            outcome
        }
        Err(error) => Err(error.into()),
    };
    let _ = execute!(io::stdout(), DisableBracketedPaste, DisableMouseCapture);
    ratatui::restore();
    outcome.map(|()| 0)
}

/// What a [`Watch`] saw, sent from whichever thread the provider runs on.
enum Live {
    Delta(String),
    Activity(Activity),
}

struct Chat {
    workspace: PathBuf,
    app: Rc<App>,
    contract: Option<PathBuf>,
    script: Option<PathBuf>,
    session: Option<String>,
    view: ChatView,
    feed: Feed,
    running: Option<Running>,
    started: Instant,
    live: Option<Receiver<Live>>,
    /// Set to stop the running request.
    cancel: Option<Arc<AtomicBool>>,
    spend: Spend,
    queue: VecDeque<String>,
    /// Session ids that existed before the run started. A new id is the run's.
    before: HashSet<String>,
}

impl Chat {
    fn new(workspace: &Path, app: App, options: Options) -> Self {
        let mut view = ChatView::default();
        view.status.workspace = workspace.display().to_string();
        view.status.model = model_label(&app);
        let subscription = subscription_spec(&app.config.provider).is_some();
        // Only Codex has a mode that changes what it may do: plan, a read-only sandbox.
        view.status.modes = app.config.provider == "codex";
        if !subscription {
            view.status.provider.clone_from(&app.config.provider);
        }
        view.status.branch = branch(workspace);
        view.files =
            git_lines(workspace, &["ls-files", "--cached", "--others", "--exclude-standard"]);
        view.files.truncate(MAX_FILES);
        let turn_limit = app.config.budget.max_loop_turns;
        let mut chat = Self {
            workspace: workspace.to_path_buf(),
            app: Rc::new(app),
            contract: options.contract,
            script: options.script,
            session: None,
            view,
            feed: Feed { turn_limit, ..Feed::default() },
            running: None,
            started: Instant::now(),
            live: None,
            cancel: None,
            spend: Spend::default(),
            queue: VecDeque::new(),
            before: HashSet::new(),
        };
        if let Some(id) = options.session {
            chat.resume_session(&id);
        }
        chat
    }

    async fn drive(&mut self, terminal: &mut ratatui::DefaultTerminal) -> Result<()> {
        while !self.view.quit {
            self.view.tick += 1;
            terminal.draw(|frame| draw_chat(frame, &mut self.view))?;
            self.step().await;
            let mut wait = if self.running.is_some() { Duration::ZERO } else { TICK };
            while event::poll(wait)? {
                match event::read()? {
                    Input::Key(key) => match handle_chat_key(&mut self.view, key) {
                        ChatAction::Submit(text) => self.submit(text),
                        ChatAction::Interrupt => self.interrupt(),
                        ChatAction::None => {}
                    },
                    Input::Paste(text) => handle_chat_paste(&mut self.view, &text),
                    Input::Mouse(mouse) => handle_chat_mouse(&mut self.view, mouse),
                    _ => {}
                }
                wait = Duration::ZERO;
            }
        }
        Ok(())
    }

    /// Give the run a slice of time, then show what it streamed and stored.
    async fn step(&mut self) {
        let Some(running) = self.running.as_mut() else { return };
        let finished = tokio::time::timeout(TICK, running).await.ok();
        self.view.elapsed = self.started.elapsed().as_secs();
        self.drain_live();
        self.discover_session();
        self.sync();
        let Some(result) = finished else { return };
        self.running = None;
        self.live = None;
        self.cancel = None;
        self.view.busy = false;
        self.view.activity.clear();
        // A provider error is a stored `provider_failure` event, which the sync shows.
        match result {
            Ok(report) => {
                self.view.status.session.clone_from(&report.session_id);
                self.session = Some(report.session_id);
            }
            Err(error) => self.notice(error),
        }
        self.sync();
        self.view.status.branch = branch(&self.workspace);
        // Whatever the run showed live and did not store stays visible.
        self.view.stop_live();
        if let Some(next) = self.queue.pop_front() {
            self.view.queued = self.queue.len();
            self.start(&next);
        }
    }

    fn drain_live(&mut self) {
        let Some(receiver) = &self.live else { return };
        let items: Vec<Live> = receiver.try_iter().collect();
        for item in items {
            match item {
                Live::Delta(text) => self.view.streaming.push_str(&text),
                Live::Activity(activity) => {
                    show_activity(&mut self.view, &mut self.spend, activity);
                }
            }
        }
    }

    /// The engine creates the session itself, so a first run finds its id here.
    fn discover_session(&mut self) {
        if self.session.is_some() {
            return;
        }
        let Ok(rows) = self.app.store.list_sessions() else { return };
        if let Some(row) = rows.into_iter().find(|row| !self.before.contains(&row.id)) {
            self.view.status.session.clone_from(&row.id);
            self.session = Some(row.id);
        }
    }

    fn sync(&mut self) {
        let Some(id) = self.session.clone() else { return };
        match self.app.store.events(&id) {
            Ok(events) => {
                if self.feed.apply(&events, &mut self.view) {
                    self.refresh_status(&id);
                }
            }
            Err(error) => self.notice(error),
        }
    }

    fn refresh_status(&mut self, id: &str) {
        if let Ok(cockpit) = self.app.cockpit(id) {
            self.view.status.verdict = cockpit.verdict;
            self.view.status.usage = cockpit.usage_line;
        }
    }

    fn submit(&mut self, text: String) {
        if is_command(&text) {
            self.slash(&text[1..]);
        } else if self.running.is_some() {
            self.queue.push_back(text);
            self.view.queued = self.queue.len();
        } else {
            self.start(&text);
        }
    }

    fn slash(&mut self, command: &str) {
        let mut words = command.split_whitespace();
        let name = words.next().unwrap_or("");
        let argument = words.next();
        let changes_session = matches!(name, "clear" | "resume" | "model");
        if changes_session && self.running.is_some() {
            return self.notice(format!("/{name} waits until the run ends"));
        }
        match (name, argument) {
            ("help", _) => self.notice(HELP),
            ("clear", _) => {
                self.view.entries.clear();
                self.view.status.session.clear();
                self.view.status.verdict.clear();
                self.view.status.usage.clear();
                self.view.status.cost.clear();
                self.spend = Spend::default();
                self.session = None;
                self.feed = self.fresh_feed();
            }
            ("sessions", _) => self.list_sessions(),
            ("resume", Some(id)) => self.resume_session(id),
            ("resume", None) => self.notice("usage: /resume <id>. /sessions lists them"),
            ("model", _) if subscription_spec(&self.app.config.provider).is_some() => {
                self.notice(format!(
                    "{} picks its own model; BEAST does not pass one",
                    model_label(&self.app)
                ));
            }
            ("model", None) => self.notice(format!("model: {}", self.app.config.model)),
            ("model", Some(model)) => self.set_model(model),
            ("quit" | "exit", _) => self.view.quit = true,
            (other, _) => self.notice(format!("unknown command /{other}. /help lists them")),
        }
    }

    fn list_sessions(&mut self) {
        let rows = match self.app.store.sessions_in_workspace(&self.workspace.display().to_string())
        {
            Ok(rows) => rows,
            Err(error) => return self.notice(error),
        };
        if rows.is_empty() {
            return self.notice("no sessions in this workspace yet");
        }
        let lines: Vec<String> = rows
            .iter()
            .rev()
            .take(10)
            .map(|row| {
                let objective =
                    self.app.cockpit(&row.id).map(|cockpit| cockpit.objective).unwrap_or_default();
                let when = row.created_at.get(..16).unwrap_or(&row.created_at).replace('T', " ");
                format!(
                    "{}  {when}  {:<10}  {}",
                    &row.id[..8.min(row.id.len())],
                    row.status,
                    objective
                )
            })
            .collect();
        self.notice(format!("recent sessions, newest first (/resume <id>):\n{}", lines.join("\n")));
    }

    /// Open a session by full id, or by a prefix that names one session here.
    fn resume_session(&mut self, wanted: &str) {
        let matches: Vec<String> = self
            .app
            .store
            .sessions_in_workspace(&self.workspace.display().to_string())
            .unwrap_or_default()
            .into_iter()
            .map(|row| row.id)
            .filter(|id| id.starts_with(wanted))
            .collect();
        let id = match matches.as_slice() {
            [one] => one.clone(),
            [] => wanted.to_string(),
            _ => {
                return self.notice(format!(
                    "{} sessions start with {wanted}; type more of the id",
                    matches.len()
                ))
            }
        };
        if let Err(error) = self.app.store.session(&id) {
            return self.notice(error);
        }
        self.view.entries.clear();
        self.feed = self.fresh_feed();
        self.view.status.session.clone_from(&id);
        self.session = Some(id);
        self.sync();
    }

    /// A run holds its own `Rc<App>`, so the app is swapped only while idle.
    fn set_model(&mut self, model: &str) {
        match App::open(&self.workspace) {
            Ok(mut next) => {
                next.config = self.app.config.clone();
                next.config.model = model.to_string();
                self.app = Rc::new(next);
                self.view.status.model = model.to_string();
            }
            Err(error) => self.notice(error),
        }
    }

    fn fresh_feed(&self) -> Feed {
        Feed { turn_limit: self.app.config.budget.max_loop_turns, ..Feed::default() }
    }

    fn start(&mut self, text: &str) {
        self.feed.turns = 0;
        self.view.activity.clear();
        let request = match &self.session {
            None => crate::scripted_request(
                text.to_string(),
                self.script.clone(),
                self.contract.clone(),
            ),
            Some(_) => crate::scripted_request(String::new(), self.script.clone(), None).map(
                |mut request| {
                    request.follow_up = Some(text.to_string());
                    request
                },
            ),
        };
        let mut request = match request {
            Ok(request) => request,
            Err(error) => return self.notice(error),
        };
        let (sender, receiver) = channel();
        let deltas = sender.clone();
        request.watch = Some(Watch {
            on_delta: Arc::new(move |text: &str| {
                let _ = deltas.send(Live::Delta(text.to_string()));
            }),
            on_activity: Arc::new(move |activity| {
                let _ = sender.send(Live::Activity(activity));
            }),
        });
        let cancel = Arc::new(AtomicBool::new(false));
        request.cancel = Some(Arc::clone(&cancel));
        request.permission_mode = self.view.mode.flag().map(str::to_string);
        self.cancel = Some(cancel);
        self.live = Some(receiver);
        self.before = self
            .app
            .store
            .list_sessions()
            .map(|rows| rows.into_iter().map(|row| row.id).collect())
            .unwrap_or_default();
        let app = Rc::clone(&self.app);
        let session = self.session.clone();
        self.running = Some(Box::pin(async move {
            match session {
                None => app.run(request).await,
                Some(id) => app.resume(&id, request).await,
            }
        }));
        self.started = Instant::now();
        self.view.elapsed = 0;
        self.view.busy = true;
    }

    /// Stop the run. The provider kills its CLI and the run ends as a provider
    /// failure, which gives the lease back. Queued prompts return to the prompt.
    fn interrupt(&mut self) {
        let Some(cancel) = &self.cancel else { return };
        cancel.store(true, Ordering::Relaxed);
        if !self.queue.is_empty() {
            let queued: Vec<String> = self.queue.drain(..).collect();
            self.view.prompt.set(queued.join("\n"));
            self.view.queued = 0;
        }
    }

    fn notice(&mut self, text: impl ToString) {
        self.view.entries.push(Entry::Notice(text.to_string()));
    }
}

/// Whether a prompt is a slash command. Only a known one is:
/// `/var/log/app.log shows a panic` goes to the model.
fn is_command(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or("");
    first == "/exit" || COMMANDS.iter().any(|(name, ..)| *name == first)
}

/// What the provider reported spending in this session.
#[derive(Default)]
struct Spend {
    cost_usd: f64,
    input_tokens: u64,
    output_tokens: u64,
}

impl Spend {
    fn label(&self) -> String {
        let tokens = |count: u64| match count {
            0..1_000 => count.to_string(),
            _ => format!("{:.1}k", count as f64 / 1_000.0),
        };
        format!(
            "${:.2} · {} in · {} out",
            self.cost_usd,
            tokens(self.input_tokens),
            tokens(self.output_tokens)
        )
    }
}

/// Add one live report from the provider: a complete message to `view.live`,
/// or the turn's cost to the session's spend.
fn show_activity(view: &mut ChatView, spend: &mut Spend, activity: Activity) {
    match activity {
        Activity::Text(text) => {
            view.streaming.clear();
            if !text.trim().is_empty() {
                view.live.push(Entry::Assistant(text));
            }
        }
        Activity::Done { cost_usd, input_tokens, output_tokens } => {
            spend.cost_usd += cost_usd.unwrap_or(0.0);
            spend.input_tokens += input_tokens.unwrap_or(0);
            spend.output_tokens += output_tokens.unwrap_or(0);
            view.status.cost = spend.label();
        }
    }
}

/// What a BEAST file change shows instead of its one-line result: the new
/// content of a write, or the diff of a patch. `None` for any other call.
fn preview(name: &str, arguments: &Value) -> Option<String> {
    match name {
        "write_file" => {
            let added = text(arguments, "content").lines().map(|line| format!("+{line}"));
            Some(
                std::iter::once(format!("@@ {}", text(arguments, "path")))
                    .chain(added)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        }
        "apply_patch" => Some(text(arguments, "diff").to_string()).filter(|diff| !diff.is_empty()),
        _ => None,
    }
}

/// Lines a git command prints in the workspace, or none when it fails.
fn git_lines(workspace: &Path, args: &[&str]) -> Vec<String> {
    Command::new("git")
        .args(args)
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).lines().map(str::to_string).collect())
        .unwrap_or_default()
}

fn branch(workspace: &Path) -> String {
    git_lines(workspace, &["rev-parse", "--abbrev-ref", "HEAD"])
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Turns stored events into transcript entries, once each, and keeps
/// `view.activity` saying what BEAST is doing.
#[derive(Default)]
struct Feed {
    last: u64,
    /// Tool call id to the index of its entry, so the result lands on the
    /// call, and the preview that replaces a successful result.
    tools: HashMap<String, (usize, Option<String>)>,
    /// Model requests in the current run.
    turns: u32,
    /// The run's loop-turn limit, or 0 when it is not known.
    turn_limit: u32,
}

impl Feed {
    /// Returns whether any event was new.
    fn apply(&mut self, events: &[Event], view: &mut ChatView) -> bool {
        let mut fresh = false;
        let seen = self.last;
        for event in events.iter().filter(|event| event.id > seen) {
            self.last = event.id;
            fresh = true;
            self.entry(event, view);
        }
        fresh
    }

    fn entry(&mut self, event: &Event, view: &mut ChatView) {
        let payload = &event.payload;
        match event.kind.as_str() {
            "user_instruction" => view.entries.push(Entry::User(text(payload, "text").to_string())),
            "model_request" => {
                self.turns += 1;
                // A subscription CLI is named by its id; an API provider by its model.
                let provider = text(payload, "provider");
                let model = if subscription_spec(provider).is_some() {
                    provider
                } else {
                    text(payload, "model")
                };
                let limit = if self.turn_limit > 0 {
                    format!(" of {}", self.turn_limit)
                } else {
                    String::new()
                };
                view.activity = format!("asking {model} · turn {}{limit}", self.turns);
            }
            "verification" => view.activity = "verifying the work".into(),
            "model_response" => {
                // The stored reply replaces what was streamed; what a CLI showed live stays.
                view.commit_live();
                let reply = text(payload, "text").trim();
                let shown = matches!(view.entries.last(), Some(Entry::Assistant(last)) if last.trim() == reply);
                if !reply.is_empty() && !shown {
                    view.entries.push(Entry::Assistant(reply.to_string()));
                }
                let blocks = payload.pointer("/message/blocks").and_then(Value::as_array);
                for block in blocks.into_iter().flatten() {
                    if text(block, "type") == "tool_call" {
                        let name = text(block, "name");
                        let arguments = block.get("arguments").unwrap_or(&Value::Null);
                        let shown = preview(name, arguments);
                        self.tools
                            .insert(text(block, "id").to_string(), (view.entries.len(), shown));
                        view.entries.push(Entry::Tool {
                            name: name.to_string(),
                            args: summarize(arguments),
                            output: None,
                            is_error: false,
                        });
                    }
                }
                view.activity = running(view).unwrap_or_else(|| "finishing the run".into());
            }
            "tool_result" => {
                let Some((index, shown)) = self.tools.get(text(payload, "id")) else { return };
                if let Some(Entry::Tool { output, is_error, .. }) = view.entries.get_mut(*index) {
                    let failed = payload.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                    // A change shows what changed; a refusal or error shows why it did not.
                    *output = shown
                        .clone()
                        .filter(|_| !failed)
                        .or_else(|| Some(text(payload, "output").to_string()));
                    *is_error = failed;
                }
                view.activity = running(view).unwrap_or_else(|| "checking the results".into());
            }
            "budget_exhausted" => {
                view.entries.push(Entry::Notice(format!(
                    "budget exhausted: {}. Send a message to continue with a fresh budget.",
                    text(payload, "reason")
                )));
            }
            // What the run showed live comes before the failure that ended it.
            "provider_failure" if text(payload, "error").ends_with(INTERRUPTED) => {
                view.stop_live();
                view.entries
                    .push(Entry::Notice("Interrupted. What should BEAST do instead?".into()));
            }
            "provider_failure" => {
                view.stop_live();
                view.entries
                    .push(Entry::Notice(format!("provider failure: {}", text(payload, "error"))));
            }
            "stagnation" => {
                view.entries.push(Entry::Notice(format!(
                    "stalled on a repeated call: {}",
                    text(payload, "signature")
                )));
            }
            _ => {}
        }
    }
}

/// A subscription CLI chooses its own model, so it is named instead of the
/// configured model, which it never receives. BEAST drives Claude as a model;
/// another CLI still runs its own agent, and the label says so.
fn model_label(app: &App) -> String {
    match subscription_spec(&app.config.provider) {
        Some(spec) if spec.id == "claude" => "claude (subscription)".into(),
        Some(spec) => format!("{} (runs its own agent)", spec.name),
        None => app.config.model.clone(),
    }
}

/// `running name(target)` for the first tool call still waiting for its result.
fn running(view: &ChatView) -> Option<String> {
    view.entries.iter().find_map(|entry| match entry {
        Entry::Tool { name, args, output: None, .. } => {
            let target: String = args.chars().take(40).collect();
            Some(format!("running {name}({target})"))
        }
        _ => None,
    })
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The argument that names a call's target, or every argument when none does.
fn summarize(arguments: &Value) -> String {
    const LEAD: [&str; 8] =
        ["file_path", "path", "command", "pattern", "query", "url", "description", "prompt"];
    let show = |value: &Value| value.as_str().map_or_else(|| value.to_string(), str::to_string);
    match arguments {
        Value::Object(map) => LEAD
            .iter()
            .find_map(|key| map.get(*key))
            .map_or_else(|| map.values().map(show).collect::<Vec<_>>().join(", "), show),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(id: u64, kind: &str, payload: Value) -> Event {
        Event {
            id,
            session_id: "s".into(),
            ts: String::new(),
            kind: kind.into(),
            payload,
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    fn tool_run() -> Vec<Event> {
        vec![
            event(1, "user_instruction", json!({"text": "read a.rs"})),
            event(
                2,
                "model_response",
                json!({"text": "reading", "message": {"role": "assistant", "blocks": [
                    {"type": "text", "text": "reading"},
                    {"type": "tool_call", "id": "c1", "name": "read_file", "arguments": {"path": "a.rs"}}
                ]}}),
            ),
            event(
                3,
                "tool_result",
                json!({"id": "c1", "name": "read_file", "is_error": false, "output": "fn a() {}"}),
            ),
        ]
    }

    #[test]
    fn events_become_a_user_line_a_reply_and_a_tool_card_with_its_result() {
        let mut view = ChatView::default();
        assert!(Feed::default().apply(&tool_run(), &mut view));
        assert_eq!(
            view.entries,
            vec![
                Entry::User("read a.rs".into()),
                Entry::Assistant("reading".into()),
                Entry::Tool {
                    name: "read_file".into(),
                    args: "a.rs".into(),
                    output: Some("fn a() {}".into()),
                    is_error: false,
                },
            ]
        );
    }

    #[test]
    fn a_result_that_has_not_arrived_leaves_the_card_pending_and_a_replay_adds_nothing() {
        let events = tool_run();
        let (mut view, mut feed) = (ChatView::default(), Feed::default());
        assert!(feed.apply(&events[..2], &mut view));
        assert!(matches!(view.entries[2], Entry::Tool { output: None, .. }));
        assert!(feed.apply(&events, &mut view));
        assert!(!feed.apply(&events, &mut view));
        assert_eq!(view.entries.len(), 3);
    }

    #[test]
    fn a_denied_call_shows_as_an_error_card_and_stops_become_notices() {
        let mut view = ChatView::default();
        let mut feed = Feed::default();
        feed.apply(&tool_run()[..2], &mut view);
        feed.apply(
            &[
                event(3, "tool_result", json!({"id": "c1", "is_error": true, "output": "denied"})),
                event(4, "budget_exhausted", json!({"reason": "loop turn limit"})),
                event(5, "context_compiled", json!({})),
            ],
            &mut view,
        );
        assert!(
            matches!(&view.entries[2], Entry::Tool { is_error: true, output: Some(out), .. } if out == "denied")
        );
        assert_eq!(
            view.entries[3],
            Entry::Notice(
                "budget exhausted: loop turn limit. Send a message to continue with a fresh budget."
                    .into()
            )
        );
        assert_eq!(view.entries.len(), 4);
    }

    #[test]
    fn the_stored_reply_replaces_streamed_text_and_is_not_repeated_after_live_messages() {
        let mut view = ChatView { streaming: "Done so f".into(), ..ChatView::default() };
        view.live = vec![
            Entry::Assistant("Reading.".into()),
            Entry::Tool {
                name: "Read".into(),
                args: "a.rs".into(),
                output: Some("x".into()),
                is_error: false,
            },
            Entry::Assistant("Done.".into()),
        ];
        Feed::default().apply(&[event(1, "model_response", json!({"text": "Done."}))], &mut view);
        assert_eq!(view.entries.len(), 3);
        assert!(view.live.is_empty() && view.streaming.is_empty());

        let mut streamed = ChatView { streaming: "Hel".into(), ..ChatView::default() };
        Feed::default()
            .apply(&[event(1, "model_response", json!({"text": "Hello"}))], &mut streamed);
        assert_eq!(streamed.entries, vec![Entry::Assistant("Hello".into())]);
    }

    #[test]
    fn live_text_replaces_the_streaming_text_and_turn_reports_add_up() {
        let mut view = ChatView { streaming: "Rea".into(), ..ChatView::default() };
        let mut spend = Spend::default();
        show_activity(&mut view, &mut spend, Activity::Text("Reading.".into()));
        show_activity(&mut view, &mut spend, Activity::Text("  ".into()));
        assert!(view.streaming.is_empty());
        assert_eq!(view.live, vec![Entry::Assistant("Reading.".into())]);
        for _ in 0..2 {
            let done = Activity::Done {
                cost_usd: Some(0.125),
                input_tokens: Some(1_500),
                output_tokens: Some(40),
            };
            show_activity(&mut view, &mut spend, done);
        }
        assert_eq!(view.status.cost, "$0.25 · 3.0k in · 80 out");
    }

    #[test]
    fn a_write_shows_its_content_unless_beast_refused_it() {
        let call = |id: &str| {
            json!({"text": "", "message": {"role": "assistant", "blocks": [
                {"type": "tool_call", "id": id, "name": "write_file",
                 "arguments": {"path": "src/lib.rs", "content": "// hello\nfn main() {}"}}
            ]}})
        };
        let mut view = ChatView::default();
        Feed::default().apply(
            &[
                event(1, "model_response", call("w1")),
                event(
                    2,
                    "tool_result",
                    json!({"id": "w1", "is_error": false, "output": "wrote src/lib.rs"}),
                ),
                event(3, "model_response", call("w2")),
                event(
                    4,
                    "tool_result",
                    json!({"id": "w2", "is_error": true, "output": "denied: protected path"}),
                ),
            ],
            &mut view,
        );
        let output = |index: usize| match &view.entries[index] {
            Entry::Tool { output, is_error, .. } => (output.clone().unwrap_or_default(), *is_error),
            other => panic!("{other:?}"),
        };
        assert_eq!(output(0), ("@@ src/lib.rs\n+// hello\n+fn main() {}".into(), false));
        assert_eq!(output(1), ("denied: protected path".into(), true));
        assert_eq!(preview("read_file", &json!({"path": "a"})), None);
        assert_eq!(
            preview("apply_patch", &json!({"diff": "@@ -1 +1 @@"})).as_deref(),
            Some("@@ -1 +1 @@")
        );
    }

    #[test]
    fn an_interrupted_run_says_so_instead_of_reporting_a_provider_failure() {
        let mut view = ChatView::default();
        Feed::default().apply(
            &[event(
                1,
                "provider_failure",
                json!({"error": format!("provider error: {INTERRUPTED}")}),
            )],
            &mut view,
        );
        assert_eq!(
            view.entries,
            vec![Entry::Notice("Interrupted. What should BEAST do instead?".into())]
        );
    }

    #[test]
    fn the_status_says_what_beast_is_doing_at_each_step() {
        let mut view = ChatView::default();
        let mut feed = Feed { turn_limit: 12, ..Feed::default() };
        feed.apply(
            &[event(1, "model_request", json!({"provider": "claude", "model": "claude-cli"}))],
            &mut view,
        );
        assert_eq!(view.activity, "asking claude · turn 1 of 12");
        feed.apply(
            &tool_run()[1..2].iter().map(|e| Event { id: 2, ..e.clone() }).collect::<Vec<_>>(),
            &mut view,
        );
        assert_eq!(view.activity, "running read_file(a.rs)");
        feed.apply(&[event(3, "tool_result", json!({"id": "c1", "output": "x"}))], &mut view);
        assert_eq!(view.activity, "checking the results");
        let api = json!({"provider": "anthropic", "model": "claude-sonnet"});
        feed.apply(&[event(4, "model_request", api)], &mut view);
        assert_eq!(view.activity, "asking claude-sonnet · turn 2 of 12");
        feed.apply(&[event(5, "verification", json!({}))], &mut view);
        assert_eq!(view.activity, "verifying the work");
    }

    #[test]
    fn only_a_known_command_is_a_command() {
        assert!(is_command("/help"));
        assert!(is_command("/resume abc123"));
        assert!(is_command("/exit"));
        assert!(!is_command("/var/log/app.log shows a panic, why?"));
        assert!(!is_command("/helpme"));
        assert!(!is_command("fix /help text"));
    }

    #[test]
    fn arguments_show_the_target_or_else_every_value() {
        assert_eq!(summarize(&json!({"path": "a.rs", "line": 3})), "a.rs");
        assert_eq!(
            summarize(&json!({"command": "cargo test", "description": "run tests"})),
            "cargo test"
        );
        assert_eq!(summarize(&json!({"line": 3, "end": 9})), "9, 3");
        assert_eq!(summarize(&Value::Null), "");
    }
}
