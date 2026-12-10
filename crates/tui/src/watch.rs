//! Live follow mode for mission control.
//!
//! A [`Follower`] polls the `events` table of a database it opened read-only, so
//! the run that writes it does not have to cooperate. [`WatchState`] folds those
//! events into what the view shows, and [`draw_watch`] renders that state
//! without a terminal. Nothing here writes to the database.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use beast_kernel::{BeastError, Event, Result};
use beast_store::{SessionRow, Store};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::Backend;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use serde_json::Value;

/// Transcript lines kept. The oldest are dropped first.
const TRANSCRIPT_CAP: usize = 500;

/// Whether a session status is final. `running` and `pending` are not.
#[must_use]
pub fn session_over(status: &str) -> bool {
    !matches!(status, "running" | "pending")
}

/// Limits the meter compares usage with. A `run_budget` event holds the run's
/// effective budget and replaces them. A session from before that event has
/// none, so these start from the workspace config and a contract's
/// `budget_tightened` lowers them. A limit that is `None` is not shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchLimits {
    pub cost_micros: Option<u64>,
    pub tool_calls: Option<u32>,
    pub requests: Option<u32>,
}

/// What the live view shows, built only from stored events and the session row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchState {
    pub session_id: String,
    pub status: String,
    pub model: String,
    pub objective: String,
    pub event_count: usize,
    pub last_event_id: u64,
    pub transcript: Vec<String>,
    /// Tool calls the model made that have no result yet, oldest first.
    pub pending: Vec<(String, String)>,
    pub requests: u32,
    pub tool_calls: u32,
    pub cost_micros: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub limits: WatchLimits,
    /// Why the run stopped early (budget, stagnation, provider failure), if it did.
    pub stop: Option<String>,
    /// The verdict of the last `verification` event, if there was one.
    pub verdict: Option<String>,
    pub ended: bool,
}

impl WatchState {
    #[must_use]
    pub fn new(session_id: &str, limits: WatchLimits) -> Self {
        Self { session_id: session_id.into(), limits, ..Self::default() }
    }

    /// Take the status and model from the session row. `ended` follows the status.
    pub fn apply_session(&mut self, row: &SessionRow) {
        self.status.clone_from(&row.status);
        self.model.clone_from(&row.model);
        self.ended = session_over(&row.status);
    }

    /// Fold one event into the state. Events must arrive in row order.
    pub fn apply_event(&mut self, event: &Event) {
        self.event_count += 1;
        self.last_event_id = self.last_event_id.max(event.id);
        let payload = &event.payload;
        match event.kind.as_str() {
            "user_instruction" => {
                let text = str_of(payload, "text");
                if self.objective.is_empty() {
                    self.objective = text.to_string();
                }
                self.push(format!("you: {}", one_line(text, 200)));
            }
            "contract_bound" => self.lower_limits(payload),
            "run_budget" => self.set_limits(payload),
            "model_response" => self.apply_response(payload),
            "tool_result" => {
                self.tool_calls += 1;
                let id = str_of(payload, "id");
                self.pending.retain(|(pending, _)| pending != id);
                let name = str_of(payload, "name");
                let failed = payload.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                let mark = if failed { "error" } else { "ok" };
                self.push(format!("  {name} {mark}: {}", one_line(str_of(payload, "output"), 160)));
            }
            "budget_exhausted" => {
                let reason = format!("budget exhausted: {}", str_of(payload, "reason"));
                self.push(format!("stop: {reason}"));
                self.stop = Some(reason);
            }
            "stagnation" => self.stopped("stagnation: the same call repeated"),
            "delegation_denied" => self.stopped("delegation denied"),
            "provider_failure" => {
                let reason =
                    format!("provider failure: {}", one_line(str_of(payload, "error"), 160));
                self.stopped(&reason);
            }
            "verification" => {
                let verdict = str_of(payload, "verdict").to_string();
                self.push(format!("verification: {verdict}"));
                self.verdict = Some(verdict);
            }
            _ => {}
        }
    }

    fn apply_response(&mut self, payload: &Value) {
        if let Some(usage) = payload.get("usage") {
            let number = |key: &str| usage.get(key).and_then(Value::as_u64).unwrap_or(0);
            self.requests = u32::try_from(number("requests")).unwrap_or(u32::MAX);
            self.cost_micros = number("estimated_cost_micros");
            self.input_tokens = usage
                .get("actual_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| number("input_tokens_estimate"));
            self.output_tokens = usage
                .get("actual_output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| number("output_tokens_estimate"));
        }
        let reply = str_of(payload, "text").trim();
        if !reply.is_empty() {
            self.push(format!("assistant: {}", one_line(reply, 200)));
        }
        let blocks = payload.pointer("/message/blocks").and_then(Value::as_array);
        for block in blocks.into_iter().flatten() {
            if str_of(block, "type") != "tool_call" {
                continue;
            }
            let name = str_of(block, "name");
            let arguments = block.get("arguments").map(Value::to_string).unwrap_or_default();
            let shown = format!("{name} {}", one_line(&arguments, 120));
            self.push(format!("call: {shown}"));
            self.pending.push((str_of(block, "id").to_string(), shown));
        }
    }

    fn set_limits(&mut self, payload: &Value) {
        let limit = |key: &str| payload.pointer(&format!("/budget/{key}")).and_then(Value::as_u64);
        let small = |key: &str| limit(key).and_then(|value| u32::try_from(value).ok());
        self.limits = WatchLimits {
            cost_micros: limit("max_cost_micros"),
            tool_calls: small("max_tool_calls"),
            requests: small("max_requests"),
        };
    }

    fn lower_limits(&mut self, payload: &Value) {
        let tightened = payload.get("budget_tightened").and_then(Value::as_array);
        for change in tightened.into_iter().flatten() {
            let Some(to) = change.get("to").and_then(Value::as_u64) else { continue };
            match str_of(change, "field") {
                "max_cost_micros" => self.limits.cost_micros = Some(to),
                "max_tool_calls" => self.limits.tool_calls = u32::try_from(to).ok(),
                "max_requests" => self.limits.requests = u32::try_from(to).ok(),
                _ => {}
            }
        }
    }

    fn stopped(&mut self, reason: &str) {
        self.push(format!("stop: {reason}"));
        self.stop = Some(reason.to_string());
    }

    fn push(&mut self, line: String) {
        self.transcript.push(line);
        // shortcut: Vec::remove(0) is O(n) on a 500-line cap, upgrade to a VecDeque if the cap grows.
        if self.transcript.len() > TRANSCRIPT_CAP {
            self.transcript.remove(0);
        }
    }

    /// The call the run is waiting on, or `None` when no call is open.
    #[must_use]
    pub fn current_tool(&self) -> Option<&str> {
        self.pending.first().map(|(_, shown)| shown.as_str())
    }

    /// One line for the end of a follow: status, verdict, and any stop reason.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut line = format!(
            "session {} ended: status {}  verdict {}  events {}",
            self.session_id,
            self.status,
            self.verdict.as_deref().unwrap_or("none recorded"),
            self.event_count
        );
        if let Some(stop) = &self.stop {
            line.push_str(&format!("  ({stop})"));
        }
        line
    }
}

fn str_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The first line of `text`, cut to `max` characters.
fn one_line(text: &str, max: usize) -> String {
    let first = text.lines().next().unwrap_or("").trim();
    if first.chars().count() > max {
        let cut: String = first.chars().take(max).collect();
        format!("{cut}...")
    } else {
        first.to_string()
    }
}

/// Micro-dollars as `$d.dddddd`, with integer arithmetic.
fn dollars(micros: u64) -> String {
    format!("${}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// `used`, with ` of limit` and a bar when a limit is known.
fn meter(used: u64, limit: Option<u64>, shown: &str, limit_shown: &str) -> String {
    let Some(limit) = limit.filter(|limit| *limit > 0) else { return shown.to_string() };
    let filled = usize::try_from((used.min(limit) * 10) / limit).unwrap_or(10);
    format!("{shown} of {limit_shown} [{}{}]", "#".repeat(filled), "-".repeat(10 - filled))
}

/// The usage lines the header shows, as text.
#[must_use]
pub fn meter_lines(state: &WatchState) -> Vec<String> {
    let limits = &state.limits;
    vec![
        format!(
            "cost (estimate) {}",
            meter(
                state.cost_micros,
                limits.cost_micros,
                &dollars(state.cost_micros),
                &limits.cost_micros.map(dollars).unwrap_or_default()
            )
        ),
        format!(
            "requests {}   tool calls {}   tokens in {} out {}",
            meter(
                u64::from(state.requests),
                limits.requests.map(u64::from),
                &state.requests.to_string(),
                &limits.requests.unwrap_or(0).to_string()
            ),
            meter(
                u64::from(state.tool_calls),
                limits.tool_calls.map(u64::from),
                &state.tool_calls.to_string(),
                &limits.tool_calls.unwrap_or(0).to_string()
            ),
            state.input_tokens,
            state.output_tokens
        ),
    ]
}

/// Render the live view. Pure over `state`: it reads no clock, store or terminal.
///
/// The transcript pane shows the newest lines that fit.
pub fn draw_watch(frame: &mut Frame, state: &WatchState) {
    let chunks =
        Layout::vertical([Constraint::Length(8), Constraint::Min(3), Constraint::Length(1)])
            .split(frame.area());
    let live = if state.ended { "ended" } else { "following" };
    let mut header = vec![
        Line::from(Span::styled(
            format!("BEAST  {}  ({live})", state.session_id),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "status {}   verdict {}   model {}",
            state.status,
            state.verdict.as_deref().unwrap_or("pending"),
            state.model
        )),
        Line::from(format!("tool: {}", state.current_tool().unwrap_or("(none running)"))),
        Line::from(format!("stop: {}", state.stop.as_deref().unwrap_or("(none)"))),
    ];
    header.extend(meter_lines(state).into_iter().map(Line::from));
    let top = Paragraph::new(header).block(Block::default().title("watch").borders(Borders::ALL));
    let rows = usize::from(chunks[1].height.saturating_sub(2));
    let tail = state.transcript.len().saturating_sub(rows);
    let lines: Vec<Line> =
        state.transcript[tail..].iter().map(|line| Line::from(line.as_str())).collect();
    let title = format!("transcript  {} events", state.event_count);
    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(top, chunks[0]);
    frame.render_widget(body, chunks[1]);
    frame.render_widget(Paragraph::new("q quits; the run is not touched"), chunks[2]);
}

/// Events read in one poll, and the session row read before them.
#[derive(Clone, Debug)]
pub struct Batch {
    pub events: Vec<Event>,
    pub session: SessionRow,
}

impl Batch {
    /// Whether the session had ended when this batch was read.
    #[must_use]
    pub fn ended(&self) -> bool {
        session_over(&self.session.status)
    }
}

/// Reads new events of one session from a read-only store.
pub struct Follower {
    store: Store,
    session_id: String,
    after: u64,
}

impl Follower {
    #[must_use]
    pub fn new(store: Store, session_id: &str) -> Self {
        Self { store, session_id: session_id.into(), after: 0 }
    }

    /// Read what was added since the last call.
    ///
    /// The status is read before the events. The engine writes the final status
    /// after its last event, so a batch whose status is final holds every event
    /// of the run and nothing more can follow.
    ///
    /// # Errors
    /// When the session does not exist or the database cannot be read.
    // shortcut: one query per interval, no data_version or file watch; upgrade if idle polling cost shows up.
    pub fn poll(&mut self) -> Result<Batch> {
        let session = self.store.session(&self.session_id)?;
        let events = self.store.events_after(&self.session_id, self.after)?;
        if let Some(last) = events.last() {
            self.after = last.id;
        }
        Ok(Batch { session, events })
    }
}

/// The ids of every session in the store, for [`wait_for_new_session`].
///
/// # Errors
/// When the database cannot be read.
pub fn session_ids(store: &Store) -> Result<Vec<String>> {
    Ok(store.list_sessions()?.into_iter().map(|row| row.id).collect())
}

/// Wait for a session whose id is not in `known`, and return its id.
///
/// Returns `None` when `timeout` passes first.
///
/// # Errors
/// When the database cannot be read.
pub fn wait_for_new_session(
    store: &Store,
    known: &[String],
    interval: Duration,
    timeout: Option<Duration>,
) -> Result<Option<String>> {
    let start = Instant::now();
    loop {
        if let Some(id) = session_ids(store)?.into_iter().find(|id| !known.contains(id)) {
            return Ok(Some(id));
        }
        if timeout.is_some_and(|limit| start.elapsed() >= limit) {
            return Ok(None);
        }
        std::thread::sleep(interval);
    }
}

/// How [`follow_lines`] prints an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFormat {
    /// `<id> <ts> <kind> <summary>`
    Plain,
    /// The whole event as one JSON object.
    JsonLines,
}

/// One event as one output line, without a trailing newline.
#[must_use]
pub fn event_line(event: &Event, format: LineFormat) -> String {
    match format {
        LineFormat::JsonLines => serde_json::to_string(event).unwrap_or_default(),
        LineFormat::Plain => {
            let payload = &event.payload;
            let summary = match event.kind.as_str() {
                "user_instruction" => one_line(str_of(payload, "text"), 120),
                "model_response" => format!(
                    "{} [tool_calls {}]",
                    one_line(str_of(payload, "text"), 120),
                    payload.get("tool_calls").and_then(Value::as_u64).unwrap_or(0)
                ),
                "tool_result" => format!(
                    "{} exit_code {}",
                    str_of(payload, "name"),
                    payload.get("exit_code").and_then(Value::as_i64).unwrap_or(0)
                ),
                "budget_exhausted" => str_of(payload, "reason").to_string(),
                "verification" => str_of(payload, "verdict").to_string(),
                _ => String::new(),
            };
            format!("{} {} {} {}", event.id, event.ts, event.kind, summary).trim_end().to_string()
        }
    }
}

/// How a follow ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowEnd {
    pub status: String,
    pub events: usize,
    pub timed_out: bool,
}

/// Print each new event as a line until the session ends or `timeout` passes.
///
/// A session that already ended prints all its events and returns at once.
/// `out` is flushed after every batch, so a pipe sees events as they arrive.
///
/// # Errors
/// When the database cannot be read or `out` cannot be written.
pub fn follow_lines<W: Write>(
    follower: &mut Follower,
    out: &mut W,
    format: LineFormat,
    interval: Duration,
    timeout: Option<Duration>,
) -> Result<FollowEnd> {
    let start = Instant::now();
    let mut events = 0;
    loop {
        let batch = follower.poll()?;
        for event in &batch.events {
            writeln!(out, "{}", event_line(event, format)).map_err(BeastError::from)?;
        }
        out.flush().map_err(BeastError::from)?;
        events += batch.events.len();
        if batch.ended() {
            return Ok(FollowEnd { status: batch.session.status, events, timed_out: false });
        }
        if timeout.is_some_and(|limit| start.elapsed() >= limit) {
            return Ok(FollowEnd { status: batch.session.status, events, timed_out: true });
        }
        std::thread::sleep(interval);
    }
}

/// Whether `key` asks to leave the view: `q`, Escape or Ctrl-C.
#[must_use]
pub fn is_quit_key(key: &KeyEvent) -> bool {
    key.kind != KeyEventKind::Release
        && (matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
            || (key.code == KeyCode::Char('c') && key.modifiers == KeyModifiers::CONTROL))
}

/// Draw, poll, and repeat until the session ends or `next_key` reports a quit key.
///
/// `next_key` waits up to the given time for one key and returns it, which
/// paces the loop. The terminal runner passes a closure over
/// `crossterm::event::poll`; a test passes one that never blocks. The final
/// state is drawn once more before the loop returns.
///
/// # Errors
/// When the database cannot be read or the terminal cannot be drawn.
pub fn watch_loop<B, F>(
    terminal: &mut Terminal<B>,
    follower: &mut Follower,
    mut state: WatchState,
    interval: Duration,
    mut next_key: F,
) -> Result<WatchState>
where
    B: Backend,
    F: FnMut(Duration) -> io::Result<Option<KeyEvent>>,
{
    loop {
        let batch = follower.poll()?;
        state.apply_session(&batch.session);
        for event in &batch.events {
            state.apply_event(event);
        }
        terminal
            .draw(|frame| draw_watch(frame, &state))
            .map_err(|error| BeastError::Io(io::Error::other(error.to_string())))?;
        if batch.ended() {
            return Ok(state);
        }
        if let Some(key) = next_key(interval)? {
            if is_quit_key(&key) {
                return Ok(state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beast_store::db_path;
    use ratatui::backend::TestBackend;
    use serde_json::json;

    fn event(id: u64, kind: &str, payload: Value) -> Event {
        Event {
            id,
            session_id: "s1".into(),
            ts: "t".into(),
            kind: kind.into(),
            payload,
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    fn call_reply(id: &str, cost: u64) -> Value {
        json!({
            "text": "reading",
            "tool_calls": 1,
            "message": {"blocks": [
                {"type": "tool_call", "id": id, "name": "read_file", "arguments": {"path": "a.rs"}}
            ]},
            "usage": {"requests": 2, "estimated_cost_micros": cost, "input_tokens_estimate": 90,
                      "output_tokens_estimate": 10},
        })
    }

    fn render(state: &WatchState) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| draw_watch(frame, state)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content
            .chunks(usize::from(buffer.area.width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn reducer_tracks_the_open_call_cost_stop_and_verdict() {
        let limits = WatchLimits { cost_micros: Some(5_000_000), ..WatchLimits::default() };
        let mut state = WatchState::new("s1", limits);
        state.apply_event(&event(1, "user_instruction", json!({"text": "fix add\nmore"})));
        assert_eq!(state.objective, "fix add\nmore");
        state.apply_event(&event(2, "model_response", call_reply("c1", 1_250_000)));
        assert_eq!(state.current_tool(), Some("read_file {\"path\":\"a.rs\"}"));
        assert_eq!((state.requests, state.cost_micros, state.input_tokens), (2, 1_250_000, 90));
        state.apply_event(&event(
            3,
            "tool_result",
            json!({"id": "c1", "name": "read_file", "output": "fn add", "is_error": false}),
        ));
        assert_eq!(state.current_tool(), None);
        assert_eq!(state.tool_calls, 1);
        state.apply_event(&event(4, "budget_exhausted", json!({"reason": "loop turn limit"})));
        assert_eq!(state.stop.as_deref(), Some("budget exhausted: loop turn limit"));
        assert_eq!(state.verdict, None);
        state.apply_event(&event(5, "verification", json!({"verdict": "incomplete", "checks": 0})));
        assert_eq!(state.verdict.as_deref(), Some("incomplete"));
        assert_eq!((state.event_count, state.last_event_id), (5, 5));
        assert!(state.transcript.iter().any(|line| line == "call: read_file {\"path\":\"a.rs\"}"));
        // Events of an unknown kind count but change nothing else.
        let before = state.transcript.len();
        state.apply_event(&event(6, "context_compiled", json!({})));
        assert_eq!((state.event_count, state.transcript.len()), (6, before));
    }

    #[test]
    fn a_contract_lowers_the_limits_and_the_transcript_is_capped() {
        let mut state =
            WatchState::new("s1", WatchLimits { tool_calls: Some(40), ..WatchLimits::default() });
        state.apply_event(&event(
            1,
            "contract_bound",
            json!({"budget_tightened": [
            {"field": "max_tool_calls", "from": 40, "to": 2},
            {"field": "max_cost_micros", "from": 5_000_000, "to": 100}]}),
        ));
        assert_eq!((state.limits.tool_calls, state.limits.cost_micros), (Some(2), Some(100)));
        for id in 0..(TRANSCRIPT_CAP as u64 + 20) {
            state.apply_event(&event(
                id + 2,
                "user_instruction",
                json!({"text": format!("m{id}")}),
            ));
        }
        assert_eq!(state.transcript.len(), TRANSCRIPT_CAP);
        assert_eq!(state.transcript.last().map(String::as_str), Some("you: m519"));
    }

    #[test]
    fn the_run_budget_event_sets_the_limits_and_old_sessions_keep_the_config() {
        let config = WatchLimits { cost_micros: Some(9), tool_calls: Some(40), requests: Some(40) };
        let mut old = WatchState::new("s1", config.clone());
        old.apply_event(&event(1, "user_instruction", json!({"text": "t"})));
        assert_eq!(old.limits, config);
        let mut state = WatchState::new("s2", config);
        state.apply_event(&event(
            1,
            "run_budget",
            json!({"budget": {"max_cost_micros": 700, "max_tool_calls": 3, "max_requests": 5}}),
        ));
        let want = WatchLimits { cost_micros: Some(700), tool_calls: Some(3), requests: Some(5) };
        assert_eq!(state.limits, want);
    }

    #[test]
    fn rendering_shows_the_tool_meter_stop_and_verdict_without_a_terminal() {
        let limits =
            WatchLimits { cost_micros: Some(5_000_000), tool_calls: Some(40), requests: Some(40) };
        let mut state = WatchState::new("session-live", limits);
        state.status = "running".into();
        state.apply_event(&event(1, "model_response", call_reply("c1", 2_500_000)));
        let text = render(&state);
        assert!(text.contains("session-live") && text.contains("following"), "{text}");
        assert!(text.contains("tool: read_file"), "{text}");
        assert!(text.contains("$2.500000 of $5.000000 [#####-----]"), "{text}");
        assert!(text.contains("verdict pending"), "{text}");
        // The request and tool-call meters were once cut off by a short header.
        assert!(text.contains("tool calls 0 of 40 [----------]"), "{text}");
        state.apply_event(&event(
            2,
            "tool_result",
            json!({"id": "c1", "name": "read_file", "output": "ok"}),
        ));
        state.apply_event(&event(
            3,
            "budget_exhausted",
            json!({"reason": "request limit 2 reached"}),
        ));
        state.apply_event(&event(4, "verification", json!({"verdict": "verified"})));
        state.ended = true;
        state.status = "verified".into();
        let text = render(&state);
        assert!(text.contains("ended") && text.contains("verdict verified"), "{text}");
        assert!(text.contains("tool: (none running)"), "{text}");
        assert!(text.contains("stop: budget exhausted: request limit 2 reached"), "{text}");
        assert!(!text.contains('%'), "{text}");
    }

    #[test]
    fn the_transcript_pane_shows_the_newest_lines_that_fit() {
        let mut state = WatchState::new("s", WatchLimits::default());
        for id in 0..60 {
            state.apply_event(&event(
                id + 1,
                "user_instruction",
                json!({"text": format!("line-{id:02}")}),
            ));
        }
        let text = render(&state);
        assert!(text.contains("line-59") && !text.contains("line-00"), "{text}");
    }

    #[test]
    fn plain_and_json_lines_print_one_line_per_event() {
        let reply = event(7, "model_response", call_reply("c1", 0));
        assert_eq!(
            event_line(&reply, LineFormat::Plain),
            "7 t model_response reading [tool_calls 1]"
        );
        let json: Value = serde_json::from_str(&event_line(&reply, LineFormat::JsonLines)).unwrap();
        assert_eq!((json["id"].as_u64(), json["kind"].as_str()), (Some(7), Some("model_response")));
        assert_eq!(
            event_line(&event(8, "context_compiled", json!({})), LineFormat::Plain),
            "8 t context_compiled"
        );
    }

    fn session_row(status: &str) -> SessionRow {
        SessionRow {
            id: "s1".into(),
            created_at: "t".into(),
            updated_at: "t".into(),
            provider: "mock".into(),
            model: "m".into(),
            status: status.into(),
            workspace: "w".into(),
            parent_id: None,
        }
    }

    /// A writer thread appends events with pauses and ends the session; the
    /// follower reads them from a second, read-only connection.
    fn live_run(dir: &std::path::Path) -> (Store, std::thread::JoinHandle<()>) {
        let path = db_path(dir);
        let writer = Store::open(&path).unwrap();
        writer.create_session(&session_row("running")).unwrap();
        let reader = Store::open_read_only(&path).unwrap();
        let handle = std::thread::spawn(move || {
            for index in 0..4 {
                std::thread::sleep(Duration::from_millis(40));
                writer
                    .append_event("s1", "user_instruction", json!({"text": format!("e{index}")}))
                    .unwrap();
            }
            writer.append_event("s1", "verification", json!({"verdict": "verified"})).unwrap();
            writer.update_session("s1", "verified", "m", "mock").unwrap();
        });
        (reader, handle)
    }

    #[test]
    fn follow_lines_prints_events_in_order_and_returns_when_the_session_ends() {
        let dir = tempfile::tempdir().unwrap();
        let (reader, writer) = live_run(dir.path());
        let mut follower = Follower::new(reader, "s1");
        let mut out = Vec::new();
        let end = follow_lines(
            &mut follower,
            &mut out,
            LineFormat::Plain,
            Duration::from_millis(10),
            Some(Duration::from_secs(20)),
        )
        .unwrap();
        writer.join().unwrap();
        assert_eq!(end, FollowEnd { status: "verified".into(), events: 5, timed_out: false });
        let text = String::from_utf8(out).unwrap();
        let kinds: Vec<&str> = text.lines().map(|line| line.split(' ').nth(2).unwrap()).collect();
        assert_eq!(
            kinds,
            ["user_instruction"; 4].iter().chain(&["verification"]).copied().collect::<Vec<_>>()
        );
        assert!(text.lines().next().unwrap().ends_with("e0"), "{text}");
    }

    #[test]
    fn follow_lines_times_out_on_a_session_that_never_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let writer = Store::open(&path).unwrap();
        writer.create_session(&session_row("running")).unwrap();
        let mut follower = Follower::new(Store::open_read_only(&path).unwrap(), "s1");
        let mut out = Vec::new();
        let end = follow_lines(
            &mut follower,
            &mut out,
            LineFormat::Plain,
            Duration::from_millis(5),
            Some(Duration::from_millis(30)),
        )
        .unwrap();
        assert!(end.timed_out && end.events == 0 && end.status == "running");
        assert!(Follower::new(Store::open_read_only(&path).unwrap(), "missing").poll().is_err());
    }

    #[test]
    fn a_new_session_is_found_and_the_loop_draws_until_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let first = Store::open(&path).unwrap();
        let known = vec![];
        let reader = Store::open_read_only(&path).unwrap();
        assert_eq!(
            wait_for_new_session(
                &reader,
                &known,
                Duration::from_millis(5),
                Some(Duration::from_millis(20))
            )
            .unwrap(),
            None
        );
        drop(first);
        let (reader, writer) = live_run(dir.path());
        let id = wait_for_new_session(
            &reader,
            &known,
            Duration::from_millis(5),
            Some(Duration::from_secs(20)),
        )
        .unwrap();
        assert_eq!(id.as_deref(), Some("s1"));
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        let mut follower = Follower::new(reader, "s1");
        let state = watch_loop(
            &mut terminal,
            &mut follower,
            WatchState::new("s1", WatchLimits::default()),
            Duration::from_millis(10),
            |wait| {
                std::thread::sleep(wait);
                Ok(None)
            },
        )
        .unwrap();
        writer.join().unwrap();
        assert!(state.ended && state.verdict.as_deref() == Some("verified"));
        assert_eq!(state.event_count, 5);
        assert!(state.summary().contains("status verified"), "{}", state.summary());
        let last = terminal.backend().buffer().clone();
        let text: String = last.content.iter().map(|cell| cell.symbol()).collect();
        assert!(text.contains("verdict verified"), "{text}");
    }

    #[test]
    fn a_quit_key_leaves_a_running_session_without_touching_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(dir.path());
        let writer = Store::open(&path).unwrap();
        writer.create_session(&session_row("running")).unwrap();
        let mut follower = Follower::new(Store::open_read_only(&path).unwrap(), "s1");
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        let q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        let mut keys = vec![None, Some(q)].into_iter();
        let state = watch_loop(
            &mut terminal,
            &mut follower,
            WatchState::new("s1", WatchLimits::default()),
            Duration::from_millis(1),
            |_| Ok(keys.next().unwrap()),
        )
        .unwrap();
        assert!(!state.ended);
        assert_eq!(writer.session("s1").unwrap().status, "running");
        assert!(writer.events("s1").unwrap().is_empty());
    }
}
