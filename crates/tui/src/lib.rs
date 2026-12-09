//! Mission control.
//!
//! The view is built from session records. It does not invent a progress percentage.

mod chat;
mod markdown;
mod prompt;
mod watch;
pub use chat::{
    draw_chat, handle_chat_key, handle_chat_mouse, handle_chat_paste, ChatAction, ChatView, Entry,
    MenuItem, Mode, Status, COMMANDS,
};
pub use prompt::Prompt;
pub use watch::{
    draw_watch, event_line, follow_lines, is_quit_key, meter_lines, session_ids, session_over,
    wait_for_new_session, watch_loop, Batch, FollowEnd, Follower, LineFormat, WatchLimits,
    WatchState,
};

use beast_runtime::Cockpit;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

/// Pane highlighted by the mission-control loop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pane {
    #[default]
    Events,
    Work,
}

impl Pane {
    fn toggle(self) -> Self {
        match self {
            Self::Events => Self::Work,
            Self::Work => Self::Events,
        }
    }
}

/// Scroll offset, selected pane, search query, and quit flag for the mission-control loop.
///
/// `query` is empty until the operator searches. `searching` is true only while
/// character keys append to that query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MissionView {
    pub scroll: u16,
    pub pane: Pane,
    pub quit: bool,
    pub query: String,
    pub searching: bool,
}

/// Apply one key to the mission view.
///
/// `/` enters search. While searching, character keys append to the query, Backspace
/// deletes one character, Enter leaves search and keeps the query, and Escape clears
/// the query and leaves search. `q` quits only when search is closed; during search
/// it is a query character. `j` and Down scroll down. `k` and Up scroll up. `g` and
/// Home set scroll to 0. `G` and End set scroll to [`u16::MAX`]. Ctrl-d adds 10 to
/// scroll and Ctrl-u subtracts 10, both with saturating arithmetic. Plain `d` and `u`
/// do nothing. Tab switches pane. Those navigation keys apply only when search is
/// closed. During search, Ctrl-d, Ctrl-u, Home, and End do not change the query,
/// scroll, or quit. Any other key, including a key release, leaves the view unchanged.
#[must_use]
pub fn handle_key(mut state: MissionView, key: KeyEvent) -> MissionView {
    if key.kind == KeyEventKind::Release {
        return state;
    }
    if state.searching {
        if is_page_key(&key) {
            return state;
        }
        match key.code {
            KeyCode::Char(ch) => state.query.push(ch),
            KeyCode::Backspace => {
                let _ = state.query.pop();
            }
            KeyCode::Enter => state.searching = false,
            KeyCode::Esc => {
                state.query.clear();
                state.searching = false;
            }
            _ => {}
        }
        return state;
    }
    if key.code == KeyCode::Char('d') && key.modifiers == KeyModifiers::CONTROL {
        state.scroll = state.scroll.saturating_add(10);
        return state;
    }
    if key.code == KeyCode::Char('u') && key.modifiers == KeyModifiers::CONTROL {
        state.scroll = state.scroll.saturating_sub(10);
        return state;
    }
    match key.code {
        KeyCode::Char('q') => state.quit = true,
        KeyCode::Char('j') | KeyCode::Down => state.scroll = state.scroll.saturating_add(1),
        KeyCode::Char('k') | KeyCode::Up => state.scroll = state.scroll.saturating_sub(1),
        KeyCode::Char('g') | KeyCode::Home => state.scroll = 0,
        KeyCode::Char('G') | KeyCode::End => state.scroll = u16::MAX,
        KeyCode::Tab => state.pane = state.pane.toggle(),
        KeyCode::Char('/') => state.searching = true,
        _ => {}
    }
    state
}

fn is_page_key(key: &KeyEvent) -> bool {
    key.modifiers == KeyModifiers::CONTROL
        && matches!(key.code, KeyCode::Char('d') | KeyCode::Char('u'))
}

#[must_use]
pub fn cockpit_text(cockpit: &Cockpit) -> String {
    let mut lines = vec![
        format!("BEAST  session {}", cockpit.session_id),
        format!("agent {}  status {}  verdict {}", cockpit.agent, cockpit.status, cockpit.verdict),
        format!("objective: {}", cockpit.objective),
        cockpit.usage_line.clone(),
        "files:".into(),
    ];
    if cockpit.files.is_empty() {
        lines.push("  (none)".into());
    } else {
        lines.extend(cockpit.files.iter().map(|file| format!("  {file}")));
    }
    lines.push("unresolved:".into());
    if cockpit.unresolved.is_empty() {
        lines.push("  (none)".into());
    } else {
        lines.extend(cockpit.unresolved.iter().map(|item| format!("  {item}")));
    }
    lines.push("events:".into());
    lines.extend(cockpit.events.iter().map(|event| format!("  {event}")));
    lines.join("\n")
}

pub fn draw(frame: &mut Frame, cockpit: &Cockpit) {
    let chunks =
        Layout::vertical([Constraint::Length(5), Constraint::Min(3), Constraint::Length(5)])
            .split(frame.area());
    let header = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("BEAST  {}", cockpit.session_id),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "agent {}   status {}   verdict {}",
            cockpit.agent, cockpit.status, cockpit.verdict
        )),
        Line::from(format!("objective: {}", cockpit.objective)),
        Line::from(cockpit.usage_line.clone()),
    ])
    .block(Block::default().title("mission").borders(Borders::ALL));
    let events = Paragraph::new(
        cockpit.events.iter().map(|event| Line::from(event.as_str())).collect::<Vec<_>>(),
    )
    .wrap(Wrap { trim: false })
    .block(Block::default().title("events").borders(Borders::ALL));
    let mut lower = Vec::new();
    lower.push(Line::from("files"));
    if cockpit.files.is_empty() {
        lower.push(Line::from("  (none)"));
    }
    for file in &cockpit.files {
        lower.push(Line::from(format!("  {file}")));
    }
    lower.push(Line::from("unresolved"));
    if cockpit.unresolved.is_empty() {
        lower.push(Line::from("  (none)"));
    }
    for item in &cockpit.unresolved {
        lower.push(Line::from(format!("  {item}")));
    }
    let side = Paragraph::new(lower).block(Block::default().title("work").borders(Borders::ALL));
    frame.render_widget(header, chunks[0]);
    frame.render_widget(events, chunks[1]);
    frame.render_widget(side, chunks[2]);
}

/// Render the cockpit plus the scroll position stored on `view`.
///
/// The drawn offset is that scroll, limited to the events that do not fit.
/// With no events the drawn offset stays 0. An empty query draws every event.
/// A query draws only the events [`find_events`] would select, and the events pane
/// title includes that query. No match draws `(none)`.
pub fn draw_mission(frame: &mut Frame, cockpit: &Cockpit, view: &MissionView) {
    let chunks =
        Layout::vertical([Constraint::Length(5), Constraint::Min(3), Constraint::Length(5)])
            .split(frame.area());
    let header = Paragraph::new(header_lines(cockpit))
        .block(Block::default().title("mission").borders(Borders::ALL));
    let (lines, event_count) = mission_events(cockpit, view.query.as_str());
    let scroll = shown_scroll(event_count, view.scroll, content_rows(chunks[1]));
    let events = Paragraph::new(lines)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false })
        .block(pane_block(events_title(scroll, view.query.as_str()), view.pane == Pane::Events));
    let side = Paragraph::new(work_lines(cockpit))
        .wrap(Wrap { trim: false })
        .block(pane_block("work".to_string(), view.pane == Pane::Work));
    frame.render_widget(header, chunks[0]);
    frame.render_widget(events, chunks[1]);
    frame.render_widget(side, chunks[2]);
}

fn content_rows(area: Rect) -> u16 {
    Block::default().borders(Borders::ALL).inner(area).height
}

/// Scroll position taken from the view. An empty event list cannot move, so it stays 0.
fn shown_scroll(event_count: usize, requested: u16, inner_rows: u16) -> u16 {
    if event_count == 0 {
        return 0;
    }
    let lines = u16::try_from(event_count).unwrap_or(u16::MAX);
    requested.min(lines.saturating_sub(inner_rows))
}

fn header_lines(cockpit: &Cockpit) -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled(
            format!("BEAST  {}", cockpit.session_id),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "agent {}   status {}   verdict {}",
            cockpit.agent, cockpit.status, cockpit.verdict
        )),
        Line::from(format!("objective: {}", cockpit.objective)),
        Line::from(cockpit.usage_line.clone()),
    ]
}

fn event_lines(cockpit: &Cockpit) -> Vec<Line<'_>> {
    cockpit.events.iter().map(|event| Line::from(event.as_str())).collect()
}

/// Events the mission pane draws, and how many of them can scroll.
///
/// An empty query keeps every event. A query keeps the indexes [`find_events`]
/// would select. No match is one `(none)` line and a scroll length of 0.
fn mission_events<'a>(cockpit: &'a Cockpit, query: &str) -> (Vec<Line<'a>>, usize) {
    if query.is_empty() {
        return (event_lines(cockpit), cockpit.events.len());
    }
    let hits = find_events(cockpit, query);
    let count = hits.len();
    if hits.is_empty() {
        return (vec![Line::from("(none)")], 0);
    }
    let lines = hits.into_iter().map(|index| Line::from(cockpit.events[index].as_str())).collect();
    (lines, count)
}

fn events_title(scroll: u16, query: &str) -> String {
    if query.is_empty() {
        format!("events  scroll {scroll}")
    } else {
        format!("events  scroll {scroll}  {query}")
    }
}

fn work_lines(cockpit: &Cockpit) -> Vec<Line<'static>> {
    let mut lower = Vec::new();
    lower.push(Line::from("files"));
    if cockpit.files.is_empty() {
        lower.push(Line::from("  (none)"));
    }
    for file in &cockpit.files {
        lower.push(Line::from(format!("  {file}")));
    }
    lower.push(Line::from("unresolved"));
    if cockpit.unresolved.is_empty() {
        lower.push(Line::from("  (none)"));
    }
    for item in &cockpit.unresolved {
        lower.push(Line::from(format!("  {item}")));
    }
    lower
}

fn pane_block(title: impl Into<Line<'static>>, selected: bool) -> Block<'static> {
    let style = if selected {
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    Block::default().title(title).borders(Borders::ALL).border_style(style)
}

/// Render `cockpit.events` in order, numbered from 1, with the selected index visible.
///
/// An empty list renders `(none)` and shows selection 0, so a non-zero index is ignored.
/// A selection past the last event is clamped to that event. Only the events on `cockpit`
/// are drawn.
pub fn draw_timeline(frame: &mut Frame, cockpit: &Cockpit, selected: usize) {
    let selected = shown_selection(cockpit.events.len(), selected);
    let title = format!("timeline  selected {selected}");
    let body = Paragraph::new(timeline_lines(cockpit, selected))
        .wrap(Wrap { trim: false })
        .block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(body, frame.area());
}

/// Move one step along the event list and clamp to the last event.
///
/// `down` moves toward the end. An index that is still past the end after the step
/// becomes the last event. An empty list stays at 0.
#[must_use]
pub fn timeline_selection(len: usize, selected: usize, down: bool) -> usize {
    if len == 0 {
        return 0;
    }
    let next = if down { selected.saturating_add(1) } else { selected.saturating_sub(1) };
    shown_selection(len, next)
}

/// Indexes of `cockpit.events` whose text contains `query`.
///
/// Matching is case-sensitive and does not add events. An empty query matches nothing.
#[must_use]
pub fn find_events(cockpit: &Cockpit, query: &str) -> Vec<usize> {
    if query.is_empty() {
        return Vec::new();
    }
    cockpit
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| event.contains(query).then_some(index))
        .collect()
}

/// Render the events `find_events` would select, numbered from their original index.
///
/// Numbers start at 1. An empty query or no match renders `(none)`.
/// Only events already on `cockpit` are drawn.
pub fn draw_find(frame: &mut Frame, cockpit: &Cockpit, query: &str) {
    let hits = find_events(cockpit, query);
    let body = Paragraph::new(find_lines(cockpit, &hits))
        .wrap(Wrap { trim: false })
        .block(Block::default().title("find").borders(Borders::ALL));
    frame.render_widget(body, frame.area());
}

fn find_lines(cockpit: &Cockpit, hits: &[usize]) -> Vec<Line<'static>> {
    if hits.is_empty() {
        return vec![Line::from("(none)")];
    }
    hits.iter()
        .map(|index| {
            let number = index + 1;
            let event = &cockpit.events[*index];
            Line::from(format!("{number}. {event}"))
        })
        .collect()
}

/// Index of an event the timeline can show. Empty stays 0. Past the end stays on the last event.
fn shown_selection(len: usize, selected: usize) -> usize {
    if len == 0 {
        0
    } else {
        selected.min(len.saturating_sub(1))
    }
}

fn timeline_lines(cockpit: &Cockpit, selected: usize) -> Vec<Line<'static>> {
    if cockpit.events.is_empty() {
        return vec![Line::from("(none)")];
    }
    let mut lines = Vec::with_capacity(cockpit.events.len());
    for (index, event) in cockpit.events.iter().enumerate() {
        let number = index + 1;
        let marker = if index == selected { '>' } else { ' ' };
        let text = format!("{marker} {number}. {event}");
        let style = if index == selected {
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::from(Span::styled(text, style)));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::{
        cockpit_text, draw, draw_find, draw_mission, draw_timeline, find_events, handle_key,
        timeline_selection, MissionView, Pane,
    };
    use beast_runtime::Cockpit;
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn sample() -> Cockpit {
        Cockpit {
            session_id: "session-123".into(),
            status: "verified".into(),
            objective: "fix add".into(),
            verdict: "verified".into(),
            events: vec!["user_instruction abcd1234".into()],
            usage_line: "4 events".into(),
            files: vec!["demo.py".into()],
            unresolved: vec![],
            agent: "primary".into(),
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::CONTROL)
    }

    fn render_mission(cockpit: &Cockpit, view: &MissionView) -> String {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw_mission(frame, cockpit, view)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content.iter().map(|cell| cell.symbol()).collect()
    }

    fn render_timeline(cockpit: &Cockpit, selected: usize) -> String {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw_timeline(frame, cockpit, selected)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content.iter().map(|cell| cell.symbol()).collect()
    }

    fn render_find(cockpit: &Cockpit, query: &str) -> String {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw_find(frame, cockpit, query)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content.iter().map(|cell| cell.symbol()).collect()
    }

    fn two_events() -> Cockpit {
        let mut cockpit = sample();
        cockpit.events.push("second-event-fixture".into());
        cockpit
    }

    #[test]
    fn text_cockpit_uses_real_fields() {
        let text = cockpit_text(&sample());
        assert!(text.contains("session-123"));
        assert!(text.contains("verified"));
        assert!(text.contains("demo.py"));
        assert!(!text.contains('%'));
    }

    #[test]
    fn widget_tree_renders_the_session() {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        let cockpit = sample();
        terminal.draw(|frame| draw(frame, &cockpit)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let rendered: String = buffer.content.iter().map(|cell| cell.symbol()).collect();
        assert!(rendered.contains("session-123") || rendered.contains("BEAST"));
        assert!(rendered.contains("verified"));
    }

    #[test]
    fn q_sets_quit() {
        let next = handle_key(MissionView::default(), key(KeyCode::Char('q')));
        assert!(next.quit);
        assert_eq!(next.scroll, 0);
        assert_eq!(next.pane, Pane::Events);
    }

    #[test]
    fn unknown_key_does_not_quit() {
        let next = handle_key(MissionView::default(), key(KeyCode::Char('x')));
        assert!(!next.quit);
        assert_eq!(next.scroll, 0);
        assert_eq!(next.pane, Pane::Events);
        let rendered = render_mission(&sample(), &next);
        assert!(rendered.contains("verified"));
        assert!(!rendered.contains('%'));
    }

    #[test]
    fn j_increases_scroll_only_when_there_is_something_to_scroll() {
        let requested = handle_key(MissionView::default(), key(KeyCode::Char('j')));
        assert_eq!(requested.scroll, 1);

        let mut empty = sample();
        empty.events.clear();
        let empty_screen = render_mission(&empty, &requested);
        assert!(empty_screen.contains("scroll 0"), "{empty_screen}");
        assert!(!empty_screen.contains("scroll 1"), "{empty_screen}");

        let short_screen = render_mission(&sample(), &requested);
        assert!(short_screen.contains("scroll 0"), "{short_screen}");

        let mut long = sample();
        long.events = (0..40).map(|index| format!("event-{index:02}")).collect();
        let long_screen = render_mission(&long, &requested);
        assert!(long_screen.contains("scroll 1"), "{long_screen}");
        assert!(!long_screen.contains("event-00"), "{long_screen}");
        assert!(long_screen.contains("event-01"), "{long_screen}");

        let down = handle_key(MissionView::default(), key(KeyCode::Down));
        assert_eq!(down.scroll, 1);
        let stayed = handle_key(MissionView::default(), key(KeyCode::Char('k')));
        assert_eq!(stayed.scroll, 0);
        let up = handle_key(MissionView::default(), key(KeyCode::Up));
        assert_eq!(up.scroll, 0);
        let back = handle_key(requested.clone(), key(KeyCode::Char('k')));
        assert_eq!(back.scroll, 0);

        let mut overscrolled = requested;
        overscrolled.scroll = 100;
        let capped = render_mission(&long, &overscrolled);
        assert!(capped.contains("event-39"), "{capped}");
        assert!(!capped.contains("scroll 100"), "{capped}");
        assert!(!capped.contains('%'), "{capped}");
    }

    #[test]
    fn key_release_does_not_quit_or_scroll() {
        let release_quit =
            KeyEvent::new_with_kind(KeyCode::Char('q'), KeyModifiers::NONE, KeyEventKind::Release);
        let view = handle_key(MissionView::default(), release_quit);
        assert!(!view.quit);
        let release_down =
            KeyEvent::new_with_kind(KeyCode::Char('j'), KeyModifiers::NONE, KeyEventKind::Release);
        let held = MissionView { scroll: 2, ..MissionView::default() };
        let view = handle_key(held, release_down);
        assert_eq!(view.scroll, 2);
        assert!(!view.quit);
    }

    #[test]
    fn empty_events_never_show_a_percent() {
        let mut cockpit = sample();
        cockpit.events.clear();
        let view = handle_key(MissionView::default(), key(KeyCode::Char('j')));
        let rendered = render_mission(&cockpit, &view);
        assert!(!rendered.contains('%'), "{rendered}");
        assert!(!cockpit_text(&cockpit).contains('%'));
        assert!(rendered.contains("scroll 0"), "{rendered}");
    }

    #[test]
    fn buffer_contains_session_id_and_verdict() {
        let cockpit = sample();
        let rendered = render_mission(&cockpit, &MissionView::default());
        assert!(rendered.contains(&cockpit.session_id), "{rendered}");
        assert!(rendered.contains(&cockpit.verdict), "{rendered}");
        assert!(rendered.contains("demo.py"), "{rendered}");
        assert!(rendered.contains("fix add"), "{rendered}");
        assert!(!rendered.contains('%'));
    }

    #[test]
    fn tab_switches_pane() {
        let work = handle_key(MissionView::default(), key(KeyCode::Tab));
        assert_eq!(work.pane, Pane::Work);
        assert!(!work.quit);
        let events = handle_key(work, key(KeyCode::Tab));
        assert_eq!(events.pane, Pane::Events);
    }

    #[test]
    fn timeline_empty_events_render_none_and_ignore_selection() {
        let mut cockpit = sample();
        cockpit.events.clear();
        let rendered = render_timeline(&cockpit, 4);
        assert!(rendered.contains("(none)"), "{rendered}");
        assert!(rendered.contains("selected 0"), "{rendered}");
        assert!(!rendered.contains("selected 4"), "{rendered}");
        assert!(!rendered.contains("user_instruction abcd1234"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        assert_eq!(timeline_selection(0, 4, true), 0);
        assert_eq!(timeline_selection(0, 4, false), 0);
        assert_eq!(timeline_selection(0, usize::MAX, true), 0);
    }

    #[test]
    fn timeline_two_events_show_selection_one() {
        let cockpit = two_events();
        let rendered = render_timeline(&cockpit, 1);
        let first = "1. user_instruction abcd1234";
        let second = "2. second-event-fixture";
        assert!(rendered.contains(first), "{rendered}");
        assert!(rendered.contains(second), "{rendered}");
        assert!(rendered.contains("user_instruction abcd1234"), "{rendered}");
        assert!(rendered.contains("> 2. second-event-fixture"), "{rendered}");
        assert!(rendered.contains("selected 1"), "{rendered}");
        assert!(!rendered.contains("(none)"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        let first_at = rendered.find(first).expect("first event");
        let second_at = rendered.find(second).expect("second event");
        assert!(first_at < second_at, "{rendered}");
        assert_eq!(timeline_selection(2, 0, true), 1);
        assert_eq!(timeline_selection(2, 1, true), 1);
        assert_eq!(timeline_selection(2, 1, false), 0);
        assert_eq!(timeline_selection(2, 0, false), 0);
    }

    #[test]
    fn timeline_selection_clamps_past_the_end() {
        let cockpit = two_events();
        let rendered = render_timeline(&cockpit, 40);
        assert!(rendered.contains("user_instruction abcd1234"), "{rendered}");
        assert!(rendered.contains("second-event-fixture"), "{rendered}");
        assert!(rendered.contains("> 2. second-event-fixture"), "{rendered}");
        assert!(rendered.contains("selected 1"), "{rendered}");
        assert!(!rendered.contains("selected 40"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        assert_eq!(timeline_selection(cockpit.events.len(), 40, true), 1);
        assert_eq!(timeline_selection(cockpit.events.len(), 40, false), 1);
        assert_eq!(timeline_selection(2, usize::MAX, true), 1);
        assert_eq!(timeline_selection(2, usize::MAX, false), 1);
    }

    #[test]
    fn find_events_returns_the_matching_index_and_does_not_invent_an_event() {
        let cockpit = two_events();
        let original = cockpit.events.clone();
        let hits = find_events(&cockpit, "second-event-fixture");
        assert_eq!(hits, vec![1]);
        assert_eq!(cockpit.events, original);
        assert!(cockpit.events[hits[0]].contains("second-event-fixture"));
        assert_eq!(find_events(&cockpit, "user_instruction"), vec![0]);
        assert_eq!(find_events(&cockpit, "e"), vec![0, 1]);
        assert!(find_events(&cockpit, "").is_empty());
        assert!(find_events(&cockpit, "Second-event-fixture").is_empty());
        assert!(find_events(&cockpit, "third-event").is_empty());
        assert_eq!(cockpit.events, original);
        let rendered = render_timeline(&cockpit, hits[0]);
        assert!(rendered.contains("user_instruction abcd1234"), "{rendered}");
        assert!(rendered.contains("second-event-fixture"), "{rendered}");
        assert!(!rendered.contains("third-event"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
    }

    #[test]
    fn find_draw_shows_the_matching_event_by_original_index() {
        let cockpit = two_events();
        let original = cockpit.events.clone();
        let rendered = render_find(&cockpit, "second-event-fixture");
        assert!(rendered.contains("second-event-fixture"), "{rendered}");
        assert!(rendered.contains("2. second-event-fixture"), "{rendered}");
        assert!(!rendered.contains("user_instruction"), "{rendered}");
        assert!(!rendered.contains("(none)"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        assert_eq!(cockpit.events, original);

        let missed = render_find(&cockpit, "third-event");
        assert!(missed.contains("(none)"), "{missed}");
        assert!(!missed.contains("second-event-fixture"), "{missed}");
        assert!(!missed.contains("user_instruction"), "{missed}");
        assert!(!missed.contains('%'), "{missed}");

        let empty = render_find(&cockpit, "");
        assert!(empty.contains("(none)"), "{empty}");
        assert!(!empty.contains("second-event-fixture"), "{empty}");
        assert!(!empty.contains('%'), "{empty}");
        assert_eq!(cockpit.events, original);
        assert_eq!(find_events(&cockpit, "second-event-fixture"), vec![1]);
    }

    #[test]
    fn slash_sec_enter_keeps_the_query_and_hides_the_unmatched_event() {
        let cockpit = two_events();
        let original = cockpit.events.clone();
        let unfiltered = render_mission(&cockpit, &MissionView::default());
        assert!(unfiltered.contains("user_instruction abcd1234"), "{unfiltered}");
        assert!(unfiltered.contains("second-event-fixture"), "{unfiltered}");

        let mut view = MissionView::default();
        assert_eq!(view.query, "");
        view = handle_key(view, key(KeyCode::Char('/')));
        for ch in ['s', 'e', 'c'] {
            view = handle_key(view, key(KeyCode::Char(ch)));
        }
        view = handle_key(view, key(KeyCode::Enter));
        assert_eq!(view.query, "sec");
        assert!(!view.searching);
        assert!(!view.quit);
        assert_eq!(view.scroll, 0);
        assert_eq!(view.pane, Pane::Events);

        let rendered = render_mission(&cockpit, &view);
        assert!(rendered.contains("second-event-fixture"), "{rendered}");
        assert!(!rendered.contains("user_instruction"), "{rendered}");
        assert!(rendered.contains("sec"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        assert_eq!(cockpit.events, original);

        let quit = handle_key(view, key(KeyCode::Char('q')));
        assert!(quit.quit);
        assert_eq!(quit.query, "sec");
    }

    #[test]
    fn escape_after_slash_leaves_the_query_empty() {
        let started = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        let cleared = handle_key(started, key(KeyCode::Esc));
        assert_eq!(cleared.query, "");
        assert!(!cleared.searching);
        assert!(!cleared.quit);

        let mut typed = MissionView::default();
        typed = handle_key(typed, key(KeyCode::Char('/')));
        for ch in ['s', 'e', 'c'] {
            typed = handle_key(typed, key(KeyCode::Char(ch)));
        }
        assert_eq!(typed.query, "sec");
        assert!(typed.searching);
        let cleared = handle_key(typed, key(KeyCode::Esc));
        assert_eq!(cleared.query, "");
        assert!(!cleared.searching);
        let quit = handle_key(cleared, key(KeyCode::Char('q')));
        assert!(quit.quit);
        assert_eq!(quit.query, "");
    }

    #[test]
    fn q_while_searching_does_not_quit() {
        let searching = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        let view = handle_key(searching, key(KeyCode::Char('q')));
        assert!(!view.quit);
        assert_eq!(view.query, "q");
        assert!(view.searching);
        assert_eq!(view.scroll, 0);
        assert_eq!(view.pane, Pane::Events);
    }

    #[test]
    fn backspace_during_search_deletes_one_character() {
        let searching = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        let still_empty = handle_key(searching, key(KeyCode::Backspace));
        assert_eq!(still_empty.query, "");
        assert!(still_empty.searching);

        let mut view = still_empty;
        for ch in ['s', 'e', 'c', 'o'] {
            view = handle_key(view, key(KeyCode::Char(ch)));
        }
        view = handle_key(view, key(KeyCode::Backspace));
        assert_eq!(view.query, "sec");
        assert!(view.searching);
        assert!(!view.quit);
        let rendered = render_mission(&two_events(), &view);
        assert!(rendered.contains("second-event-fixture"), "{rendered}");
        assert!(!rendered.contains("user_instruction"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
    }

    #[test]
    fn navigation_keys_keep_their_behavior_only_when_not_searching() {
        let mut view = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        view = handle_key(view, key(KeyCode::Char('j')));
        view = handle_key(view, key(KeyCode::Char('k')));
        assert_eq!(view.query, "jk");
        assert_eq!(view.scroll, 0);
        view = handle_key(view, key(KeyCode::Down));
        view = handle_key(view, key(KeyCode::Up));
        view = handle_key(view, key(KeyCode::Tab));
        assert_eq!(view.scroll, 0);
        assert_eq!(view.pane, Pane::Events);
        assert_eq!(view.query, "jk");
        assert!(view.searching);

        let left = handle_key(view, key(KeyCode::Enter));
        assert!(!left.searching);
        assert_eq!(left.query, "jk");
        let scrolled = handle_key(left, key(KeyCode::Char('j')));
        assert_eq!(scrolled.scroll, 1);
        assert_eq!(scrolled.query, "jk");
        assert!(!scrolled.quit);
        let up = handle_key(scrolled, key(KeyCode::Up));
        assert_eq!(up.scroll, 0);
        let down = handle_key(up, key(KeyCode::Down));
        assert_eq!(down.scroll, 1);
        let work = handle_key(down, key(KeyCode::Tab));
        assert_eq!(work.pane, Pane::Work);
        assert_eq!(work.query, "jk");
    }

    #[test]
    fn release_during_search_changes_nothing() {
        let release_slash =
            KeyEvent::new_with_kind(KeyCode::Char('/'), KeyModifiers::NONE, KeyEventKind::Release);
        let view = handle_key(MissionView::default(), release_slash);
        assert_eq!(view.query, "");
        assert!(!view.searching);
        assert!(!view.quit);
        assert_eq!(view.scroll, 0);

        let mut typed = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        typed = handle_key(typed, key(KeyCode::Char('a')));
        let release_char =
            KeyEvent::new_with_kind(KeyCode::Char('q'), KeyModifiers::NONE, KeyEventKind::Release);
        let view = handle_key(typed.clone(), release_char);
        assert_eq!(view.query, "a");
        assert!(view.searching);
        assert!(!view.quit);
        let release_backspace =
            KeyEvent::new_with_kind(KeyCode::Backspace, KeyModifiers::NONE, KeyEventKind::Release);
        let view = handle_key(typed, release_backspace);
        assert_eq!(view.query, "a");
        assert!(view.searching);
    }

    #[test]
    fn unmatched_query_renders_none_and_puts_the_query_in_the_title() {
        let mut cockpit = two_events();
        cockpit.unresolved.push("open-question".into());
        let original = cockpit.events.clone();
        let mut view = MissionView::default();
        view = handle_key(view, key(KeyCode::Char('/')));
        for ch in ['z', 'z', 'z'] {
            view = handle_key(view, key(KeyCode::Char(ch)));
        }
        view = handle_key(view, key(KeyCode::Enter));
        assert_eq!(view.query, "zzz");
        let rendered = render_mission(&cockpit, &view);
        assert!(rendered.contains("(none)"), "{rendered}");
        assert!(rendered.contains("zzz"), "{rendered}");
        assert!(!rendered.contains("user_instruction"), "{rendered}");
        assert!(!rendered.contains("second-event-fixture"), "{rendered}");
        assert!(!rendered.contains('%'), "{rendered}");
        assert_eq!(cockpit.events, original);
    }

    #[test]
    fn g_from_scroll_4_sets_scroll_to_zero() {
        let view = MissionView { scroll: 4, ..MissionView::default() };
        let next = handle_key(view, key(KeyCode::Char('g')));
        assert_eq!(next.scroll, 0);
        assert!(!next.quit);
        assert!(!next.searching);
    }

    #[test]
    fn uppercase_g_from_scroll_0_sets_scroll_to_u16_max() {
        let next = handle_key(MissionView::default(), key(KeyCode::Char('G')));
        assert_eq!(next.scroll, u16::MAX);
        assert!(!next.quit);
        assert!(!next.searching);
        assert_eq!(next.query, "");
    }

    #[test]
    fn ctrl_u_from_scroll_3_saturates_at_zero() {
        let view = MissionView { scroll: 3, ..MissionView::default() };
        let next = handle_key(view, ctrl(KeyCode::Char('u')));
        assert_eq!(next.scroll, 0);
        assert!(!next.quit);
        assert!(!next.searching);
        assert_eq!(next.query, "");
        assert_eq!(next.pane, Pane::Events);
    }

    #[test]
    fn ctrl_d_from_scroll_0_adds_10() {
        let next = handle_key(MissionView::default(), ctrl(KeyCode::Char('d')));
        assert_eq!(next.scroll, 10);
        assert!(!next.quit);
        assert!(!next.searching);
        assert_eq!(next.query, "");
        assert_eq!(next.pane, Pane::Events);
    }

    #[test]
    fn plain_d_and_u_do_not_scroll_when_search_is_closed() {
        let down = handle_key(MissionView::default(), key(KeyCode::Char('d')));
        assert_eq!(down.scroll, 0);
        assert!(!down.quit);
        assert_eq!(down.query, "");
        let up = handle_key(
            MissionView { scroll: 3, ..MissionView::default() },
            key(KeyCode::Char('u')),
        );
        assert_eq!(up.scroll, 3);
        assert!(!up.quit);
        assert_eq!(up.query, "");
    }

    #[test]
    fn ctrl_d_during_search_leaves_the_query_unchanged_and_does_not_quit() {
        let searching = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        let view = handle_key(searching, ctrl(KeyCode::Char('d')));
        assert_eq!(view.query, "");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 0);

        let mut typed = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        typed = handle_key(typed, key(KeyCode::Char('s')));
        let scroll = MissionView { scroll: 4, ..typed };
        let view = handle_key(scroll, ctrl(KeyCode::Char('d')));
        assert_eq!(view.query, "s");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 4);
        let view = handle_key(view, ctrl(KeyCode::Char('u')));
        assert_eq!(view.query, "s");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 4);
    }

    #[test]
    fn ctrl_d_saturates_at_u16_max() {
        let view = MissionView { scroll: u16::MAX - 3, ..MissionView::default() };
        let next = handle_key(view, ctrl(KeyCode::Char('d')));
        assert_eq!(next.scroll, u16::MAX);
        assert!(!next.quit);
    }

    #[test]
    fn g_during_search_appends_to_the_query_and_leaves_quit_false() {
        let searching = MissionView { scroll: 4, searching: true, ..MissionView::default() };
        let view = handle_key(searching, key(KeyCode::Char('g')));
        assert_eq!(view.query, "g");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 4);

        let searching = MissionView { searching: true, ..MissionView::default() };
        let view = handle_key(searching, key(KeyCode::Char('G')));
        assert_eq!(view.query, "G");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 0);
    }

    #[test]
    fn home_from_scroll_4_sets_scroll_to_zero() {
        let view = MissionView { scroll: 4, ..MissionView::default() };
        let next = handle_key(view, key(KeyCode::Home));
        assert_eq!(next.scroll, 0);
        assert!(!next.quit);
        assert!(!next.searching);
        assert_eq!(next.query, "");
    }

    #[test]
    fn end_from_scroll_0_sets_scroll_to_u16_max() {
        let next = handle_key(MissionView::default(), key(KeyCode::End));
        assert_eq!(next.scroll, u16::MAX);
        assert!(!next.quit);
        assert!(!next.searching);
        assert_eq!(next.query, "");
    }

    #[test]
    fn home_during_search_leaves_the_query_unchanged_and_does_not_quit() {
        let searching = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        let view = handle_key(searching, key(KeyCode::Home));
        assert_eq!(view.query, "");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 0);

        let mut typed = handle_key(MissionView::default(), key(KeyCode::Char('/')));
        typed = handle_key(typed, key(KeyCode::Char('s')));
        let scroll = MissionView { scroll: 4, ..typed };
        let view = handle_key(scroll, key(KeyCode::Home));
        assert_eq!(view.query, "s");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 4);
        let view = handle_key(view, key(KeyCode::End));
        assert_eq!(view.query, "s");
        assert!(!view.quit);
        assert!(view.searching);
        assert_eq!(view.scroll, 4);
    }
}
