//! Mission control.
//!
//! The view is built from session records. It does not invent a progress percentage.

use beast_runtime::Cockpit;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind};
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

/// Scroll offset, selected pane, and quit flag for the mission-control loop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MissionView {
    pub scroll: u16,
    pub pane: Pane,
    pub quit: bool,
}

/// Apply one key to the mission view.
///
/// `q` quits. `j` and Down scroll down. `k` and Up scroll up. Tab switches pane.
/// Any other key, including a key release, leaves the view unchanged.
#[must_use]
pub fn handle_key(state: MissionView, key: KeyEvent) -> MissionView {
    if key.kind == KeyEventKind::Release {
        return state;
    }
    match key.code {
        KeyCode::Char('q') => MissionView { quit: true, ..state },
        KeyCode::Char('j') | KeyCode::Down => {
            MissionView { scroll: state.scroll.saturating_add(1), ..state }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            MissionView { scroll: state.scroll.saturating_sub(1), ..state }
        }
        KeyCode::Tab => MissionView { pane: state.pane.toggle(), ..state },
        _ => state,
    }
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
/// With no events the drawn offset stays 0.
pub fn draw_mission(frame: &mut Frame, cockpit: &Cockpit, view: &MissionView) {
    let chunks =
        Layout::vertical([Constraint::Length(5), Constraint::Min(3), Constraint::Length(5)])
            .split(frame.area());
    let header = Paragraph::new(header_lines(cockpit))
        .block(Block::default().title("mission").borders(Borders::ALL));
    let scroll = shown_scroll(cockpit.events.len(), view.scroll, content_rows(chunks[1]));
    let events = Paragraph::new(event_lines(cockpit))
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false })
        .block(pane_block(format!("events  scroll {scroll}"), view.pane == Pane::Events));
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

#[cfg(test)]
mod tests {
    use super::{cockpit_text, draw, draw_mission, handle_key, MissionView, Pane};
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

    fn render_mission(cockpit: &Cockpit, view: &MissionView) -> String {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw_mission(frame, cockpit, view)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content.iter().map(|cell| cell.symbol()).collect()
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
        let back = handle_key(requested, key(KeyCode::Char('k')));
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
}
