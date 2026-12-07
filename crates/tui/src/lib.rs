//! Mission control.
//!
//! The view is built from session records. It does not invent a progress percentage.

use beast_runtime::Cockpit;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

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

#[cfg(test)]
mod tests {
    use super::{cockpit_text, draw};
    use beast_runtime::Cockpit;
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
}
