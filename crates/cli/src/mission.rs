//! Mission-control key replay.
//!
//! `--keys` is a string of `j`, `k`, and `q`. The word `tab` is the Tab key.
//! Any other character is ignored, matching keys the TUI loop does not handle.

use std::io::{self, IsTerminal};

use beast_runtime::Cockpit;
use beast_tui::{draw_mission, handle_key, MissionView};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

const SCREEN_WIDTH: u16 = 80;
const SCREEN_HEIGHT: u16 = 20;

/// Buffer text plus the scroll and quit flag left by a key replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MissionFrame {
    pub(crate) text: String,
    pub(crate) scroll: u16,
    pub(crate) quit: bool,
}

/// Start from [`MissionView::default`] and apply each key through [`handle_key`].
///
/// The returned scroll is the view's scroll, before the draw caps it to the events that fit.
#[must_use]
pub(crate) fn replay_keys(cockpit: &Cockpit, keys: &[KeyEvent]) -> MissionFrame {
    let mut view = MissionView::default();
    for key in keys {
        view = handle_key(view, *key);
    }
    MissionFrame { text: render(cockpit, &view), scroll: view.scroll, quit: view.quit }
}

/// Decode `--keys`.
///
/// `j`, `k`, and `q` are those keys. The three-letter word `tab` is the Tab key.
/// Every other character is skipped.
#[must_use]
pub(crate) fn parse_keys(encoding: &str) -> Vec<KeyEvent> {
    let mut keys = Vec::new();
    let mut rest = encoding;
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix("tab") {
            keys.push(press(KeyCode::Tab));
            rest = next;
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        rest = &rest[ch.len_utf8()..];
        if matches!(ch, 'j' | 'k' | 'q') {
            keys.push(press(KeyCode::Char(ch)));
        }
    }
    keys
}

/// Run the TUI key loop. Refuses to read stdin when it is not a terminal.
pub(crate) fn run_interactive(cockpit: &Cockpit) -> beast_kernel::Result<u8> {
    if !io::stdin().is_terminal() {
        return Err(beast_kernel::BeastError::Other("no terminal is attached".to_string()));
    }
    let mut terminal = open_terminal()?;
    let result = interactive_loop(&mut terminal, cockpit);
    ratatui::restore();
    result?;
    Ok(0)
}

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render(cockpit: &Cockpit, view: &MissionView) -> String {
    let backend = TestBackend::new(SCREEN_WIDTH, SCREEN_HEIGHT);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal.draw(|frame| draw_mission(frame, cockpit, view)).expect("draw mission");
    buffer_text(terminal.backend().buffer())
}

fn buffer_text(buffer: &ratatui::buffer::Buffer) -> String {
    let width = usize::from(buffer.area.width);
    if width == 0 {
        return String::new();
    }
    buffer
        .content
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn open_terminal() -> io::Result<ratatui::DefaultTerminal> {
    match ratatui::try_init() {
        Ok(terminal) => Ok(terminal),
        Err(error) => {
            ratatui::restore();
            Err(error)
        }
    }
}

fn interactive_loop(terminal: &mut ratatui::DefaultTerminal, cockpit: &Cockpit) -> io::Result<()> {
    let mut view = MissionView::default();
    loop {
        terminal.draw(|frame| draw_mission(frame, cockpit, &view))?;
        if let Event::Key(key) = crossterm::event::read()? {
            view = handle_key(view, key);
            if view.quit {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_keys, replay_keys};
    use beast_runtime::Cockpit;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn sample() -> Cockpit {
        Cockpit {
            session_id: "session-123".into(),
            status: "verified".into(),
            objective: "fix add".into(),
            verdict: "verified".into(),
            events: vec!["user_instruction abcd1234".into()],
            usage_line: "1 events".into(),
            files: vec!["demo.py".into()],
            unresolved: vec![],
            agent: "primary".into(),
        }
    }

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn j_then_q_quits_with_scroll_one_and_shows_the_session() {
        let cockpit = sample();
        let keys = [press(KeyCode::Char('j')), press(KeyCode::Char('q'))];
        let frame = replay_keys(&cockpit, &keys);
        assert!(frame.quit);
        assert_eq!(frame.scroll, 1);
        assert!(frame.text.contains(&cockpit.session_id), "{}", frame.text);

        let encoded = replay_keys(&cockpit, &parse_keys("jq"));
        assert!(encoded.quit);
        assert_eq!(encoded.scroll, 1);
        assert!(encoded.text.contains(&cockpit.session_id), "{}", encoded.text);
    }

    #[test]
    fn key_encoding_uses_the_word_tab_and_ignores_unknown_characters() {
        let codes: Vec<KeyCode> = parse_keys("xjtabkyq").into_iter().map(|key| key.code).collect();
        assert_eq!(
            codes,
            vec![KeyCode::Char('j'), KeyCode::Tab, KeyCode::Char('k'), KeyCode::Char('q')]
        );
        let ignored = replay_keys(&sample(), &parse_keys("x"));
        assert!(!ignored.quit);
        assert_eq!(ignored.scroll, 0);
    }
}
