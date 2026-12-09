//! Mission-control key replay.
//!
//! `--keys` is a string of `j`, `k`, and `q`. The word `tab` is the Tab key.
//! Any other character is ignored, matching keys the TUI loop does not handle.

use std::io::{self, IsTerminal};

use beast_runtime::Cockpit;
use beast_tui::{draw_mission, handle_key, MissionView};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::{Backend, TestBackend};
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
    let result = interactive_loop(&mut terminal, cockpit, crossterm::event::read);
    ratatui::restore();
    result?;
    Ok(0)
}

/// What `beast watch` was asked to do.
pub(crate) struct WatchArgs {
    pub(crate) session: Option<String>,
    pub(crate) format: Option<beast_tui::LineFormat>,
    pub(crate) interval: std::time::Duration,
    pub(crate) timeout: Option<std::time::Duration>,
}

/// Follow a session through a read-only connection to the workspace database.
///
/// No session means the first one created after this call starts. With a line
/// format the events print to stdout and the end notice goes to stderr; without
/// one the Ratatui view runs and needs a terminal. Returns when the session ends.
pub(crate) fn run_watch(workspace: &std::path::Path, args: WatchArgs) -> beast_kernel::Result<u8> {
    use beast_kernel::BeastError;
    if args.format.is_none() && !io::stdin().is_terminal() {
        return Err(BeastError::Other(
            "no terminal is attached; use --plain or --json-lines".to_string(),
        ));
    }
    let store = beast_store::Store::open_read_only(&beast_store::db_path(workspace))?;
    let session = match args.session {
        Some(id) => id,
        None => {
            let known = beast_tui::session_ids(&store)?;
            eprintln!("waiting for a new session");
            beast_tui::wait_for_new_session(&store, &known, args.interval, args.timeout)?
                .ok_or_else(|| BeastError::Other("no new session appeared".to_string()))?
        }
    };
    let mut follower = beast_tui::Follower::new(store, &session);
    if let Some(format) = args.format {
        let end = beast_tui::follow_lines(
            &mut follower,
            &mut io::stdout().lock(),
            format,
            args.interval,
            args.timeout,
        )?;
        if end.timed_out {
            return Err(BeastError::Other(format!(
                "session {session} was still {} after the timeout",
                end.status
            )));
        }
        eprintln!("session {session} ended: status {} ({} events)", end.status, end.events);
        return Ok(0);
    }
    let limits = beast_runtime::BeastConfig::load(workspace)
        .map(|config| beast_tui::WatchLimits {
            cost_micros: Some(config.budget.max_cost_micros),
            tool_calls: Some(config.budget.max_tool_calls),
            requests: Some(config.budget.max_requests),
        })
        .unwrap_or_default();
    let mut terminal = open_terminal()?;
    let result = beast_tui::watch_loop(
        &mut terminal,
        &mut follower,
        beast_tui::WatchState::new(&session, limits),
        args.interval,
        |wait| match crossterm::event::poll(wait)? {
            true => match crossterm::event::read()? {
                Event::Key(key) => Ok(Some(key)),
                _ => Ok(None),
            },
            false => Ok(None),
        },
    );
    ratatui::restore();
    println!("{}", result?.summary());
    Ok(0)
}

/// Draw and apply events until the view quits.
///
/// `next_event` supplies the next crossterm event. The interactive command
/// passes [`crossterm::event::read`]. A test can pass a closure instead, which
/// does not read stdin. Events that are not keys leave the view unchanged.
fn interactive_loop<B, F>(
    terminal: &mut Terminal<B>,
    cockpit: &Cockpit,
    mut next_event: F,
) -> io::Result<MissionView>
where
    B: Backend,
    F: FnMut() -> io::Result<Event>,
{
    let mut view = MissionView::default();
    loop {
        terminal
            .draw(|frame| draw_mission(frame, cockpit, &view))
            .map_err(|error| io::Error::other(error.to_string()))?;
        if let Event::Key(key) = next_event()? {
            view = handle_key(view, key);
            if view.quit {
                break;
            }
        }
    }
    Ok(view)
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

/// Draw the events that contain `query`, as the find view shows them.
#[must_use]
pub(crate) fn render_find(cockpit: &Cockpit, query: &str) -> String {
    let backend = TestBackend::new(SCREEN_WIDTH, SCREEN_HEIGHT);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal.draw(|frame| beast_tui::draw_find(frame, cockpit, query)).expect("draw find");
    buffer_text(terminal.backend().buffer())
}

/// Draw the event timeline with row `selected` marked. A row past the end
/// selects the last event.
#[must_use]
pub(crate) fn render_timeline(cockpit: &Cockpit, selected: usize) -> String {
    let backend = TestBackend::new(SCREEN_WIDTH, SCREEN_HEIGHT);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal
        .draw(|frame| beast_tui::draw_timeline(frame, cockpit, selected))
        .expect("draw timeline");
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

pub(crate) fn open_terminal() -> io::Result<ratatui::DefaultTerminal> {
    match ratatui::try_init() {
        Ok(terminal) => Ok(terminal),
        Err(error) => {
            ratatui::restore();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::IsTerminal;

    use super::{
        interactive_loop, parse_keys, replay_keys, run_interactive, SCREEN_HEIGHT, SCREEN_WIDTH,
    };
    use beast_runtime::Cockpit;
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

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

    #[test]
    fn q_ends_the_loop_and_a_non_key_event_does_not_quit() {
        let backend = TestBackend::new(SCREEN_WIDTH, SCREEN_HEIGHT);
        let mut terminal = Terminal::new(backend).expect("test backend");
        let events = [Event::FocusGained, Event::Key(press(KeyCode::Char('q')))];
        let mut index = 0;
        let view = interactive_loop(&mut terminal, &sample(), || {
            let event = events.get(index).cloned().expect("loop read past the supplied events");
            index += 1;
            Ok(event)
        })
        .expect("loop");
        assert!(view.quit);
        assert_eq!(index, events.len());
    }

    #[test]
    fn interactive_refuses_a_non_terminal_without_reading_stdin() {
        assert!(!std::io::stdin().is_terminal(), "refusing to read a real terminal");
        let error = run_interactive(&sample()).expect_err("non-terminal must be refused");
        assert!(error.to_string().contains("no terminal is attached"), "{error}");
    }
}
