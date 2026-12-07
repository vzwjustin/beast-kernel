//! Chat layout: transcript, working line, prompt box, slash menu, status line.
//!
//! The view holds what to draw and nothing else. The caller turns stored session
//! events and live provider activity into [`Entry`] values, runs the model, and
//! acts on [`ChatAction`].

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph};
use ratatui::Frame;

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::markdown;
use crate::prompt::Prompt;

const ACCENT: Color = Color::Indexed(173);
const DIM: Color = Color::Indexed(244);
const USER: Color = Color::Indexed(250);
const OUTPUT_LINES: usize = 4;
const MAX_INPUT_ROWS: usize = 8;
/// BEAST's mark, pulsing while a run is going.
const GLYPHS: [&str; 2] = ["◆", "◇"];

/// Slash commands: name, argument hint, what it does.
pub const COMMANDS: [(&str, &str, &str); 6] = [
    ("/help", "", "keys and commands"),
    ("/clear", "", "start a new session"),
    ("/sessions", "", "list recent sessions"),
    ("/resume", "<id>", "open a stored session by id or prefix"),
    ("/model", "[id]", "show or set the model for the next turn"),
    ("/quit", "", "leave"),
];

/// The mode passed to a subscription CLI that runs its own agent. Plan mode
/// is the only one that changes what the CLI may do. Shift+Tab toggles it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Default,
    Plan,
}

impl Mode {
    /// The CLI's name for the mode, or `None` for the CLI's own default.
    #[must_use]
    pub fn flag(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Plan => Some("plan"),
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Default => Self::Plan,
            Self::Plan => Self::Default,
        }
    }
}

/// One row of the menu under the prompt: a slash command or a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    /// Replaces the word before the cursor.
    pub insert: String,
    pub label: String,
    pub about: &'static str,
    /// Enter runs it at once instead of completing it.
    pub submit: bool,
}

/// One block of the transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    User(String),
    Assistant(String),
    /// A tool call. `output` is `None` until the result arrives.
    Tool {
        name: String,
        args: String,
        output: Option<String>,
        is_error: bool,
    },
    Notice(String),
}

/// What the welcome box and footer show. An empty field is left out.
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub workspace: String,
    pub provider: String,
    pub model: String,
    pub branch: String,
    pub session: String,
    pub usage: String,
    /// What the provider reported the session cost so far.
    pub cost: String,
    pub verdict: String,
    /// The provider takes a permission mode, so Shift+Tab cycles one.
    pub modes: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ChatView {
    pub entries: Vec<Entry>,
    /// What the running reply has shown so far. [`ChatView::commit_live`]
    /// moves it into `entries` once the reply is stored.
    pub live: Vec<Entry>,
    /// Reply text that is still being written.
    pub streaming: String,
    pub prompt: Prompt,
    pub status: Status,
    pub busy: bool,
    /// Seconds the current run has taken.
    pub elapsed: u64,
    /// What BEAST is doing in the current run, such as asking the model or
    /// running a tool. Empty until the run's first event.
    pub activity: String,
    /// Prompts waiting for the current run to end.
    pub queued: usize,
    /// Show whole tool output instead of the first few lines.
    pub expand: bool,
    /// Rows scrolled up from the bottom.
    pub scroll: u16,
    /// Frame counter that animates the working line.
    pub tick: usize,
    pub quit: bool,
    /// Ctrl+C was pressed once on an empty prompt. A second press quits.
    pub quit_armed: bool,
    /// Highlighted row of the menu.
    pub menu: usize,
    pub mode: Mode,
    /// Workspace files that `@` completes.
    pub files: Vec<String>,
}

impl ChatView {
    /// The slash commands that match a prompt that is a bare `/word`, or the
    /// files that match an `@word` before the cursor.
    #[must_use]
    pub fn menu_items(&self) -> Vec<MenuItem> {
        let text = self.prompt.text();
        if text.starts_with('/') && !text.contains(char::is_whitespace) {
            return COMMANDS
                .iter()
                .filter(|(name, ..)| name.starts_with(text))
                .map(|(name, argument, about)| MenuItem {
                    insert: if argument.is_empty() {
                        (*name).to_string()
                    } else {
                        format!("{name} ")
                    },
                    label: format!("{name} {argument}"),
                    about,
                    submit: argument.is_empty(),
                })
                .collect();
        }
        let Some(needle) = self.prompt.word().strip_prefix('@') else { return Vec::new() };
        let needle = needle.to_lowercase();
        let mut hits: Vec<(bool, &String)> = self
            .files
            .iter()
            .filter_map(|path| {
                let lower = path.to_lowercase();
                let name = lower.rsplit('/').next().unwrap_or(&lower);
                // A file whose name starts with the text ranks above one that only contains it.
                let named = name.starts_with(&needle);
                (named || lower.contains(&needle)).then_some((!named, path))
            })
            .collect();
        hits.sort_by_key(|(rank, path)| (*rank, path.len()));
        hits.into_iter()
            .take(8)
            .map(|(_, path)| MenuItem {
                insert: format!("@{path} "),
                label: path.clone(),
                about: "",
                submit: false,
            })
            .collect()
    }

    /// Move what the running reply showed into the transcript and drop
    /// text that was still streaming; the stored reply replaces it.
    pub fn commit_live(&mut self) {
        self.entries.append(&mut self.live);
        self.streaming.clear();
    }

    /// [`ChatView::commit_live`] for a run that ended without a reply: a call
    /// still waiting for its result is marked as stopped.
    pub fn stop_live(&mut self) {
        for entry in &mut self.live {
            if let Entry::Tool { output: output @ None, is_error, .. } = entry {
                *output = Some("stopped before it finished".into());
                *is_error = true;
            }
        }
        self.commit_live();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatAction {
    None,
    /// The trimmed prompt. It may be a slash command. It is returned while a
    /// run is busy too; the caller queues it.
    Submit(String),
    /// Esc, or Ctrl+C on an empty prompt, during a run: stop it.
    Interrupt,
}

/// Apply one key to the view.
pub fn handle_chat_key(view: &mut ChatView, key: KeyEvent) -> ChatAction {
    if key.kind == KeyEventKind::Release {
        return ChatAction::None;
    }
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    if !(ctrl && key.code == KeyCode::Char('c')) {
        view.quit_armed = false;
    }
    let menu = view.menu_items();
    let prompt = &mut view.prompt;
    match key.code {
        // Ctrl+C clears typed text first. On an empty prompt it stops a run
        // and arms quitting; a second press quits.
        KeyCode::Char('c') if ctrl && !prompt.is_empty() => prompt.clear(),
        KeyCode::Char('c') if ctrl => {
            if view.quit_armed {
                view.quit = true;
            }
            view.quit_armed = true;
            if view.busy {
                return ChatAction::Interrupt;
            }
        }
        KeyCode::Esc if view.busy => return ChatAction::Interrupt,
        KeyCode::BackTab if view.status.modes => view.mode = view.mode.next(),
        KeyCode::Char('d') if ctrl && prompt.is_empty() => view.quit = true,
        KeyCode::Char('o') if ctrl => view.expand = !view.expand,
        KeyCode::Char('j') if ctrl => prompt.insert("\n"),
        KeyCode::Char('a') if ctrl => prompt.home(),
        KeyCode::Char('e') if ctrl => prompt.end(),
        KeyCode::Char('w') if ctrl => prompt.delete_word(),
        KeyCode::Char('u') if ctrl => prompt.delete_to_start(),
        KeyCode::Char('k') if ctrl => prompt.delete_to_end(),
        KeyCode::Backspace if alt || ctrl => prompt.delete_word(),
        KeyCode::Enter if alt || key.modifiers.contains(KeyModifiers::SHIFT) => prompt.insert("\n"),
        KeyCode::Enter | KeyCode::Tab if !menu.is_empty() => {
            let item = &menu[view.menu.min(menu.len() - 1)];
            view.menu = 0;
            if item.submit && key.code == KeyCode::Enter {
                prompt.clear();
                return ChatAction::Submit(item.insert.clone());
            }
            prompt.replace_word(&item.insert);
        }
        KeyCode::Enter => {
            if let Some(text) = prompt.take() {
                view.scroll = 0;
                return ChatAction::Submit(text);
            }
        }
        KeyCode::Up if !menu.is_empty() => {
            view.menu = view.menu.min(menu.len() - 1).checked_sub(1).unwrap_or(menu.len() - 1);
        }
        KeyCode::Down if !menu.is_empty() => view.menu = (view.menu + 1) % menu.len(),
        KeyCode::Up if prompt.on_first_line() => {
            prompt.history_back();
        }
        KeyCode::Up => prompt.up(),
        KeyCode::Down if prompt.on_last_line() => {
            prompt.history_forward();
        }
        KeyCode::Down => prompt.down(),
        KeyCode::Esc => prompt.clear(),
        KeyCode::Backspace => {
            prompt.backspace();
            view.menu = 0;
        }
        KeyCode::Delete => prompt.delete(),
        KeyCode::Left => prompt.left(),
        KeyCode::Right => prompt.right(),
        KeyCode::Home => prompt.home(),
        KeyCode::End => prompt.end(),
        KeyCode::PageUp => view.scroll = view.scroll.saturating_add(10),
        KeyCode::PageDown => view.scroll = view.scroll.saturating_sub(10),
        KeyCode::Char(ch) if !ctrl && !alt => {
            prompt.insert(ch.encode_utf8(&mut [0; 4]));
            view.menu = 0;
        }
        _ => {}
    }
    ChatAction::None
}

/// A bracketed paste goes into the prompt whole, newlines included.
pub fn handle_chat_paste(view: &mut ChatView, text: &str) {
    view.prompt.insert(text);
}

/// The mouse wheel scrolls the transcript.
pub fn handle_chat_mouse(view: &mut ChatView, mouse: MouseEvent) {
    match mouse.kind {
        MouseEventKind::ScrollUp => view.scroll = view.scroll.saturating_add(3),
        MouseEventKind::ScrollDown => view.scroll = view.scroll.saturating_sub(3),
        _ => {}
    }
}

/// Draw the whole screen. Clamps `view.scroll` to the rows that exist.
pub fn draw_chat(frame: &mut Frame, view: &mut ChatView) {
    let area = frame.area();
    let text_width = usize::from(area.width.saturating_sub(4)).max(1);
    let (rows, cursor) = prompt_rows(view.prompt.text(), view.prompt.cursor(), text_width);
    let shown = rows.len().clamp(1, MAX_INPUT_ROWS);
    let menu = view.menu_items();
    let [log, working, prompt, footer] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(u16::from(view.busy)),
        Constraint::Length(to_u16(shown) + 2),
        Constraint::Length(to_u16(menu.len().max(1))),
    ])
    .areas(area);
    draw_log(frame, view, log);
    if view.busy {
        frame.render_widget(Paragraph::new(working_line(view)), working);
    }
    draw_prompt(frame, view, prompt, &rows, cursor, shown);
    let below =
        if menu.is_empty() { vec![footer_line(view)] } else { menu_lines(&menu, view.menu) };
    frame.render_widget(Paragraph::new(below), footer);
}

fn draw_log(frame: &mut Frame, view: &mut ChatView, area: Rect) {
    let lines = transcript_lines(view, usize::from(area.width).max(1));
    let visible = usize::from(area.height);
    view.scroll = view.scroll.min(to_u16(lines.len().saturating_sub(visible)));
    let end = lines.len() - usize::from(view.scroll);
    let start = end.saturating_sub(visible);
    frame.render_widget(Paragraph::new(lines[start..end].to_vec()), area);
}

fn draw_prompt(
    frame: &mut Frame,
    view: &ChatView,
    area: Rect,
    rows: &[String],
    (row, column): (usize, usize),
    shown: usize,
) {
    let accent = Style::new().fg(ACCENT);
    let border = Style::new().fg(if view.busy { DIM } else { ACCENT });
    let block = Block::bordered().border_type(BorderType::Rounded).border_style(border);
    let top = (row + 1).saturating_sub(shown);
    let lines: Vec<Line> = if view.prompt.is_empty() {
        let hint = if view.busy {
            "Type ahead. Enter queues it for when the run ends."
        } else {
            "Ask BEAST anything. / for commands, ↑ for history."
        };
        vec![Line::from(vec![Span::styled("> ", accent), Span::styled(hint, Style::new().fg(DIM))])]
    } else {
        rows.iter()
            .enumerate()
            .skip(top)
            .take(shown)
            .map(|(index, text)| {
                let lead = if index == 0 { "> " } else { "  " };
                Line::from(vec![Span::styled(lead, accent), Span::raw(text.clone())])
            })
            .collect()
    };
    frame.render_widget(Paragraph::new(lines).block(block), area);
    let x = area.x + 3 + to_u16(column);
    let y = area.y + 1 + to_u16(row - top);
    frame.set_cursor_position(Position::new(x.min(area.right().saturating_sub(1)), y));
}

/// The prompt split into rows `width` cells wide, and the cursor's row and
/// column in cells. A wide character (CJK, emoji) takes two cells and moves
/// to the next row rather than straddle the edge.
fn prompt_rows(text: &str, cursor: usize, width: usize) -> (Vec<String>, (usize, usize)) {
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut at = (0, 0);
    let mut offset = 0;
    for line in text.split('\n') {
        let mut row = String::new();
        let mut used = 0;
        for (index, ch) in line.char_indices() {
            let cells = ch.width().unwrap_or(0);
            if used > 0 && used + cells > width {
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            if offset + index == cursor {
                at = (rows.len(), used);
            }
            row.push(ch);
            used += cells;
        }
        // A cursor right after a full row stays at that row's end.
        if offset + line.len() == cursor {
            at = (rows.len(), used);
        }
        rows.push(row);
        offset += line.len() + 1;
    }
    (rows, at)
}

fn working_line(view: &ChatView) -> Line<'static> {
    let glyph = GLYPHS[view.tick / 4 % GLYPHS.len()];
    let activity = if view.activity.is_empty() { "starting the run" } else { &view.activity };
    let mut hint = format!(" · {}s", view.elapsed);
    if view.queued > 0 {
        hint.push_str(&format!(" · {} queued", view.queued));
    }
    hint.push_str(" · esc stops");
    Line::from(vec![
        Span::styled(
            format!("{glyph} BEAST "),
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(activity.to_string(), Style::new().fg(ACCENT)),
        Span::styled(hint, Style::new().fg(DIM)),
    ])
}

fn footer_line(view: &ChatView) -> Line<'static> {
    if view.quit_armed {
        return Line::styled("  Press ctrl+c again to quit", Style::new().fg(Color::Yellow));
    }
    let dim = Style::new().fg(DIM);
    let mut spans = Vec::new();
    if view.mode == Mode::Plan {
        spans.push(Span::styled("  ⏸ plan mode on", Style::new().fg(Color::Cyan)));
        spans.push(Span::styled(" (shift+tab)", dim));
    }
    let status = &view.status;
    let session: String = status.session.chars().take(8).collect();
    // A provider's reported cost says more than the event count, so it takes its place.
    let usage = if status.cost.is_empty() { status.usage.clone() } else { status.cost.clone() };
    let mut parts: Vec<String> =
        [status.model.clone(), status.branch.clone(), session, usage, status.verdict.clone()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
    if view.scroll > 0 {
        parts.push("scrolled up, pgdn to return".to_string());
    }
    spans.push(Span::styled(format!("  {}", parts.join(" · ")), dim));
    Line::from(spans)
}

fn menu_lines(menu: &[MenuItem], selected: usize) -> Vec<Line<'static>> {
    let selected = selected.min(menu.len().saturating_sub(1));
    menu.iter()
        .enumerate()
        .map(|(index, item)| {
            let style = if index == selected {
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            Line::from(vec![
                Span::styled(format!("  {:<18}", item.label), style),
                Span::styled(format!(" {}", item.about), Style::new().fg(DIM)),
            ])
        })
        .collect()
}

fn transcript_lines(view: &ChatView, width: usize) -> Vec<Line<'static>> {
    let mut lines = welcome(&view.status, width);
    lines.push(Line::raw(""));
    for entry in view.entries.iter().chain(&view.live) {
        push_entry(&mut lines, entry, view.expand, width);
        lines.push(Line::raw(""));
    }
    let streaming = streaming_prose(&view.streaming);
    if !streaming.trim().is_empty() {
        push_entry(&mut lines, &Entry::Assistant(streaming.to_string()), view.expand, width);
    }
    lines
}

/// Reply text that is still streaming, up to the first tool call block: the
/// stored reply turns those blocks into tool cards. A tag that is still
/// arriving is held back too.
fn streaming_prose(text: &str) -> &str {
    const OPENINGS: [&str; 3] = ["<tool_call", "<invoke", "<function_call"];
    let end = OPENINGS.iter().filter_map(|opening| text.find(opening)).min().unwrap_or(text.len());
    let text = &text[..end];
    let partial = text
        .rfind('<')
        .filter(|at| OPENINGS.iter().any(|opening| opening.starts_with(&text[*at..])));
    partial.map_or(text, |at| &text[..at])
}

fn welcome(status: &Status, width: usize) -> Vec<Line<'static>> {
    let border = Style::new().fg(ACCENT);
    let inner = width.saturating_sub(2).min(72);
    if inner < 24 {
        return vec![Line::styled("◆ BEAST", border.add_modifier(Modifier::BOLD))];
    }
    let dim = Style::new().fg(DIM);
    let model = if status.provider.is_empty() {
        status.model.clone()
    } else {
        format!("{} via {}", status.model, status.provider)
    };
    let rows = [
        ("◆ BEAST  local engineering runtime".to_string(), border.add_modifier(Modifier::BOLD)),
        (String::new(), dim),
        ("The model proposes. BEAST decides, runs every tool, and records it.".to_string(), dim),
        ("/help for keys and commands · /sessions to pick up old work".to_string(), dim),
        (String::new(), dim),
        (format!("cwd:   {}", status.workspace), dim),
        (format!("model: {model}"), dim),
    ];
    let mut lines = vec![Line::styled(format!("╭{}╮", "─".repeat(inner)), border)];
    for (text, style) in rows {
        let text = truncate(&text, inner - 2);
        let pad = (inner - 2).saturating_sub(text.width());
        lines.push(Line::from(vec![
            Span::styled("│ ", border),
            Span::styled(text, style),
            Span::raw(" ".repeat(pad)),
            Span::styled(" │", border),
        ]));
    }
    lines.push(Line::styled(format!("╰{}╯", "─".repeat(inner)), border));
    lines
}

fn push_entry(lines: &mut Vec<Line<'static>>, entry: &Entry, expand: bool, width: usize) {
    match entry {
        Entry::User(text) => {
            push_marked(lines, "> ", Style::new().fg(ACCENT), text, Style::new().fg(USER), width)
        }
        Entry::Notice(text) => {
            let style = Style::new().fg(Color::Yellow);
            push_marked(lines, "! ", style, text, style, width);
        }
        Entry::Assistant(text) => {
            for (index, line) in
                markdown::render(&clean(text), width.saturating_sub(2)).into_iter().enumerate()
            {
                let mut spans = vec![Span::raw(if index == 0 { "● " } else { "  " })];
                spans.extend(line.spans);
                lines.push(Line::from(spans));
            }
        }
        Entry::Tool { name, args, output, is_error } => {
            push_tool(lines, name, args, output.as_deref(), *is_error, expand, width);
        }
    }
}

/// Plain text with a marker on its first row and a hanging indent after it.
fn push_marked(
    lines: &mut Vec<Line<'static>>,
    mark: &'static str,
    mark_style: Style,
    text: &str,
    style: Style,
    width: usize,
) {
    for (index, part) in clean(text).split('\n').enumerate() {
        let lead = if index == 0 { Span::styled(mark, mark_style) } else { Span::raw("  ") };
        lines.extend(markdown::wrap(
            &[(part.to_string(), style)],
            width,
            vec![lead],
            Span::raw("  "),
        ));
    }
}

fn push_tool(
    lines: &mut Vec<Line<'static>>,
    name: &str,
    args: &str,
    output: Option<&str>,
    is_error: bool,
    expand: bool,
    width: usize,
) {
    let dot = match (output, is_error) {
        (None, _) => Color::Yellow,
        (Some(_), true) => Color::Red,
        (Some(_), false) => Color::Green,
    };
    let args = clean(args).replace('\n', " ");
    let room = width.saturating_sub(name.width() + 4);
    lines.push(Line::from(vec![
        Span::styled("● ", Style::new().fg(dot)),
        Span::styled(name.to_string(), Style::new().add_modifier(Modifier::BOLD)),
        Span::raw(format!("({})", truncate(&args, room))),
    ]));
    let dim = Style::new().fg(DIM);
    let body = match output {
        None => vec!["running…".to_string()],
        Some(text) if text.trim().is_empty() => vec!["(no output)".to_string()],
        Some(text) => chunk(&clean(text), width.saturating_sub(5)),
    };
    let diff = output.is_some_and(|text| {
        text.lines().any(|line| {
            line.starts_with("@@") || line.starts_with("+++ ") || line.starts_with("--- ")
        })
    });
    let hidden = if expand { 0 } else { body.len().saturating_sub(OUTPUT_LINES) };
    let shown = body.len() - hidden;
    for (index, row) in body.into_iter().take(shown).enumerate() {
        let style = match row.chars().next() {
            Some('+') if diff => Style::new().fg(Color::Green),
            Some('-') if diff => Style::new().fg(Color::Red),
            Some('@') if diff => Style::new().fg(Color::Cyan),
            Some('☒') => dim.add_modifier(Modifier::CROSSED_OUT),
            Some('◼') => Style::new().add_modifier(Modifier::BOLD),
            Some('☐') => Style::new(),
            _ if is_error => Style::new().fg(Color::Red),
            _ => dim,
        };
        let lead = if index == 0 { "  ⎿  " } else { "     " };
        lines.push(Line::from(vec![Span::styled(lead, dim), Span::styled(row, style)]));
    }
    if hidden > 0 {
        lines.push(Line::styled(format!("     … +{hidden} lines (ctrl+o to expand)"), dim));
    }
}

/// Drop control characters that would corrupt the screen. Tabs become spaces.
pub(crate) fn clean(text: &str) -> String {
    text.replace('\t', "    ").chars().filter(|ch| *ch == '\n' || !ch.is_control()).collect()
}

/// `text` cut to `width` cells, with `…` when it was longer.
fn truncate(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_string();
    }
    let mut kept = String::new();
    for ch in text.chars() {
        if kept.width() + ch.width().unwrap_or(0) > width.saturating_sub(1) {
            break;
        }
        kept.push(ch);
    }
    format!("{kept}…")
}

fn to_u16(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

/// Fixed-width split that keeps every space, measured in cells. For code,
/// output, and the prompt, where the cursor must land where the text ends.
pub(crate) fn chunk(text: &str, width: usize) -> Vec<String> {
    // No cursor position is past the end, so only the rows are used.
    prompt_rows(text, usize::MAX, width).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers as M;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, M::NONE)
    }

    fn ctrl(ch: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(ch), M::CONTROL)
    }

    fn typed(view: &mut ChatView, text: &str) {
        for ch in text.chars() {
            handle_chat_key(view, key(KeyCode::Char(ch)));
        }
    }

    fn screen(view: &mut ChatView, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("backend");
        terminal.draw(|frame| draw_chat(frame, view)).expect("draw");
        terminal
            .backend()
            .buffer()
            .content
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn tool(output: Option<&str>, is_error: bool) -> Entry {
        Entry::Tool {
            name: "Read".into(),
            args: "a.rs".into(),
            output: output.map(str::to_string),
            is_error,
        }
    }

    #[test]
    fn enter_submits_and_up_recalls_the_last_prompt() {
        let mut view = ChatView::default();
        typed(&mut view, "  fix it ");
        assert_eq!(
            handle_chat_key(&mut view, key(KeyCode::Enter)),
            ChatAction::Submit("fix it".into())
        );
        assert!(view.prompt.is_empty());
        assert_eq!(handle_chat_key(&mut view, key(KeyCode::Enter)), ChatAction::None);
        handle_chat_key(&mut view, key(KeyCode::Up));
        assert_eq!(view.prompt.text(), "fix it");
    }

    #[test]
    fn enter_while_busy_still_submits_so_the_caller_can_queue_it() {
        let mut view = ChatView { busy: true, ..ChatView::default() };
        typed(&mut view, "next");
        assert_eq!(
            handle_chat_key(&mut view, key(KeyCode::Enter)),
            ChatAction::Submit("next".into())
        );
    }

    #[test]
    fn alt_enter_and_ctrl_j_insert_newlines_and_editing_keys_work() {
        let mut view = ChatView::default();
        typed(&mut view, "a");
        handle_chat_key(&mut view, KeyEvent::new(KeyCode::Enter, M::ALT));
        typed(&mut view, "b");
        handle_chat_key(&mut view, ctrl('j'));
        typed(&mut view, "one two");
        handle_chat_key(&mut view, ctrl('w'));
        assert_eq!(view.prompt.text(), "a\nb\none ");
        handle_chat_key(&mut view, ctrl('a'));
        typed(&mut view, ">");
        assert_eq!(view.prompt.text(), "a\nb\n>one ");
    }

    #[test]
    fn ctrl_c_clears_text_then_stops_a_run_then_quits_on_the_second_press() {
        let mut idle = ChatView::default();
        typed(&mut idle, "draft");
        assert_eq!(handle_chat_key(&mut idle, ctrl('c')), ChatAction::None);
        assert!(idle.prompt.is_empty() && !idle.quit_armed);
        handle_chat_key(&mut idle, ctrl('c'));
        assert!(idle.quit_armed && !idle.quit);
        assert!(screen(&mut idle, 90, 20).contains("Press ctrl+c again to quit"));
        handle_chat_key(&mut idle, ctrl('c'));
        assert!(idle.quit);

        let mut busy = ChatView { busy: true, ..ChatView::default() };
        assert_eq!(handle_chat_key(&mut busy, ctrl('c')), ChatAction::Interrupt);
        assert!(!busy.quit);
        let mut disarmed = ChatView::default();
        handle_chat_key(&mut disarmed, ctrl('c'));
        typed(&mut disarmed, "x");
        handle_chat_key(&mut disarmed, key(KeyCode::Backspace));
        handle_chat_key(&mut disarmed, ctrl('c'));
        assert!(!disarmed.quit);
    }

    #[test]
    fn esc_stops_a_run_and_otherwise_clears_the_prompt() {
        let mut busy = ChatView { busy: true, ..ChatView::default() };
        assert_eq!(handle_chat_key(&mut busy, key(KeyCode::Esc)), ChatAction::Interrupt);
        let mut idle = ChatView::default();
        typed(&mut idle, "abc");
        assert_eq!(handle_chat_key(&mut idle, key(KeyCode::Esc)), ChatAction::None);
        assert!(idle.prompt.is_empty());
    }

    #[test]
    fn shift_tab_toggles_plan_mode_only_when_the_provider_takes_one() {
        let back_tab = KeyEvent::new(KeyCode::BackTab, M::SHIFT);
        let mut plain = ChatView::default();
        handle_chat_key(&mut plain, back_tab);
        assert_eq!(plain.mode, Mode::Default);
        let mut view = ChatView::default();
        view.status.modes = true;
        handle_chat_key(&mut view, back_tab);
        assert_eq!(view.mode.flag(), Some("plan"));
        assert!(screen(&mut view, 90, 20).contains("⏸ plan mode on"));
        handle_chat_key(&mut view, back_tab);
        assert_eq!(view.mode, Mode::Default);
        assert!(!screen(&mut view, 90, 20).contains("plan mode"));
    }

    #[test]
    fn at_completes_a_workspace_file_ranking_name_matches_first() {
        let mut view = ChatView {
            files: vec!["docs/main_notes.md".into(), "src/main.rs".into(), "src/lib.rs".into()],
            ..ChatView::default()
        };
        typed(&mut view, "look at @main");
        let items = view.menu_items();
        assert_eq!(
            items.iter().map(|item| item.label.as_str()).collect::<Vec<_>>(),
            ["src/main.rs", "docs/main_notes.md"]
        );
        assert!(screen(&mut view, 80, 20).contains("src/main.rs"));
        handle_chat_key(&mut view, key(KeyCode::Enter));
        assert_eq!(view.prompt.text(), "look at @src/main.rs ");
        assert!(view.menu_items().is_empty());
    }

    #[test]
    fn ctrl_d_quits_only_on_an_empty_prompt() {
        let mut view = ChatView::default();
        typed(&mut view, "x");
        handle_chat_key(&mut view, ctrl('d'));
        assert!(!view.quit);
        view.prompt.clear();
        handle_chat_key(&mut view, ctrl('d'));
        assert!(view.quit);
    }

    #[test]
    fn the_slash_menu_filters_completes_and_runs() {
        let mut view = ChatView::default();
        typed(&mut view, "/re");
        let text = screen(&mut view, 80, 20);
        assert!(text.contains("/resume <id>") && !text.contains("/clear"));
        handle_chat_key(&mut view, key(KeyCode::Tab));
        assert_eq!(view.prompt.text(), "/resume ");
        assert!(view.menu_items().is_empty());

        let mut view = ChatView::default();
        typed(&mut view, "/");
        handle_chat_key(&mut view, key(KeyCode::Down));
        assert_eq!(
            handle_chat_key(&mut view, key(KeyCode::Enter)),
            ChatAction::Submit("/clear".into())
        );
        assert!(view.prompt.is_empty());
    }

    #[test]
    fn up_in_the_menu_wraps_to_the_last_command() {
        let mut view = ChatView::default();
        typed(&mut view, "/");
        handle_chat_key(&mut view, key(KeyCode::Up));
        assert_eq!(
            handle_chat_key(&mut view, key(KeyCode::Enter)),
            ChatAction::Submit("/quit".into())
        );
    }

    #[test]
    fn a_paste_keeps_its_newlines_and_does_not_submit() {
        let mut view = ChatView::default();
        handle_chat_paste(&mut view, "line one\r\nline two");
        assert_eq!(view.prompt.text(), "line one\nline two");
        let text = screen(&mut view, 60, 20);
        assert!(text.contains("> line one") && text.contains("  line two"));
    }

    #[test]
    fn draw_shows_every_entry_kind_then_live_entries_then_streaming_text() {
        let mut view = ChatView {
            entries: vec![
                Entry::User("fix the typo".into()),
                Entry::Assistant("on **it**".into()),
                tool(Some("line one"), false),
                tool(None, false),
                Entry::Notice("budget exhausted".into()),
            ],
            ..ChatView::default()
        };
        view.live = vec![Entry::Assistant("live reply".into())];
        view.streaming = "still typ".into();
        let text = screen(&mut view, 70, 40);
        for expected in [
            "> fix the typo",
            "● on it",
            "● Read(a.rs)",
            "⎿  line one",
            "⎿  running…",
            "! budget exhausted",
            "● live reply",
            "● still typ",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        assert!(text.find("live reply") < text.find("still typ"));
    }

    #[test]
    fn stop_live_marks_a_call_without_a_result_as_stopped() {
        let mut view = ChatView {
            live: vec![tool(None, false), tool(Some("done"), false)],
            ..ChatView::default()
        };
        view.stop_live();
        assert_eq!(view.entries[0], tool(Some("stopped before it finished"), true));
        assert_eq!(view.entries[1], tool(Some("done"), false));
    }

    #[test]
    fn streaming_text_stops_before_a_tool_call_block_even_a_partial_one() {
        assert_eq!(
            streaming_prose("Let me look.\n<tool_call name=\"read_file\">{\"pa"),
            "Let me look.\n"
        );
        assert_eq!(streaming_prose("Let me look. <tool_c"), "Let me look. ");
        assert_eq!(streaming_prose("a < b and <"), "a < b and ");
        assert_eq!(streaming_prose("a < b"), "a < b");
        assert_eq!(streaming_prose("Auditing.\n<invoke_tool name=\"shell\">"), "Auditing.\n");
        assert_eq!(streaming_prose("Auditing.\n<function_calls>\n<invoke"), "Auditing.\n");
        let mut view =
            ChatView { streaming: "Checking.<tool_call name=\"x\">".into(), ..ChatView::default() };
        let text = screen(&mut view, 70, 20);
        assert!(text.contains("● Checking.") && !text.contains("tool_call"));
    }

    #[test]
    fn commit_live_moves_entries_and_drops_streaming_text() {
        let mut view = ChatView { live: vec![tool(None, false)], ..ChatView::default() };
        view.streaming = "partial".into();
        view.commit_live();
        assert_eq!(view.entries.len(), 1);
        assert!(view.live.is_empty() && view.streaming.is_empty());
    }

    #[test]
    fn tool_output_collapses_past_four_lines_until_expanded() {
        let output = (1..=10).map(|n| format!("row {n}")).collect::<Vec<_>>().join("\n");
        let mut view =
            ChatView { entries: vec![tool(Some(&output), false)], ..ChatView::default() };
        let collapsed = screen(&mut view, 70, 30);
        assert!(collapsed.contains("row 4") && !collapsed.contains("row 5"));
        assert!(collapsed.contains("… +6 lines (ctrl+o to expand)"));
        handle_chat_key(&mut view, ctrl('o'));
        assert!(screen(&mut view, 70, 30).contains("row 10"));
    }

    #[test]
    fn diff_output_is_colored_by_line() {
        let mut lines = Vec::new();
        push_tool(
            &mut lines,
            "apply_patch",
            "a.rs",
            Some("@@ -1 +1 @@\n-old\n+new"),
            false,
            true,
            60,
        );
        let color = |needle: &str| {
            lines
                .iter()
                .flat_map(|line| line.spans.iter())
                .find(|span| span.content == needle)
                .and_then(|span| span.style.fg)
        };
        assert_eq!(color("+new"), Some(Color::Green));
        assert_eq!(color("-old"), Some(Color::Red));
        assert_eq!(color("@@ -1 +1 @@"), Some(Color::Cyan));
    }

    #[test]
    fn page_up_and_the_wheel_reach_older_rows() {
        let mut view = ChatView {
            entries: (1..=40).map(|n| Entry::Assistant(format!("message {n}"))).collect(),
            ..ChatView::default()
        };
        let bottom = screen(&mut view, 60, 16);
        assert!(bottom.contains("message 40"));
        for _ in 0..20 {
            handle_chat_key(&mut view, key(KeyCode::PageUp));
        }
        let top = screen(&mut view, 60, 16);
        assert!(top.contains("local engineering runtime") && !top.contains("message 40"));
        assert!(top.contains("scrolled up"));
        let wheel =
            MouseEvent { kind: MouseEventKind::ScrollDown, column: 0, row: 0, modifiers: M::NONE };
        let before = view.scroll;
        handle_chat_mouse(&mut view, wheel);
        assert_eq!(view.scroll, before - 3);
    }

    #[test]
    fn welcome_box_names_the_workspace_and_model() {
        let mut view = ChatView {
            status: Status {
                workspace: "/work/repo".into(),
                provider: "claude".into(),
                model: "sonnet".into(),
                ..Status::default()
            },
            ..ChatView::default()
        };
        let text = screen(&mut view, 80, 20);
        assert!(text.contains("╭") && text.contains("◆ BEAST  local engineering runtime"));
        assert!(text.contains("BEAST decides, runs every tool"));
        assert!(text.contains("cwd:   /work/repo") && text.contains("model: sonnet via claude"));
    }

    #[test]
    fn working_line_and_footer_show_progress_and_status() {
        let mut view = ChatView {
            busy: true,
            elapsed: 12,
            queued: 1,
            activity: "asking claude · turn 2 of 12".into(),
            ..ChatView::default()
        };
        view.status = Status {
            model: "mock-fast".into(),
            session: "abcdef1234567890".into(),
            usage: "12 tok".into(),
            verdict: "incomplete".into(),
            ..Status::default()
        };
        let text = screen(&mut view, 90, 20);
        assert!(
            text.contains("BEAST asking claude · turn 2 of 12 · 12s · 1 queued · esc stops"),
            "{text}"
        );
        assert!(!text.contains("Working"), "{text}");
        assert!(text.contains("mock-fast · abcdef12 · 12 tok · incomplete"));
    }

    #[test]
    fn the_cursor_follows_wrapped_and_multiline_prompts() {
        assert_eq!(prompt_rows("abcdef", 6, 4).1, (1, 2));
        assert_eq!(prompt_rows("abcd", 4, 4).1, (0, 4));
        assert_eq!(prompt_rows("ab\ncd", 4, 4).1, (1, 1));
        assert_eq!(prompt_rows("abcdefgh\nx", 10, 4).1, (2, 1));
    }

    #[test]
    fn wide_characters_take_two_cells_in_the_prompt_and_output() {
        // Four CJK characters are eight cells: two rows of three cells' worth at width 5.
        let (rows, at) = prompt_rows("日本語の", "日本語の".len(), 5);
        assert_eq!(rows, ["日本", "語の"]);
        assert_eq!(at, (1, 4));
        let (_, mid) = prompt_rows("ab日本", 2, 10);
        assert_eq!(mid, (0, 2));
        assert_eq!(chunk("a日本語", 4), ["a日", "本語"]);
        assert_eq!(truncate("日本語です", 5), "日本…");
    }

    #[test]
    fn a_tall_prompt_shows_the_rows_around_the_cursor() {
        let mut view = ChatView::default();
        view.prompt.set((1..=12).map(|n| format!("line {n}")).collect::<Vec<_>>().join("\n"));
        let text = screen(&mut view, 40, 30);
        assert!(text.contains("line 12") && !text.contains("line 4\n"));
    }

    #[test]
    fn control_characters_in_output_do_not_reach_the_screen() {
        let mut view = ChatView {
            entries: vec![tool(Some("\u{1b}[31mred\u{1b}[0m\ttab"), false)],
            ..ChatView::default()
        };
        let text = screen(&mut view, 70, 24);
        assert!(!text.contains('\u{1b}') && text.contains("[31mred"));
    }
}
