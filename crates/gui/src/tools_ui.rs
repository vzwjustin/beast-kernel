//! The tools: the sidebar groups, the page of a tool in the main pane, the
//! More commands page, the result card and the command palette. What runs and
//! what the result means is in `beast_gui::tools` and `beast_gui::model`; this
//! file only draws forms and reads keys.

use beast_gui::tools::{self, Entry, Field, Kind, Mode, Open, Tool, GROUPS};
use beast_gui::{Human, Model, Tone, ToolRun};
use eframe::egui;
use egui::{Key, Margin, Modifiers, RichText};

use crate::chat::{column, COLUMN};
use crate::theme::{code_block, col, palette, primary, secondary, square_checkbox, status_card};
use crate::{composer_id, App};

/// How many sessions the sidebar lists before "Show all".
pub const RECENT_SESSIONS: usize = 6;
const MORE: &str = "More commands";

/// The command palette: opened from the composer by a leading `/`, or by Ctrl+Shift+P.
#[derive(Default)]
pub struct PaletteState {
    /// Opened by Ctrl+Shift+P, with a text box of its own.
    pub standalone: bool,
    pub query: String,
    pub selected: usize,
    /// Esc was pressed: stay closed until the composer no longer starts with `/`.
    pub dismissed: bool,
    last_query: String,
}

/// A sidebar row: the title at the left, a fill when selected or hovered, and the
/// focus ring. `right` is a small word at the far end (the palette uses it).
fn row(ui: &mut egui::Ui, selected: bool, title: &str, right: &str, hover: &str) -> egui::Response {
    let p = palette(ui.ctx());
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.0), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, title)
    });
    if ui.is_rect_visible(rect) {
        let fill = if selected {
            col(p.surface_hover)
        } else if response.hovered() {
            col(p.surface)
        } else {
            egui::Color32::TRANSPARENT
        };
        let painter = ui.painter().with_clip_rect(rect);
        painter.rect_filled(rect, 8.0, fill);
        if response.has_focus() {
            painter.rect_stroke(
                rect.shrink(1.0),
                8.0,
                egui::Stroke::new(2.0_f32, col(p.ring)),
                egui::StrokeKind::Inside,
            );
        }
        let font = egui::FontId::proportional(15.0);
        let left = rect.left() + 12.0;
        let reach = if right.is_empty() { rect.right() - 8.0 } else { rect.right() - 130.0 };
        let galley =
            ui.painter().layout(title.to_string(), font, col(p.text), (reach - left).max(20.0));
        painter.galley(
            egui::pos2(left, rect.center().y - galley.size().y / 2.0),
            galley,
            col(p.text),
        );
        if !right.is_empty() {
            painter.text(
                egui::pos2(rect.right() - 10.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                right,
                egui::FontId::proportional(12.0),
                col(p.weak),
            );
        }
    }
    if hover.is_empty() {
        response
    } else {
        response.on_hover_text(hover)
    }
}

/// The first sentence of `text`, for a hover.
fn sentence(text: &str) -> &str {
    text.split_once(". ").map_or(text, |(first, _)| first)
}

impl App {
    /// The Tools section of the sidebar: one collapsible group per heading, one
    /// row per tool, then More commands. The open or closed state of each group
    /// is kept by egui in memory only.
    pub fn sidebar_tools(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        ui.add_space(14.0);
        ui.label(RichText::new("Tools").small().strong().color(col(p.weak)));
        let reveal = self.reveal.take();
        let shown = self.model.open.clone();
        let mut picked: Option<Open> = None;
        for group in GROUPS {
            let force = (reveal.as_deref() == Some(group.title)).then_some(true);
            egui::CollapsingHeader::new(RichText::new(group.title).strong())
                .id_salt(("tools_group", group.title))
                .default_open(false)
                .open(force)
                .show(ui, |ui| {
                    for tool in group.tools {
                        let on = shown == Some(Open::Tool(tool));
                        if row(ui, on, tool.title, "", sentence(tool.about)).clicked() {
                            picked = Some(Open::Tool(tool));
                        }
                    }
                });
        }
        let more = self.model.more_commands();
        if !more.is_empty() {
            let force = (reveal.as_deref() == Some(MORE)).then_some(true);
            egui::CollapsingHeader::new(RichText::new(MORE).strong())
                .id_salt(("tools_group", MORE))
                .default_open(false)
                .open(force)
                .show(ui, |ui| {
                    for command in &more {
                        let on = shown == Some(Open::More(command.name.clone()));
                        if row(ui, on, &command.name, "", sentence(&command.about)).clicked() {
                            picked = Some(Open::More(command.name.clone()));
                        }
                    }
                });
        }
        if let Some(note) = &self.model.commands_note {
            ui.label(RichText::new(note).small().weak());
        }
        if let Some(open) = picked {
            self.model.open_tool(open);
        }
    }

    /// The main pane while a tool is open, in place of the conversation.
    pub fn tool_view(&mut self, ui: &mut egui::Ui) {
        let Some(open) = self.model.open.clone() else { return };
        egui::ScrollArea::vertical().id_salt("tool_page").auto_shrink([false, false]).show(
            ui,
            |ui| {
                // A little under the full width, so a card's border is not cut by the scroll bar.
                column(ui, COLUMN.min(ui.available_width() - 8.0), |ui| {
                    ui.add_space(8.0);
                    match &open {
                        Open::Tool(tool) => self.curated_page(ui, tool),
                        Open::More(name) => self.more_page(ui, name),
                    }
                    ui.add_space(16.0);
                });
            },
        );
    }

    fn curated_page(&mut self, ui: &mut egui::Ui, tool: &'static Tool) {
        ui.heading(tool.title);
        ui.label(RichText::new(tool.about).weak());
        if tool.modes.len() > 1 {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for (index, mode) in tool.modes.iter().enumerate() {
                    let picked = ui.selectable_label(self.model.tool_mode == index, mode.label);
                    if picked.clicked() && self.model.tool_mode != index {
                        self.model.tool_mode = index;
                        self.model.tool_note = None;
                    }
                }
            });
        }
        let mode = &tool.modes[self.model.tool_mode.min(tool.modes.len() - 1)];
        if !mode.about.is_empty() {
            ui.add_space(4.0);
            ui.label(mode.about);
        }
        self.workspace_line(ui);
        let mut values = self.model.form(mode).clone();
        let mut browse = None;
        let mut enter = false;
        let sessions: Vec<(String, String)> = self
            .model
            .sessions
            .iter()
            .take(20)
            .map(|row| {
                let title = self.model.titles.get(&row.id).cloned().unwrap_or_default();
                (row.id.clone(), if title.is_empty() { row.id.clone() } else { title })
            })
            .collect();
        for (index, field) in mode.fields.iter().enumerate() {
            let busy = self.model.browsing();
            let value = &mut values[index];
            enter |= field_ui(ui, mode, index, field, value, &sessions, busy, &mut browse);
        }
        if let Some(index) = browse {
            self.model.browse_field(mode, index);
        }
        *self.model.form(mode) = values;
        let preview = self.model.tool_command(mode);
        self.run_row(ui, preview, enter, mode.long, |model| model.run_tool(mode));
        self.result(ui, mode.id);
    }

    fn more_page(&mut self, ui: &mut egui::Ui, name: &str) {
        ui.heading(format!("beast {name}"));
        if let Some(command) = self.model.commands.iter().find(|c| c.name == name) {
            ui.label(RichText::new(&command.about).weak());
        }
        self.workspace_line(ui);
        ui.add_space(6.0);
        ui.strong("What beast says about it");
        match self.model.more_help.get(name) {
            Some(help) => code_block(ui, ("more_help", name), help, 280.0),
            None => {
                ui.label(RichText::new("Reading beast's help…").weak());
            }
        }
        ui.add_space(8.0);
        let label = ui.label(RichText::new("Arguments").strong());
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.model.more_args)
                .margin(Margin::symmetric(8, 6))
                .desired_width(f32::INFINITY)
                .hint_text("--help"),
        );
        let enter = edit.labelled_by(label.id).lost_focus()
            && ui.input(|input| input.key_pressed(Key::Enter));
        ui.label(
            RichText::new(
                "Typed as on a command line: spaces separate, quotes group. Nothing is expanded.",
            )
            .small()
            .weak(),
        );
        let preview = self.model.more_command();
        self.run_row(ui, preview, enter, false, Model::run_more);
        self.result(ui, &format!("more:{name}"));
    }

    fn workspace_line(&self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "Workspace: {}  (change it in the bar at the top)",
                self.model.workspace.display()
            ))
            .small()
            .weak(),
        );
        ui.add_space(8.0);
    }

    /// Run or Stop, why Run is off, the command that will run, and what is wrong with the form.
    /// `long` is a page whose command runs until stopped and has its own slot.
    fn run_row(
        &mut self,
        ui: &mut egui::Ui,
        preview: Option<String>,
        enter: bool,
        long: bool,
        run: impl FnOnce(&mut Model),
    ) {
        ui.add_space(4.0);
        let running = if long {
            self.model.running_serve().is_some()
        } else {
            self.model.running_tool().is_some()
        };
        let reason = self.model.slot_block_reason(long);
        let mut go = false;
        ui.horizontal(|ui| {
            if running {
                if secondary(ui, true, "Stop", None)
                    .on_hover_text("Ask the running command to stop.")
                    .clicked()
                {
                    if long {
                        self.model.cancel_serve();
                    } else {
                        self.model.cancel_tool();
                    }
                }
                ui.spinner();
            } else {
                let button = primary(ui, reason.is_none(), "Run", None);
                go = match &reason {
                    Some(reason) => button.on_disabled_hover_text(reason).clicked(),
                    None => button.clicked(),
                } || (enter && reason.is_none());
            }
        });
        if let Some(reason) = reason.filter(|_| !running) {
            ui.label(RichText::new(reason).small().weak());
        }
        if let Some(note) = &self.model.tool_note {
            let p = palette(ui.ctx());
            ui.label(RichText::new(note).color(crate::theme::tone_color(p, Tone::Problem)));
        }
        if let Some(preview) = preview {
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("Will run: {preview}")).monospace().small().weak(),
                )
                .wrap(),
            );
        }
        if go {
            run(&mut self.model);
        }
        ui.add_space(10.0);
    }

    /// The card for the latest run, when it is a run of this page.
    fn result(&self, ui: &mut egui::Ui, key: &str) {
        let Some(run) = self.model.run_of(key) else { return };
        result_card(ui, run);
    }

    /// Whether the composer's `/` palette is showing, and what it is filtering by.
    pub fn composer_palette(&self, ctx: &egui::Context) -> Option<String> {
        let text = &self.model.task_text;
        (text.starts_with('/')
            && !self.palette.dismissed
            && !self.palette.standalone
            && self.model.open.is_none()
            && self.model.beast().is_some()
            && ctx.memory(|memory| memory.has_focus(composer_id())))
        .then(|| text[1..].to_string())
    }

    /// The query of whichever palette is open, if one is.
    fn palette_query(&self, ctx: &egui::Context) -> Option<String> {
        if self.palette.standalone {
            Some(self.palette.query.clone())
        } else {
            self.composer_palette(ctx)
        }
    }

    pub fn palette_rows(&self, query: &str) -> Vec<Entry> {
        tools::palette(query, &self.model.more_commands())
    }

    /// Up, Down, Enter and Esc for an open palette. Taken before any widget sees
    /// them, so Enter picks a tool and does not send the composer's text.
    pub fn palette_keys(&mut self, ctx: &egui::Context) {
        if !self.model.task_text.starts_with('/') {
            self.palette.dismissed = false;
        }
        let Some(query) = self.palette_query(ctx) else { return };
        if query != self.palette.last_query {
            self.palette.last_query.clone_from(&query);
            self.palette.selected = 0;
        }
        let rows = self.palette_rows(&query);
        let take = |key| ctx.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        if take(Key::Escape) {
            if self.palette.standalone {
                self.palette.standalone = false;
            } else {
                self.palette.dismissed = true;
            }
            return;
        }
        let last = rows.len().saturating_sub(1);
        if take(Key::ArrowDown) {
            self.palette.selected = (self.palette.selected + 1).min(last);
        }
        if take(Key::ArrowUp) {
            self.palette.selected = self.palette.selected.saturating_sub(1);
        }
        if take(Key::Enter) {
            if let Some(entry) = rows.get(self.palette.selected.min(last)) {
                self.open_entry(entry);
            }
        }
    }

    /// Open the page of a palette row, with its group open in the sidebar.
    pub fn open_entry(&mut self, entry: &Entry) {
        self.reveal = Some(entry.group.clone());
        self.model.open_tool(entry.open.clone());
        self.model.task_text.clear();
        self.palette.standalone = false;
        self.palette.query.clear();
        self.palette.selected = 0;
    }

    /// The list the `/` palette shows above the composer.
    pub fn composer_palette_panel(&mut self, ui: &mut egui::Ui, query: &str) {
        let rows = self.palette_rows(query);
        let p = palette(ui.ctx());
        let mut picked = None;
        egui::Frame::new()
            .fill(col(p.surface))
            .stroke(egui::Stroke::new(1.0_f32, col(p.border)))
            .corner_radius(12)
            .inner_margin(Margin::symmetric(8, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Tools  ·  Up and Down choose, Enter opens, Esc closes")
                        .small()
                        .weak(),
                );
                picked = self.palette_list(ui, &rows, 220.0);
            });
        if let Some(entry) = picked {
            self.open_entry(&entry);
            self.focus_composer = false;
        }
    }

    fn palette_list(&mut self, ui: &mut egui::Ui, rows: &[Entry], height: f32) -> Option<Entry> {
        let mut picked = None;
        if rows.is_empty() {
            ui.label(RichText::new("No tool matches. Esc closes this list.").weak());
            return None;
        }
        let selected = self.palette.selected.min(rows.len() - 1);
        egui::ScrollArea::vertical().id_salt("palette_list").max_height(height).show(ui, |ui| {
            for (index, entry) in rows.iter().enumerate() {
                let response = row(ui, index == selected, &entry.label, &entry.group, "");
                if index == selected && (self.palette.selected != index || response.gained_focus())
                {
                    response.scroll_to_me(None);
                }
                if response.clicked() {
                    picked = Some(entry.clone());
                }
            }
        });
        picked
    }

    /// Ctrl+Shift+P: a small window with a search box and the same list.
    pub fn palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette.standalone {
            return;
        }
        let mut picked = None;
        let query = self.palette.query.clone();
        let rows = self.palette_rows(&query);
        egui::Window::new("Tools")
            .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 80.0))
            .collapsible(false)
            .resizable(false)
            .fixed_size(egui::vec2(460.0, 0.0))
            .show(ctx, |ui| {
                let label = ui.label(RichText::new("Search tools").small().weak());
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.palette.query)
                        .id(egui::Id::new("palette_query"))
                        .margin(Margin::symmetric(8, 6))
                        .desired_width(f32::INFINITY)
                        .hint_text("Type a tool name"),
                );
                edit.labelled_by(label.id).request_focus();
                ui.add_space(4.0);
                picked = self.palette_list(ui, &rows, 320.0);
            });
        if let Some(entry) = picked {
            self.open_entry(&entry);
        }
    }
}

/// One labelled field of a form. Returns whether Enter was pressed in its text box.
#[allow(clippy::too_many_arguments)]
fn field_ui(
    ui: &mut egui::Ui,
    mode: &Mode,
    index: usize,
    field: &Field,
    value: &mut String,
    sessions: &[(String, String)],
    busy: bool,
    browse: &mut Option<usize>,
) -> bool {
    let mut enter = false;
    let id = egui::Id::new(("tool_field", mode.id, index));
    match field.kind {
        Kind::Check => {
            let mut on = !value.is_empty();
            if square_checkbox(ui, &mut on, field.label).changed() {
                *value = if on { "1".into() } else { String::new() };
            }
        }
        Kind::Files(_) | Kind::Lines(_) => {
            let label = ui.label(RichText::new(field.label).strong());
            let edit = ui.add(
                egui::TextEdit::multiline(value)
                    .id(id)
                    .margin(Margin::symmetric(8, 6))
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            edit.labelled_by(label.id);
            if matches!(field.kind, Kind::Files(_))
                && ui.add_enabled(!busy, egui::Button::new("Add a file…")).clicked()
            {
                *browse = Some(index);
            }
        }
        kind => {
            let label = ui.label(RichText::new(field.label).strong());
            ui.horizontal(|ui| {
                let button = match kind {
                    Kind::File => Some("Browse…"),
                    Kind::Dir => Some("Browse…"),
                    _ => None,
                };
                let reserve = if button.is_some() {
                    110.0
                } else if kind == Kind::Session {
                    130.0
                } else {
                    0.0
                };
                let width = if kind == Kind::Number {
                    120.0
                } else {
                    (ui.available_width() - reserve).max(120.0)
                };
                let edit = ui.add(
                    egui::TextEdit::singleline(value)
                        .id(id)
                        .password(kind == Kind::Secret)
                        .margin(Margin::symmetric(8, 6))
                        .desired_width(width),
                );
                enter |= edit.labelled_by(label.id).lost_focus()
                    && ui.input(|input| input.key_pressed(Key::Enter));
                if button.is_some()
                    && ui
                        .add_enabled(!busy, egui::Button::new("Browse…"))
                        .on_hover_text(if kind == Kind::Dir {
                            "Choose a folder."
                        } else {
                            "Choose a file."
                        })
                        .clicked()
                {
                    *browse = Some(index);
                }
                if kind == Kind::Session {
                    egui::ComboBox::from_id_salt(("session_pick", mode.id, index))
                        .selected_text("Recent…")
                        .width(110.0)
                        .show_ui(ui, |ui| {
                            if sessions.is_empty() {
                                ui.label("No sessions yet.");
                            }
                            for (id, title) in sessions {
                                if ui.selectable_label(value == id, title).clicked() {
                                    value.clone_from(id);
                                }
                            }
                        });
                }
            });
        }
    }
    if !field.hint.is_empty() {
        ui.label(RichText::new(field.hint).small().weak());
    }
    ui.add_space(8.0);
    enter
}

/// The latest run of a tool: one sentence, then the command and the raw output
/// folded under Show details, the way a reply keeps its transcript.
pub fn result_card(ui: &mut egui::Ui, run: &ToolRun) {
    match &run.human {
        Some(human) => status_card(ui, human),
        None => status_card(
            ui,
            &Human {
                tone: Tone::Working,
                headline: "Running…".into(),
                hint: Some("The output shows below as it arrives. Stop ends it.".into()),
            },
        ),
    }
    // The id changes when the run ends, so the finished card starts folded.
    egui::CollapsingHeader::new("Show details")
        .id_salt(("tool_details", &run.key, run.human.is_some()))
        .default_open(run.human.is_none())
        .show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(&run.command).monospace().small()).wrap());
            ui.add_space(4.0);
            code_block(ui, ("tool_output", &run.key), &run.text, 320.0);
        });
}
