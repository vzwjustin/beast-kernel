//! BEAST for Linux: a native egui window. It draws a `beast_gui::Model`.
//! It has no web view and does not load a URL. It spawns the local `beast`
//! CLI and does not read subscription tokens.
//!
//! Layout: a top bar (workspace, branch, meters), a sidebar of sessions, a
//! centred reply_items with a composer under it, and a Changes panel on the
//! right. `chat.rs` draws the reply_items, `theme.rs` the look.

mod chat;
mod theme;
mod tools_ui;

use std::path::PathBuf;
use std::time::Duration;

use beast_gui::remember::{
    config_dir, load, load_theme, save_theme, startup_workspace, ThemeChoice,
};
use beast_gui::{
    contract_chip, describe_missing_beast, group_sessions, locate, meter_summary, reply_items,
    status_tone, status_word, today_number, Human, Item, Model, Tone, Welcome,
};
use chat::{column, diff_view, reply, user_bubble, COLUMN};
use eframe::egui;
use egui::{Key, KeyboardShortcut, Margin, Modifiers, RichText};
use theme::{
    code_block, col, dot, install_theme, page, palette, primary, secondary, status_card, tone_color,
};

const NOTICE: &str = "BEAST calls the official CLI and does not read subscription tokens. \
                      The official CLI's own sandbox is outside BEAST's path jail.";

/// Choose the workspace folder.
const SHORTCUT_OPEN: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::O);
/// Send the task, from anywhere. Enter alone sends from the composer.
const SHORTCUT_SEND: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter);
/// Plain Enter, shown on the Send button. The composer reads the key itself.
const SHORTCUT_ENTER: KeyboardShortcut = KeyboardShortcut::new(Modifiers::NONE, Key::Enter);
const SHORTCUT_NEW: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::N);
const SHORTCUT_FOCUS: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);
const SHORTCUT_SIDEBAR: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::B);
const SHORTCUT_CHANGES: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::D);
/// The command palette of tools. A `/` at the start of the composer opens it too.
const SHORTCUT_PALETTE: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::P);

/// Below this width the sidebar is hidden, and below the next the Changes panel.
const SIDEBAR_MIN_WIDTH: f32 = 720.0;
const CHANGES_MIN_WIDTH: f32 = 1000.0;

/// Starting points for the composer. They only fill the text box.
const SUGGESTIONS: [&str; 3] =
    ["Fix the failing test", "Explain this repo", "Review my last change"];

fn main() -> eframe::Result {
    let mut workspace = None;
    for arg in std::env::args().skip(1) {
        if arg.starts_with('-') {
            println!("usage: beast-gui [WORKSPACE]\n\n{NOTICE}\nbeast is found via BEAST_BIN, the directory of this app, /usr/local/bin, then PATH.");
            return Ok(());
        }
        workspace = Some(PathBuf::from(arg));
    }
    // The command line wins, then the last workspace, then the current directory.
    let config = config_dir();
    let chosen = workspace.is_some() || config.as_deref().and_then(load).is_some();
    let workspace = startup_workspace(workspace, config.as_deref());
    let saved_theme = config.as_deref().and_then(load_theme);
    let mut model = Model::new(workspace, locate()).remembering(config.clone());
    if !chosen {
        model = model.folder_unchosen();
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("BEAST")
            .with_app_id("beast-gui")
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([520.0, 420.0]),
        ..eframe::NativeOptions::default()
    };
    eframe::run_native(
        "BEAST",
        options,
        Box::new(|cc| {
            install_theme(&cc.egui_ctx);
            if let Some(choice) = saved_theme {
                cc.egui_ctx.set_theme(preference_of(choice));
            }
            Ok(Box::new(App::new(model).with_config(config)))
        }),
    )
}

/// The reply_items of the session on screen, rebuilt only when its events change.
struct OpenSession {
    session: String,
    events: usize,
    items: Vec<Item>,
    contract: Option<Human>,
}

struct App {
    model: Model,
    sidebar_open: bool,
    changes_open: bool,
    settings_open: bool,
    focus_composer: bool,
    fitted: bool,
    reply_items: Option<OpenSession>,
    /// The sidebar group to open on the next frame, after a tool was chosen elsewhere.
    reveal: Option<String>,
    palette: tools_ui::PaletteState,
    /// Whether the sidebar lists every session or only the recent ones.
    all_sessions: bool,
    /// Where the theme choice is kept, next to the remembered workspace.
    config: Option<PathBuf>,
    /// Why the theme choice was not kept, when it was not.
    theme_note: Option<String>,
}

fn preference_of(choice: ThemeChoice) -> egui::ThemePreference {
    match choice {
        ThemeChoice::System => egui::ThemePreference::System,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
        ThemeChoice::Light => egui::ThemePreference::Light,
    }
}

fn choice_of(preference: egui::ThemePreference) -> ThemeChoice {
    match preference {
        egui::ThemePreference::System => ThemeChoice::System,
        egui::ThemePreference::Dark => ThemeChoice::Dark,
        egui::ThemePreference::Light => ThemeChoice::Light,
    }
}

impl App {
    fn new(model: Model) -> Self {
        Self {
            model,
            sidebar_open: true,
            changes_open: true,
            settings_open: false,
            focus_composer: false,
            fitted: false,
            reply_items: None,
            reveal: None,
            palette: tools_ui::PaletteState::default(),
            all_sessions: false,
            config: None,
            theme_note: None,
        }
    }

    fn with_config(mut self, config: Option<PathBuf>) -> Self {
        self.config = config;
        self
    }

    /// Use `preference` now and keep it for the next launch.
    fn choose_theme(&mut self, ctx: &egui::Context, preference: egui::ThemePreference) {
        ctx.set_theme(preference);
        if let Some(dir) = &self.config {
            self.theme_note = save_theme(dir, choice_of(preference))
                .err()
                .map(|error| format!("The theme choice was not remembered: {error}"));
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx);
    }
}

fn composer_id() -> egui::Id {
    egui::Id::new("composer")
}

fn read_only(ui: &mut egui::Ui, text: &str, rows: usize) {
    egui::ScrollArea::vertical().id_salt(("ro", rows)).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(&mut text.to_string().as_str())
                .font(egui::TextStyle::Monospace)
                .desired_rows(rows)
                .desired_width(f32::INFINITY),
        );
    });
}

impl App {
    /// One frame. Separate from `eframe::App::update` so a test can run it.
    fn show(&mut self, ctx: &egui::Context) {
        self.fit_to_screen(ctx);
        self.model.start();
        let live = self.model.tick();
        ctx.request_repaint_after(Duration::from_millis(if live { 100 } else { 500 }));
        self.shortcuts(ctx);
        self.refresh_open_session();

        let width = ctx.content_rect().width();
        let p = palette(ctx);
        egui::TopBottomPanel::top("workspace")
            .frame(page(p.panel, Margin::symmetric(20, 10)))
            .show(ctx, |ui| self.top_bar(ui, width));
        egui::TopBottomPanel::bottom("notice")
            .frame(page(p.window, Margin::symmetric(28, 8)))
            .show(ctx, |ui| ui.label(RichText::new(NOTICE).small().weak()));
        let main = || page(p.window, Margin::symmetric(28, 22));
        if self.model.beast().is_none() {
            egui::CentralPanel::default().frame(main()).show(ctx, |ui| self.missing_beast(ui));
            return;
        }
        if self.model.welcome() == Some(Welcome::ChooseFolder) {
            egui::CentralPanel::default().frame(main()).show(ctx, |ui| self.welcome(ui));
            return;
        }
        if self.sidebar_open && width >= SIDEBAR_MIN_WIDTH {
            egui::SidePanel::left("sidebar")
                .default_width(280.0)
                .width_range(220.0..=380.0)
                .frame(page(p.panel, Margin::symmetric(14, 12)))
                .show(ctx, |ui| self.sidebar(ui));
        }
        if self.changes_open && width >= CHANGES_MIN_WIDTH {
            egui::SidePanel::right("changes")
                .default_width(400.0)
                .width_range(280.0..=700.0)
                .frame(page(p.panel, Margin::symmetric(14, 12)))
                .show(ctx, |ui| self.changes_panel(ui));
        }
        if self.model.open.is_some() {
            egui::CentralPanel::default()
                .frame(page(p.window, Margin::symmetric(24, 16)))
                .show(ctx, |ui| self.tool_view(ui));
        } else {
            egui::TopBottomPanel::bottom("composer_panel")
                .frame(page(p.window, Margin::symmetric(24, 12)))
                .show(ctx, |ui| column(ui, COLUMN, |ui| self.composer(ui)));
            if let Some(query) = self.composer_palette(ctx) {
                egui::TopBottomPanel::bottom("palette_panel")
                    .frame(page(p.window, Margin::symmetric(24, 4)))
                    .show(ctx, |ui| {
                        column(ui, COLUMN, |ui| self.composer_palette_panel(ui, &query));
                    });
            }
            egui::CentralPanel::default()
                .frame(page(p.window, Margin::symmetric(24, 16)))
                .show(ctx, |ui| self.reply_view(ui));
        }
        self.palette_window(ctx);
        self.settings(ctx);
    }

    /// The first frame: a window larger than the screen is brought down to it.
    fn fit_to_screen(&mut self, ctx: &egui::Context) {
        if self.fitted {
            return;
        }
        let Some(monitor) = ctx.input(|input| input.viewport().monitor_size) else { return };
        self.fitted = true;
        let current = ctx.content_rect().size();
        let target = egui::vec2(current.x.min(monitor.x * 0.95), current.y.min(monitor.y * 0.9));
        if target != current {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(target));
        }
    }

    /// Shortcuts work wherever the keyboard focus is, so they are taken before
    /// any widget sees the key. The most specific comes first.
    fn shortcuts(&mut self, ctx: &egui::Context) {
        let take = |shortcut: &KeyboardShortcut| ctx.input_mut(|i| i.consume_shortcut(shortcut));
        if take(&SHORTCUT_CHANGES) {
            self.changes_open = !self.changes_open;
        }
        if take(&SHORTCUT_PALETTE) && self.model.beast().is_some() {
            self.palette.standalone = !self.palette.standalone;
            self.palette.query.clear();
            self.palette.selected = 0;
        }
        self.palette_keys(ctx);
        if take(&SHORTCUT_SEND) && self.model.beast().is_some() {
            self.model.run_task();
        }
        if take(&SHORTCUT_OPEN) && !self.model.browsing() {
            self.model.browse();
        }
        if take(&SHORTCUT_SIDEBAR) {
            self.sidebar_open = !self.sidebar_open;
        }
        if take(&SHORTCUT_NEW) {
            self.model.new_task();
            self.focus_composer = true;
        }
        if take(&SHORTCUT_FOCUS) {
            self.model.open = None;
            self.focus_composer = true;
        }
    }

    /// Keep the reply_items of the selected session up to date.
    fn refresh_open_session(&mut self) {
        let Some(watch) = &self.model.watch else {
            self.reply_items = None;
            return;
        };
        let session = &watch.state.session_id;
        let fresh = self
            .reply_items
            .as_ref()
            .is_some_and(|c| &c.session == session && c.events == watch.events.len());
        if !fresh {
            self.reply_items = Some(OpenSession {
                session: session.clone(),
                events: watch.events.len(),
                items: reply_items(&watch.events),
                contract: contract_chip(&watch.events),
            });
        }
    }

    fn top_bar(&mut self, ui: &mut egui::Ui, width: f32) {
        // Wraps, so a narrow window moves the buttons to a second line and clips nothing.
        ui.horizontal_wrapped(|ui| {
            let label = ui.label("Workspace");
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut self.model.workspace_text)
                        .margin(Margin::symmetric(8, 6))
                        // A wrapping row reports its whole width, so the label and the buttons are taken off it.
                        .desired_width(
                            (ui.available_width() - label.rect.width() - 260.0).max(120.0),
                        ),
                )
                .labelled_by(label.id);
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if secondary(ui, true, "Open", None).clicked() || enter {
                self.model.apply_workspace();
            }
            if secondary(ui, !self.model.browsing(), "Browse…", Some(&SHORTCUT_OPEN))
                .on_hover_text("Choose the workspace folder in a file dialog.")
                .clicked()
            {
                self.model.browse();
            }
        });
        if self.model.beast().is_some() && self.model.welcome() != Some(Welcome::ChooseFolder) {
            self.running_chips(ui);
            ui.horizontal(|ui| {
                // The Changes toggle is laid out first, from the right, and the rest
                // takes what is left, so a narrow window cuts the meters and nothing else.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if width >= CHANGES_MIN_WIDTH {
                        let count = self.model.changes.files.len();
                        let name = if count == 0 {
                            "Changes".to_string()
                        } else {
                            format!("Changes ({count})")
                        };
                        if secondary(ui, true, &name, Some(&SHORTCUT_CHANGES)).clicked() {
                            self.changes_open = !self.changes_open;
                        }
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        if width >= SIDEBAR_MIN_WIDTH
                            && secondary(ui, true, "Sidebar", Some(&SHORTCUT_SIDEBAR)).clicked()
                        {
                            self.sidebar_open = !self.sidebar_open;
                        }
                        if let Some(branch) = &self.model.branch {
                            ui.label(RichText::new(format!("branch {branch}")).small().strong());
                        }
                        if let Some(watch) = &self.model.watch {
                            let meters = RichText::new(meter_summary(&watch.state)).small().weak();
                            ui.add(egui::Label::new(meters).truncate());
                        }
                    });
                });
            });
        }
        if let Some(note) = self.model.workspace_note() {
            ui.small(note);
        }
        if let Some(message) = &self.model.workspace_message {
            ui.small(message);
        }
    }

    /// One chip for the task, one for a connect, one for the tool and one for the
    /// worker that are running, each with its own Stop.
    fn running_chips(&mut self, ui: &mut egui::Ui) {
        let task = self.model.running();
        let connect = self.model.running_connect().map(str::to_string);
        let tool = self.model.running_tool().map(str::to_string);
        let serve = self.model.running_serve().map(str::to_string);
        if !task && connect.is_none() && tool.is_none() && serve.is_none() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if task {
                let headline = match self.model.task_elsewhere() {
                    Some(folder) => format!(
                        "Running: task in {}",
                        folder.file_name().map_or_else(
                            || folder.display().to_string(),
                            |name| name.to_string_lossy().into_owned()
                        )
                    ),
                    None => "Running: task".into(),
                };
                let human = Human { tone: Tone::Working, headline, hint: None };
                theme::chip(ui, &human);
                if secondary(ui, true, "Stop task", None)
                    .on_hover_text(
                        "Ask the running task to stop. A connect or tool that is running goes on.",
                    )
                    .clicked()
                {
                    self.model.cancel();
                }
            }
            if let Some(id) = connect {
                let human = Human {
                    tone: Tone::Working,
                    headline: format!("Running: connect {id}"),
                    hint: None,
                };
                theme::chip(ui, &human);
                if secondary(ui, true, "Stop connect", None)
                    .on_hover_text(
                        "Ask the running connect to stop. A task that is running goes on.",
                    )
                    .clicked()
                {
                    self.model.cancel_connect();
                }
            }
            if let Some(name) = tool {
                let human =
                    Human { tone: Tone::Working, headline: format!("Running: {name}"), hint: None };
                theme::chip(ui, &human);
                if secondary(ui, true, "Stop tool", None)
                    .on_hover_text("Ask the running tool to stop. A task that is running goes on.")
                    .clicked()
                {
                    self.model.cancel_tool();
                }
            }
            if let Some(name) = serve {
                let human =
                    Human { tone: Tone::Working, headline: format!("Running: {name}"), hint: None };
                theme::chip(ui, &human);
                if secondary(ui, true, "Stop worker", None)
                    .on_hover_text("Ask the running worker to stop. A task and a tool go on.")
                    .clicked()
                {
                    self.model.cancel_serve();
                }
            }
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.add_space((ui.available_height() * 0.18).max(8.0));
        ui.vertical_centered(|ui| {
            ui.set_max_width(520.0);
            ui.label(RichText::new("Welcome to BEAST").size(32.0).strong());
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "BEAST is an AI helper that works on a project in one of your folders, \
                     and checks its own work before it says it is done.",
                )
                .size(17.0),
            );
            ui.add_space(14.0);
            ui.label("To start, pick the folder you want it to work in.");
            ui.add_space(8.0);
            if primary(ui, !self.model.browsing(), "Choose a folder…", Some(&SHORTCUT_OPEN))
                .clicked()
            {
                self.model.browse();
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("You can also type a path in the box above and press Open.").weak(),
            );
        });
    }

    fn missing_beast(&mut self, ui: &mut egui::Ui) {
        ui.heading("BEAST needs its helper program");
        ui.add_space(4.0);
        status_card(ui, &describe_missing_beast());
        ui.add_space(6.0);
        ui.label("From the BEAST repository, build it and point BEAST_BIN at it:");
        ui.monospace("cargo build --release\nexport BEAST_BIN=\"$PWD/target/release/beast\"");
        ui.label(
            RichText::new(
                "A new BEAST_BIN or PATH is read the next time you launch BEAST. Check again only \
                 looks in the places below again.",
            )
            .weak(),
        );
        ui.add_space(4.0);
        if primary(ui, true, "Check again", None).clicked() {
            self.model.check_again();
        }
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Show details").show(ui, |ui| {
            ui.label(
                "This app does not download a CLI, a toolchain, or a model. It looks for an \
                 executable named beast and stops when that file is not there.",
            );
            ui.label("Search order: BEAST_BIN, the directory that contains this app, /usr/local/bin/beast, then PATH.");
            ui.strong("Checked paths");
            ui.monospace(self.model.located.checked.join("\n"));
        });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        egui::TopBottomPanel::bottom("sidebar_footer")
            .frame(egui::Frame::new())
            .show_inside(ui, |ui| self.sidebar_footer(ui));
        if secondary(ui, true, "New task", Some(&SHORTCUT_NEW)).clicked() {
            self.model.new_task();
            self.focus_composer = true;
        }
        ui.add_space(4.0);
        let p = palette(ui.ctx());
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if let Some(note) = &self.model.sessions_note {
                ui.label(note);
            } else if self.model.sessions.is_empty() {
                ui.label(RichText::new("Nothing has run in this folder yet.").weak());
            }
            let mut picked = None;
            let total = self.model.sessions.len();
            let mut left = if self.all_sessions { usize::MAX } else { tools_ui::RECENT_SESSIONS };
            for (day, rows) in group_sessions(&self.model.sessions, today_number()) {
                if left == 0 {
                    break;
                }
                ui.add_space(6.0);
                ui.label(RichText::new(day.label()).small().strong().color(col(p.weak)));
                for index in rows.into_iter().take(left) {
                    left = left.saturating_sub(1);
                    let row = &self.model.sessions[index];
                    let selected = self.model.selected_session.as_deref() == Some(row.id.as_str());
                    let title = match self.model.titles.get(&row.id) {
                        Some(title) if !title.is_empty() => title.clone(),
                        _ => format!("Session {}", short(&row.id)),
                    };
                    let hover = format!(
                        "{}: {}\n{}\nstatus {}, model {}",
                        status_word(&row.status),
                        title,
                        row.id,
                        row.status,
                        row.model
                    );
                    ui.horizontal(|ui| {
                        dot(ui, tone_color(p, status_tone(&row.status)));
                        let button = egui::Button::selectable(selected, title).truncate();
                        if ui.add(button).on_hover_text(hover).clicked() {
                            picked = Some(row.id.clone());
                        }
                    });
                }
            }
            if total > tools_ui::RECENT_SESSIONS {
                let label = if self.all_sessions {
                    "Show fewer".to_string()
                } else {
                    format!("Show all {total} sessions")
                };
                if ui.small_button(label).clicked() {
                    self.all_sessions = !self.all_sessions;
                }
            }
            if let Some(id) = picked {
                self.model.select_session(&id);
            }
            self.sidebar_tools(ui);
        });
    }

    fn sidebar_footer(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        let workspace = &self.model.workspace;
        let name = workspace
            .file_name()
            .map_or_else(|| workspace.display().to_string(), |n| n.to_string_lossy().into());
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(RichText::new(name).strong()).truncate())
                .on_hover_text(workspace.display().to_string());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if secondary(ui, true, "Settings", None).clicked() {
                    self.settings_open = !self.settings_open;
                }
            });
        });
        // Open from the start only when the window is tall enough to leave the
        // sessions and tools above it some room.
        let roomy = ui.ctx().content_rect().height() >= 820.0;
        egui::CollapsingHeader::new("Subscriptions").default_open(roomy).show(ui, |ui| {
            let mut connect = None;
            for row in self.model.rows() {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&row.name).strong());
                        let mut line = row.installed.clone();
                        if let Some(signed_in) = &row.signed_in {
                            line.push_str(" · ");
                            line.push_str(signed_in);
                        }
                        ui.label(RichText::new(line).small().weak()).on_hover_text(&row.detail);
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary(ui, row.connect_enabled, "Connect", None)
                            .on_hover_text("Runs beast connect. Does not read credential files.")
                            .on_disabled_hover_text(
                                "Connect turns on when the CLI is installed and beast knows how to sign in.",
                            )
                            .clicked()
                        {
                            connect = Some(row.id.clone());
                        }
                    });
                });
            }
            if let Some(id) = connect {
                self.model.connect(&id);
                self.settings_open = true;
            }
            ui.horizontal(|ui| {
                if self.model.activity().is_some() {
                    ui.spinner();
                }
                if secondary(ui, self.model.activity().is_none(), "Refresh Subscriptions", None)
                    .clicked()
                {
                    self.model.load_subscriptions();
                }
            });
        });
    }

    fn settings(&mut self, ctx: &egui::Context) {
        let mut open = self.settings_open;
        egui::Window::new("Settings").open(&mut open).default_width(460.0).show(ctx, |ui| {
            ui.strong("Theme");
            let before = ctx.options(|options| options.theme_preference);
            let mut preference = before;
            ui.horizontal(|ui| {
                for (value, name) in [
                    (egui::ThemePreference::System, "Follow the system"),
                    (egui::ThemePreference::Dark, "Dark"),
                    (egui::ThemePreference::Light, "Light"),
                ] {
                    ui.selectable_value(&mut preference, value, name);
                }
            });
            if preference != before {
                self.choose_theme(ctx, preference);
            }
            ui.label(
                RichText::new(
                    "Your choice is kept for the next launch. When the desktop does not report its theme, as X11 often does not, \"Follow the system\" is dark.",
                )
                .small()
                .weak(),
            );
            if let Some(note) = &self.theme_note {
                ui.label(RichText::new(note).small());
            }
            ui.add_space(8.0);
            ui.strong("beast");
            match self.model.beast() {
                Some(path) => ui.label(format!(
                    "{} (found through {})",
                    path.display(),
                    self.model.located.origin
                )),
                None => ui.label("not found"),
            };
            ui.label(RichText::new(self.model.provider_notes()).small().weak());
            ui.add_space(8.0);
            ui.strong("Connect output");
            ui.monospace(self.model.connect_command_preview());
            read_only(ui, &self.model.connect_output, 6);
            egui::CollapsingHeader::new("Show details").id_salt("subscription_details").show(
                ui,
                |ui| {
                    ui.label(&self.model.subscription_status);
                    if !self.model.subscription_output.is_empty() {
                        read_only(ui, &self.model.subscription_output, 4);
                    }
                },
            );
        });
        self.settings_open = open;
    }

    fn changes_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Changes");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let can_copy = !self.model.changes.raw.is_empty();
                if secondary(ui, can_copy, "Copy diff", None)
                    .on_disabled_hover_text("Select a changed file first.")
                    .clicked()
                {
                    ui.ctx().copy_text(self.model.changes.raw.clone());
                }
            });
        });
        if self.model.changes.files.is_empty() {
            let note = self.model.changes.note.clone().unwrap_or_else(|| {
                "Files this session changes will be listed here, with what changed.".into()
            });
            ui.label(RichText::new(note).weak());
            return;
        }
        let mut picked = None;
        for file in &self.model.changes.files {
            let selected = self.model.changes.selected.as_deref() == Some(file.path.as_str());
            let text = format!("{}   {}", file.path, file.state.label());
            if ui.add(egui::Button::selectable(selected, text).truncate()).clicked() {
                picked = Some(file.path.clone());
            }
        }
        if let Some(path) = picked {
            self.model.select_change(&path);
        }
        ui.separator();
        match &self.model.changes.diff {
            Some(diff) => {
                ui.label(RichText::new(format!("+{}  −{}", diff.added, diff.removed)).strong());
                diff_view(ui, diff);
            }
            None => {
                let note = self
                    .model
                    .changes
                    .note
                    .clone()
                    .unwrap_or_else(|| "Pick a file to see what changed.".to_string());
                ui.label(RichText::new(note).weak());
            }
        }
    }

    fn reply_view(&mut self, ui: &mut egui::Ui) {
        let nothing_yet = self.model.watch.is_none()
            && self.model.pending_task.is_none()
            && self.model.run_status.is_none();
        if nothing_yet {
            self.empty_state(ui);
            return;
        }
        // A live session follows its newest line. A finished one opens at the top,
        // where the answer and the verdict are.
        let following =
            self.model.running() || self.model.watch.as_ref().is_some_and(|w| !w.state.ended);
        let salt = self.model.watch.as_ref().map(|w| w.state.session_id.clone());
        egui::ScrollArea::vertical()
            .id_salt(("reply_items", salt))
            .auto_shrink([false, false])
            .stick_to_bottom(following)
            .show(ui, |ui| {
                column(ui, COLUMN, |ui| {
                    ui.add_space(8.0);
                    match (&self.model.watch, &self.reply_items) {
                        (Some(_), Some(reply_items)) => {
                            for item in &reply_items.items {
                                if let Item::User(text) = item {
                                    user_bubble(ui, text);
                                }
                            }
                            reply(
                                ui,
                                &self.model,
                                &reply_items.items,
                                reply_items.contract.as_ref(),
                            );
                        }
                        _ => self.waiting_reply(ui),
                    }
                    if let Some(note) = &self.model.watch_note {
                        ui.label(note);
                    }
                    ui.add_space(12.0);
                });
            });
    }

    /// Between Send and the session appearing, or after a run that made none.
    fn waiting_reply(&self, ui: &mut egui::Ui) {
        if let Some(task) = &self.model.pending_task {
            user_bubble(ui, task);
        }
        if self.model.running() {
            let starting = Human {
                tone: Tone::Working,
                headline: "Starting…".into(),
                hint: Some("BEAST is getting ready to work.".into()),
            };
            status_card(ui, &starting);
        }
        if let Some(human) = &self.model.run_status {
            status_card(ui, human);
        }
        if self.model.ran() {
            egui::CollapsingHeader::new("Show details").id_salt("run_details").show(ui, |ui| {
                ui.monospace(self.model.run_command_preview());
                code_block(ui, "run_output", &self.model.run_output, 260.0);
            });
        }
    }

    /// A greeting and three ways to start, in place of an empty page.
    fn empty_state(&mut self, ui: &mut egui::Ui) {
        ui.add_space((ui.available_height() * 0.16).max(8.0));
        ui.vertical_centered(|ui| {
            ui.set_max_width(520.0);
            ui.label(RichText::new("Ready when you are").size(30.0).strong());
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "BEAST will work in {}. Describe what you want done, then press Send.",
                    self.model.workspace.display()
                ))
                .size(16.0),
            );
            ui.add_space(14.0);
            for suggestion in SUGGESTIONS {
                let button = egui::Button::new(suggestion).min_size(egui::vec2(300.0, 36.0));
                if ui.add(button).clicked() {
                    self.model.task_text = suggestion.to_string();
                    self.focus_composer = true;
                }
            }
        });
    }

    /// The text box, with the folder, the provider and Send under it.
    fn composer(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        let id = composer_id();
        let focused = ctx.memory(|memory| memory.has_focus(id));
        // A short window gets a one-line box and no hint, so the reply_items keeps room.
        let short = ctx.content_rect().height() < 560.0;
        // Enter sends and Shift+Enter adds a line. The key is taken before the
        // text box sees it, so it does not also type a newline.
        let mut send = false;
        if focused && !ctx.input(|input| input.modifiers.shift) {
            send = ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Enter));
        }
        egui::Frame::new()
            .fill(col(p.surface))
            .stroke(egui::Stroke::new(
                if focused { 2.0_f32 } else { 1.0 },
                col(if focused { p.ring } else { p.border }),
            ))
            .corner_radius(18)
            .inner_margin(Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let label = ui.label(RichText::new("Task").small().weak());
                let edit = ui.add(
                    egui::TextEdit::multiline(&mut self.model.task_text)
                        .id(id)
                        .frame(false)
                        .desired_rows(if short { 1 } else { 2 })
                        .desired_width(f32::INFINITY)
                        .hint_text("Describe what you want done…"),
                );
                if self.focus_composer {
                    self.focus_composer = false;
                    edit.request_focus();
                }
                edit.labelled_by(label.id);
                ui.horizontal(|ui| {
                    let folder = self
                        .model
                        .workspace
                        .file_name()
                        .map_or_else(|| "folder".to_string(), |n| n.to_string_lossy().into());
                    let chip = egui::Button::new(folder).truncate();
                    if ui
                        .add_enabled(!self.model.browsing(), chip)
                        .on_hover_text("Choose a different folder (Ctrl+O).")
                        .clicked()
                    {
                        self.model.browse();
                    }
                    egui::ComboBox::from_id_salt("provider")
                        .selected_text(self.model.provider.clone())
                        .show_ui(ui, |ui| {
                            for row in self.model.rows() {
                                ui.selectable_value(
                                    &mut self.model.provider,
                                    row.id.clone(),
                                    format!("{} ({})", row.name, row.id),
                                );
                            }
                            ui.selectable_value(
                                &mut self.model.provider,
                                "mock".into(),
                                "mock (mock)",
                            );
                        });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.model.running() {
                            if secondary(ui, true, "Stop", None)
                                .on_hover_text("Ask the running task to stop.")
                                .clicked()
                            {
                                self.model.cancel();
                            }
                            ui.spinner();
                        } else {
                            let reason = self.model.run_block_reason();
                            let button =
                                primary(ui, reason.is_none(), "Send", Some(&SHORTCUT_ENTER));
                            send |= match &reason {
                                Some(reason) => button.on_disabled_hover_text(reason).clicked(),
                                None => button.clicked(),
                            };
                        }
                    });
                });
            });
        if let Some(reason) = self.model.run_block_reason().filter(|_| !self.model.running()) {
            ui.label(RichText::new(reason).small().weak());
        }
        if !short {
            ui.label(
                RichText::new(
                    "Enter sends · Shift+Enter adds a line · / opens the tools · Ctrl+K comes back here",
                )
                    .small()
                    .weak(),
            );
        }
        if send {
            self.model.run_task();
        }
    }
}

/// The first eight characters of a session id.
fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// The accessibility tree egui builds for the window, read without a screen
/// reader: egui hands the same `TreeUpdate` to AT-SPI that this test inspects.
#[cfg(test)]
mod tests {
    use super::*;
    use beast_gui::subscriptions::Record;
    use beast_gui::{contrast_ratio, Located};
    use egui::accesskit::{Node, NodeId, Role, TreeUpdate};
    use theme::{Palette, DARK, LIGHT};

    fn app(beast: Option<&str>) -> App {
        let workspace = tempfile::tempdir().unwrap().keep();
        let located = Located { path: beast.map(PathBuf::from), ..Located::default() };
        App::new(Model::new(workspace, located))
    }

    /// Run frames with accessibility on and return the last full tree update.
    fn tree(app: &mut App) -> TreeUpdate {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        let mut last = None;
        for _ in 0..3 {
            let output = ctx.run(egui::RawInput::default(), |ctx| app.show(ctx));
            last = output.platform_output.accesskit_update.or(last);
        }
        last.expect("egui produced no accessibility update")
    }

    fn text(node: &Node) -> &str {
        node.label().or_else(|| node.value()).unwrap_or("")
    }

    /// A node of `role` named `name`. A button that shows its keyboard shortcut
    /// is named `name` followed by the shortcut ("Send Enter"), which a screen
    /// reader reads out, so that counts as the same name.
    fn find<'a>(update: &'a TreeUpdate, role: Role, name: &str) -> Option<&'a (NodeId, Node)> {
        update.nodes.iter().find(|(_, node)| {
            node.role() == role && {
                let label = text(node);
                label == name || (role == Role::Button && label.starts_with(&format!("{name} ")))
            }
        })
    }

    fn texts(update: &TreeUpdate) -> Vec<&str> {
        update.nodes.iter().map(|(_, node)| text(node)).collect()
    }

    /// An app on a workspace with one stored session made of `events`, selected.
    fn app_with_session(status: &str, events: &[(&str, serde_json::Value)]) -> App {
        let workspace = tempfile::tempdir().unwrap().keep();
        let path = beast_store::db_path(&workspace);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = beast_store::Store::open(&path).unwrap();
        store
            .create_session(&beast_store::SessionRow {
                id: "s1".into(),
                created_at: "2999-01-01T00:00:00.000Z".into(),
                updated_at: "t".into(),
                provider: "mock".into(),
                model: "m".into(),
                status: "running".into(),
                workspace: "w".into(),
                parent_id: None,
            })
            .unwrap();
        for (kind, payload) in events {
            store.append_event("s1", kind, payload.clone()).unwrap();
        }
        store.update_session("s1", status, "m", "mock").unwrap();
        let located = Located { path: Some(PathBuf::from("/bin/true")), ..Located::default() };
        let mut app = App::new(Model::new(workspace, located));
        app.model.select_session("s1");
        app
    }

    #[test]
    fn the_workspace_bar_is_in_the_tree_with_a_named_text_box_and_buttons() {
        let update = tree(&mut app(None));
        assert!(update.tree.is_some(), "no tree root: accesskit is not on");
        let (label_id, _) = find(&update, Role::Label, "Workspace").expect("Workspace label");
        for name in ["Open", "Browse…", "Check again"] {
            let (_, node) = find(&update, Role::Button, name)
                .unwrap_or_else(|| panic!("no button named {name}"));
            assert!(!node.is_disabled(), "{name}");
        }
        let (_, edit) = update
            .nodes
            .iter()
            .find(|(_, node)| node.role() == Role::TextInput)
            .expect("a text box");
        assert_eq!(edit.labelled_by(), [*label_id], "the box is named by its label");
    }

    #[test]
    fn the_main_window_names_the_task_box_and_send_and_says_why_send_is_off() {
        let update = tree(&mut app(Some("/bin/true")));
        let (task_label, _) = find(&update, Role::Label, "Task").expect("Task label");
        assert!(
            update.nodes.iter().any(|(_, node)| node.role() == Role::MultilineTextInput
                && node.labelled_by() == [*task_label]),
            "the task box is not named by its label"
        );
        let (_, send) = find(&update, Role::Button, "Send").expect("Send button");
        assert!(send.is_disabled(), "Send is off with no task");
        assert!(
            update.nodes.iter().any(|(_, node)| text(node).starts_with("Enter a task")),
            "the reason Send is off is not in the tree"
        );
        assert!(find(&update, Role::Button, "Refresh Subscriptions").is_some());
        assert!(find(&update, Role::Button, "New task").is_some());
    }

    #[test]
    fn the_shortcuts_are_in_the_button_names() {
        let update = tree(&mut app(Some("/bin/true")));
        let all = texts(&update);
        for name in ["Send Enter", "Browse… Ctrl+O", "New task Ctrl+N", "Sidebar Ctrl+B"] {
            assert!(find(&update, Role::Button, name).is_some(), "{name}: {all:?}");
        }
    }

    fn press(key: Key, modifiers: Modifiers) -> egui::RawInput {
        egui::RawInput {
            events: vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }],
            modifiers,
            ..egui::RawInput::default()
        }
    }

    fn settle(ctx: &egui::Context, app: &mut App) {
        for _ in 0..400 {
            let _ = ctx.run(egui::RawInput::default(), |ctx| app.show(ctx));
            if app.model.activity().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn ctrl_enter_sends_ctrl_o_opens_the_dialog_and_the_toggles_flip() {
        let ctx = egui::Context::default();
        install_theme(&ctx);
        let mut app = app(Some("/bin/true"));
        // Without a task Ctrl+Enter does nothing, as Send does nothing.
        let _ = ctx.run(press(Key::Enter, Modifiers::COMMAND), |ctx| app.show(ctx));
        assert_eq!(app.model.welcome(), Some(Welcome::FirstTask), "Send without a task did run");
        app.model.task_text = "say hi".into();
        // The subscriptions read is still a job, so wait for it and then send.
        settle(&ctx, &mut app);
        let _ = ctx.run(press(Key::Enter, Modifiers::COMMAND), |ctx| app.show(ctx));
        assert_eq!(app.model.welcome(), None, "Ctrl+Enter did not send the task");
        assert_eq!(app.model.pending_task.as_deref(), Some("say hi"));
        assert!(app.model.task_text.is_empty(), "the composer is cleared when the task is sent");
        assert!(!app.model.browsing());
        let _ = ctx.run(press(Key::O, Modifiers::COMMAND), |ctx| app.show(ctx));
        assert!(app.model.browsing(), "Ctrl+O did not open the folder dialog");
        // Ctrl+B hides the sidebar, Ctrl+Shift+D the Changes panel, Ctrl+K focuses the composer.
        assert!(app.sidebar_open && app.changes_open);
        let _ = ctx.run(press(Key::B, Modifiers::COMMAND), |ctx| app.show(ctx));
        assert!(!app.sidebar_open);
        let _ =
            ctx.run(press(Key::D, Modifiers::COMMAND.plus(Modifiers::SHIFT)), |ctx| app.show(ctx));
        assert!(!app.changes_open);
        // Ctrl+K asks for the focus, and the composer takes it in the same frame.
        assert!(!app.focus_composer);
        let _ = ctx.run(press(Key::K, Modifiers::COMMAND), |ctx| app.show(ctx));
        assert!(!app.focus_composer, "Ctrl+K was not taken by the composer");
        // The text box keeps the focus on the next frames. A panel that shared its
        // id would swallow clicks and typing, as it once did.
        let _ = ctx.run(egui::RawInput::default(), |ctx| app.show(ctx));
        assert!(
            ctx.memory(|memory| memory.has_focus(composer_id())),
            "the composer did not keep the focus after Ctrl+K"
        );
    }

    #[test]
    fn a_first_launch_welcomes_the_person_with_one_obvious_button() {
        let located = Located { path: Some(PathBuf::from("/bin/true")), ..Located::default() };
        let workspace = tempfile::tempdir().unwrap().keep();
        let mut first = App::new(Model::new(workspace, located).folder_unchosen());
        let update = tree(&mut first);
        let (_, button) = find(&update, Role::Button, "Choose a folder…").expect("welcome button");
        assert!(!button.is_disabled());
        let all = texts(&update);
        assert!(all.iter().any(|t| t.starts_with("Welcome to BEAST")), "{all:?}");
        assert!(all.iter().any(|t| t.contains("checks its own work")), "{all:?}");
        assert!(find(&update, Role::Button, "Send").is_none(), "the composer waits for a folder");
        // With a folder and no session yet, there is a greeting and three starting points.
        first.model.workspace_text = first.model.workspace.display().to_string();
        first.model.apply_workspace();
        let update = tree(&mut first);
        let all = texts(&update).join("|");
        assert!(all.contains("Ready when you are"), "{all}");
        for chip in SUGGESTIONS {
            assert!(find(&update, Role::Button, chip).is_some(), "no chip {chip}: {all}");
        }
    }

    #[test]
    fn a_session_reads_as_a_conversation_with_cards_a_chip_and_details() {
        let verified = serde_json::json!({"verdict": "verified", "checks": 1});
        let mut app = app_with_session(
            "verified",
            &[
                ("user_instruction", serde_json::json!({"text": "make the tests pass"})),
                (
                    "model_response",
                    serde_json::json!({"text": "Fixed it.", "message": {"blocks": [
                        {"type": "tool_call", "id": "c1", "name": "shell",
                         "arguments": {"command": "cargo test"}}
                    ]}}),
                ),
                (
                    "tool_result",
                    serde_json::json!({"id": "c1", "name": "shell", "exit_code": 101,
                        "is_error": true, "files": [],
                        "output": "test result: FAILED. 1 passed; 1 failed; 0 ignored"}),
                ),
                ("verification", verified),
            ],
        );
        let update = tree(&mut app);
        let all = texts(&update);
        for wanted in [
            "make the tests pass",
            "Finished — all checks passed",
            "Verified — 1 check passed",
            "Fixed it.",
            "Steps (1)",
            "Show details",
        ] {
            assert!(all.iter().any(|t| t.contains(wanted)), "{wanted}: {all:?}");
        }
        // The failed test card is open, so its output is already in the tree.
        assert!(all.iter().any(|t| t.contains("1 passed; 1 failed")), "{all:?}");
        // The session is in the sidebar under its day, titled with its task.
        assert!(all.contains(&"Today"), "{all:?}");
    }

    #[test]
    fn a_missing_beast_and_a_stopped_run_are_said_in_words() {
        let all = texts(&tree(&mut app(None))).join("|");
        assert!(all.contains("Couldn't find beast — set BEAST_BIN or install it"), "{all}");
        let mut with = app(Some("/bin/true"));
        with.model.task_text = "say hi".into();
        let ctx = egui::Context::default();
        install_theme(&ctx);
        settle(&ctx, &mut with);
        with.model.run_task();
        settle(&ctx, &mut with);
        with.model.run_status = Some(describe_missing_beast());
        let all = texts(&tree(&mut with)).join("|");
        assert!(all.contains("Couldn't find beast"), "{all}");
        assert!(all.contains("say hi"), "the task shows as the person's message: {all}");
    }

    #[test]
    fn the_sidebar_and_changes_panel_fold_away_in_a_narrow_window() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        let mut app = app(Some("/bin/true"));
        let mut buttons = |width: f32| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 700.0),
                )),
                ..egui::RawInput::default()
            };
            let mut last = None;
            for _ in 0..2 {
                let output = ctx.run(input.clone(), |ctx| app.show(ctx));
                last = output.platform_output.accesskit_update.or(last);
            }
            let update = last.unwrap();
            let has = |name: &str| find(&update, Role::Button, name).is_some();
            (has("New task"), has("Changes"))
        };
        assert_eq!(buttons(1400.0), (true, true));
        assert_eq!(buttons(900.0), (true, false));
        assert_eq!(buttons(600.0), (false, false));
    }

    /// Frames on one context, so focus and open menus carry over. Returns the last tree.
    fn frames(
        ctx: &egui::Context,
        app: &mut App,
        input: egui::RawInput,
        count: usize,
    ) -> TreeUpdate {
        let mut last = None;
        for index in 0..count {
            let input = if index == 0 { input.clone() } else { egui::RawInput::default() };
            let output = ctx.run(input, |ctx| app.show(ctx));
            last = output.platform_output.accesskit_update.or(last);
        }
        last.expect("no accessibility update")
    }

    fn live_app() -> (egui::Context, App) {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        let mut app = app(Some("/bin/true"));
        settle(&ctx, &mut app);
        (ctx, app)
    }

    #[test]
    fn the_sidebar_lists_the_tool_groups_and_a_group_opens_to_its_tools() {
        let (ctx, mut app) = live_app();
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        for group in [
            "Tools",
            "Understand code",
            "Review and merge",
            "Run and compare",
            "Debug",
            "Release and trust",
        ] {
            assert!(all.contains(&group), "{group}: {all:?}");
        }
        // Groups start closed, so no tool row is in the tree yet.
        assert!(find(&update, Role::Button, "Code search").is_none());
        assert!(find(&update, Role::Button, "New task").is_some(), "New task stays on top");
        // A tool chosen elsewhere opens its group.
        app.reveal = Some("Understand code".into());
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        for tool in [
            "Code search",
            "Impact and imports",
            "Tests for a change",
            "Callers of a name",
            "Crate genome",
        ] {
            assert!(find(&update, Role::Button, tool).is_some(), "{tool}");
        }
        // The open state is kept by egui in memory, so the group is still open without being asked.
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(find(&update, Role::Button, "Code search").is_some());
    }

    #[test]
    fn a_tool_page_replaces_the_conversation_and_a_new_task_brings_it_back() {
        let (ctx, mut app) = live_app();
        app.model.open_tool(beast_gui::tools::Open::Tool(&beast_gui::tools::GROUPS[0].tools[0]));
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Code search"), "{all:?}");
        assert!(all.contains(&"What to look for"), "{all:?}");
        assert!(find(&update, Role::Button, "Run").is_some());
        assert!(
            find(&update, Role::Button, "Send").is_none(),
            "the composer is not on a tool page"
        );
        app.model.new_task();
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(find(&update, Role::Button, "Send").is_some(), "the chat is back");
        assert!(!texts(&update).contains(&"What to look for"));
    }

    #[test]
    fn every_tool_page_draws_its_labelled_fields_and_a_run_button() {
        let (ctx, mut app) = live_app();
        for tool in beast_gui::tools::all_tools() {
            for index in 0..tool.modes.len() {
                app.model.open_tool(beast_gui::tools::Open::Tool(tool));
                app.model.tool_mode = index;
                let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
                let all = texts(&update);
                assert!(all.contains(&tool.title), "{}: {all:?}", tool.id);
                let mode = &tool.modes[index];
                if tool.modes.len() > 1 {
                    assert!(all.contains(&mode.label), "{}: mode {}", tool.id, mode.label);
                }
                for field in mode.fields {
                    assert!(
                        all.contains(&field.label)
                            || (field.kind == beast_gui::tools::Kind::Check
                                && update.nodes.iter().any(|(_, n)| text(n) == field.label)),
                        "{}: no label {}: {all:?}",
                        mode.id,
                        field.label
                    );
                }
                assert!(find(&update, Role::Button, "Run").is_some(), "{}", mode.id);
            }
        }
    }

    #[test]
    fn a_session_field_starts_filled_with_the_open_session() {
        let mut app = app_with_session(
            "verified",
            &[("user_instruction", serde_json::json!({"text": "hi"}))],
        );
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        // The first frame reads the session list; open the tool after it.
        frames(&ctx, &mut app, egui::RawInput::default(), 1);
        app.model.open_tool(beast_gui::tools::Open::Tool(
            beast_gui::tools::all_tools().find(|tool| tool.id == "debug").unwrap(),
        ));
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(
            update
                .nodes
                .iter()
                .any(|(_, node)| node.role() == Role::TextInput && text(node) == "s1"),
            "the session box is not filled with s1"
        );
    }

    #[test]
    fn a_slash_in_the_composer_opens_the_palette_and_enter_opens_a_tool() {
        let (ctx, mut app) = live_app();
        app.focus_composer = true;
        frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(ctx.memory(|m| m.has_focus(composer_id())));
        // No slash, no palette.
        assert!(find(
            &frames(&ctx, &mut app, egui::RawInput::default(), 1),
            Role::Button,
            "Bill of materials"
        )
        .is_none());
        app.model.task_text = "/sbom".into();
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(find(&update, Role::Button, "Bill of materials").is_some(), "{:?}", texts(&update));
        assert!(
            find(&update, Role::Button, "Code search").is_none(),
            "the list is filtered as you type"
        );
        // Enter opens the page and does not send the text as a task.
        frames(&ctx, &mut app, press(Key::Enter, Modifiers::NONE), 2);
        assert!(app.model.pending_task.is_none(), "Enter in the palette sent a task");
        match &app.model.open {
            Some(beast_gui::tools::Open::Tool(tool)) => assert_eq!(tool.id, "sbom"),
            other => panic!("{other:?}"),
        }
        assert!(app.model.task_text.is_empty());
        // Its group is open in the sidebar.
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(find(&update, Role::Button, "Package a release").is_some());
    }

    #[test]
    fn escape_closes_the_slash_palette_and_down_moves_the_choice() {
        let (ctx, mut app) = live_app();
        app.focus_composer = true;
        frames(&ctx, &mut app, egui::RawInput::default(), 2);
        app.model.task_text = "/".into();
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(
            find(&update, Role::Button, "Code search").is_some(),
            "a bare slash lists every tool"
        );
        frames(&ctx, &mut app, press(Key::ArrowDown, Modifiers::NONE), 2);
        assert_eq!(app.palette.selected, 1);
        frames(&ctx, &mut app, press(Key::Enter, Modifiers::NONE), 2);
        match &app.model.open {
            Some(beast_gui::tools::Open::Tool(tool)) => assert_eq!(tool.id, "impact"),
            other => panic!("{other:?}"),
        }
        // Back in the chat, Esc dismisses the list and keeps the text.
        app.model.new_task();
        app.focus_composer = true;
        frames(&ctx, &mut app, egui::RawInput::default(), 2);
        app.model.task_text = "/x".into();
        frames(&ctx, &mut app, egui::RawInput::default(), 2);
        frames(&ctx, &mut app, press(Key::Escape, Modifiers::NONE), 2);
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert_eq!(app.model.task_text, "/x");
        assert!(app.model.open.is_none());
        assert!(
            !texts(&update)
                .iter()
                .any(|t| t.starts_with("No tool matches") || t.starts_with("Tools  ")),
            "the list is still showing after Esc"
        );
    }

    #[test]
    fn ctrl_shift_p_opens_a_search_box_and_esc_closes_it() {
        let (ctx, mut app) = live_app();
        let both = Modifiers::COMMAND.plus(Modifiers::SHIFT);
        let update = frames(&ctx, &mut app, press(Key::P, both), 3);
        assert!(app.palette.standalone);
        let (label, _) = find(&update, Role::Label, "Search tools").expect("the search label");
        assert!(
            update
                .nodes
                .iter()
                .any(|(_, n)| n.role() == Role::TextInput && n.labelled_by() == [*label]),
            "the search box is not named by its label"
        );
        assert!(find(&update, Role::Button, "Lessons").is_some(), "every tool is listed");
        frames(&ctx, &mut app, press(Key::Escape, Modifiers::NONE), 2);
        assert!(!app.palette.standalone);
    }

    fn sleeping_app() -> (egui::Context, App) {
        let dir = tempfile::tempdir().unwrap().keep();
        let script = dir.join("beast");
        // Only a run or a tool sleeps; the reads at start-up end at once.
        std::fs::write(
            &script,
            "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in run|sbom|serve|connect) exec sleep 30;; esac; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let located = Located { path: Some(script), ..Located::default() };
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        let mut app = App::new(Model::new(dir, located));
        settle(&ctx, &mut app);
        (ctx, app)
    }

    #[test]
    fn the_top_bar_shows_a_chip_and_a_stop_for_the_task_and_for_the_tool() {
        let (ctx, mut app) = sleeping_app();
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        assert!(texts(&update).iter().all(|t| !t.starts_with("Running:")), "nothing runs yet");
        app.model.task_text = "keep going".into();
        app.model.run_task();
        let sbom = beast_gui::tools::mode_by_id("sbom").unwrap();
        app.model.run_tool(sbom);
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: task"), "{all:?}");
        assert!(all.contains(&"Running: Bill of materials"), "{all:?}");
        assert!(find(&update, Role::Button, "Stop task").is_some(), "{all:?}");
        assert!(find(&update, Role::Button, "Stop tool").is_some(), "{all:?}");
        // The tool's own page and the composer each keep working beside them.
        app.model.cancel_tool();
        let start = std::time::Instant::now();
        while app.model.running_tool().is_some() {
            assert!(start.elapsed() < Duration::from_secs(20));
            frames(&ctx, &mut app, egui::RawInput::default(), 1);
            std::thread::sleep(Duration::from_millis(10));
        }
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: task"), "{all:?}");
        assert!(find(&update, Role::Button, "Stop tool").is_none(), "{all:?}");
        app.model.cancel();
        while app.model.running() {
            assert!(start.elapsed() < Duration::from_secs(20));
            frames(&ctx, &mut app, egui::RawInput::default(), 1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Click the button named exactly `name`, the way a person does: the pointer
    /// moves onto it, then is pressed, then released, each in its own frame. The
    /// place comes from the button's bounds in the accessibility tree.
    fn click(ctx: &egui::Context, app: &mut App, name: &str) {
        let update = frames(ctx, app, egui::RawInput::default(), 2);
        let (_, node) = update
            .nodes
            .iter()
            .find(|(_, node)| node.role() == Role::Button && text(node) == name)
            .unwrap_or_else(|| panic!("no button named {name}: {:?}", texts(&update)));
        assert!(!node.is_disabled(), "{name} is off");
        let bounds = node.bounds().expect("a button has bounds");
        let pos = egui::pos2(
            ((bounds.x0 + bounds.x1) / 2.0) as f32,
            ((bounds.y0 + bounds.y1) / 2.0) as f32,
        );
        let input = |event| egui::RawInput { events: vec![event], ..egui::RawInput::default() };
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frames(ctx, app, input(egui::Event::PointerMoved(pos)), 1);
        frames(ctx, app, input(button(true)), 1);
        frames(ctx, app, input(button(false)), 1);
    }

    fn frames_until(ctx: &egui::Context, app: &mut App, what: &str, done: impl Fn(&App) -> bool) {
        let start = std::time::Instant::now();
        while !done(app) {
            assert!(start.elapsed() < Duration::from_secs(20), "{what}");
            frames(ctx, app, egui::RawInput::default(), 1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_click_on_stop_ends_the_task_and_the_window_shows_it_stopped() {
        let (ctx, mut app) = sleeping_app();
        // The top bar's Stop and the composer's Stop each end the task.
        for stop in ["Stop task", "Stop"] {
            app.model.task_text = "keep going".into();
            app.model.run_task();
            let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
            let all = texts(&update);
            assert!(app.model.running(), "{stop}: the task did not start");
            assert!(all.contains(&"Running: task"), "{all:?}");
            assert!(find(&update, Role::Button, "Send").is_none(), "Send is replaced by Stop");

            click(&ctx, &mut app, stop);
            frames_until(&ctx, &mut app, "the task did not stop", |app| !app.model.running());

            let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
            let all = texts(&update);
            assert!(all.contains(&"Stopped: you cancelled the run"), "{stop}: {all:?}");
            assert!(!all.contains(&"Running: task"), "{stop}: {all:?}");
            assert!(find(&update, Role::Button, "Stop task").is_none(), "{all:?}");
            assert!(find(&update, Role::Button, "Send").is_some(), "Send comes back: {all:?}");
        }
    }

    /// Where `tests/stop_click_x11.rs` presses in the real window: that test cannot
    /// read this window's layout, so these points are kept here, in step with it.
    #[test]
    fn the_stop_task_button_is_under_the_point_the_x11_click_test_presses() {
        const WINDOW: egui::Vec2 = egui::vec2(1180.0, 740.0);
        const STOP_TASK: egui::Pos2 = egui::pos2(197.0, 75.0);
        let (ctx, mut app) = sleeping_app();
        app.model.task_text = "keep going".into();
        app.model.run_task();
        let mut last = None;
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, WINDOW)),
                ..egui::RawInput::default()
            };
            let output = ctx.run(input, |ctx| app.show(ctx));
            last = output.platform_output.accesskit_update.or(last);
        }
        let update = last.expect("no accessibility update");
        let (_, stop) = find(&update, Role::Button, "Stop task").expect("Stop task");
        let bounds = stop.bounds().expect("bounds");
        let inside = (bounds.x0..bounds.x1).contains(&f64::from(STOP_TASK.x))
            && (bounds.y0..bounds.y1).contains(&f64::from(STOP_TASK.y));
        assert!(inside, "Stop task is at {bounds:?}; update the point in tests/stop_click_x11.rs");
        app.model.cancel();
        frames_until(&ctx, &mut app, "the task did not stop", |app| !app.model.running());
    }

    #[test]
    fn a_connect_has_its_own_chip_and_stop_beside_the_task() {
        let (ctx, mut app) = sleeping_app();
        app.model.records = vec![Record {
            id: "claude".into(),
            name: "Claude".into(),
            installed: true,
            signed_in: None,
            detail: String::new(),
            login_command: vec!["claude".into(), "login".into()],
            can_run: true,
            reads_token_files: false,
            docs_url: None,
            binary: None,
        }];
        app.model.task_text = "keep going".into();
        app.model.run_task();
        app.model.connect("claude");
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: task"), "{all:?}");
        assert!(all.contains(&"Running: connect claude"), "{all:?}");
        assert!(find(&update, Role::Button, "Stop task").is_some(), "{all:?}");
        assert!(find(&update, Role::Button, "Stop connect").is_some(), "{all:?}");

        // Stop on the connect: its chip goes, the task's stays.
        click(&ctx, &mut app, "Stop connect");
        frames_until(&ctx, &mut app, "the connect did not stop", |app| {
            app.model.running_connect().is_none()
        });
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: task"), "{all:?}");
        assert!(!all.iter().any(|t| t.starts_with("Running: connect")), "{all:?}");
        assert!(find(&update, Role::Button, "Stop connect").is_none(), "{all:?}");
        assert!(app.model.running());

        // Stop on the task, with a connect running again: the connect's chip stays.
        app.model.connect("claude");
        click(&ctx, &mut app, "Stop task");
        frames_until(&ctx, &mut app, "the task did not stop", |app| !app.model.running());
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: connect claude"), "{all:?}");
        assert!(!all.contains(&"Running: task"), "{all:?}");
        click(&ctx, &mut app, "Stop connect");
        frames_until(&ctx, &mut app, "the connect did not stop", |app| {
            app.model.running_connect().is_none()
        });
    }

    #[test]
    fn a_tick_box_is_square_where_the_theme_rounds_a_plain_one_into_a_circle() {
        fn small_boxes(shape: &egui::epaint::Shape, found: &mut Vec<u8>) {
            match shape {
                egui::epaint::Shape::Vec(shapes) => {
                    shapes.iter().for_each(|shape| small_boxes(shape, found));
                }
                egui::epaint::Shape::Rect(rect) if rect.rect.width() < 20.0 => {
                    found.push(rect.corner_radius.nw);
                }
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        install_theme(&ctx);
        let radius_of_the_box = |square: bool| {
            let mut on = true;
            let output = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    if square {
                        theme::square_checkbox(ui, &mut on, "Tick");
                    } else {
                        ui.checkbox(&mut on, "Tick");
                    }
                });
            });
            let mut found = Vec::new();
            output.shapes.iter().for_each(|clipped| small_boxes(&clipped.shape, &mut found));
            found
        };
        assert_eq!(radius_of_the_box(false), [8], "a plain tick box takes the theme's radius");
        assert_eq!(radius_of_the_box(true), [2], "the square one is nearly square");
    }

    #[test]
    fn a_serving_worker_has_its_own_chip_and_stop_and_the_workers_page_still_runs_a_tool() {
        let (ctx, mut app) = sleeping_app();
        let workers = beast_gui::tools::all_tools().find(|tool| tool.id == "workers").unwrap();
        app.model.open_tool(beast_gui::tools::Open::Tool(workers));
        let serve_at = workers.modes.iter().position(|mode| mode.id == "workers-serve").unwrap();
        app.model.tool_mode = serve_at;
        let serve = &workers.modes[serve_at];
        let mut values = beast_gui::tools::defaults(serve, None);
        let secret = serve.fields.iter().position(|field| field.id == "secret").unwrap();
        values[secret] = "a-long-enough-secret-123".into();
        *app.model.form(serve) = values;
        app.model.run_tool(serve);
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: Start a worker"), "{all:?}");
        assert!(find(&update, Role::Button, "Stop worker").is_some(), "{all:?}");
        // The page of the running worker offers Stop for it.
        assert!(all.contains(&"Stop"), "{all:?}");
        // The tool slot is free: another tool runs beside the worker.
        assert_eq!(app.model.tool_block_reason(), None);
        let sbom = beast_gui::tools::mode_by_id("sbom").unwrap();
        app.model.run_tool(sbom);
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 2);
        let all = texts(&update);
        assert!(all.contains(&"Running: Start a worker"), "{all:?}");
        assert!(all.contains(&"Running: Bill of materials"), "{all:?}");
        assert!(find(&update, Role::Button, "Stop worker").is_some(), "{all:?}");
        assert!(find(&update, Role::Button, "Stop tool").is_some(), "{all:?}");
        app.model.cancel_tool();
        app.model.cancel_serve();
        let start = std::time::Instant::now();
        while app.model.running_tool().is_some() || app.model.running_serve().is_some() {
            assert!(start.elapsed() < Duration::from_secs(20));
            frames(&ctx, &mut app, egui::RawInput::default(), 1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn the_workspace_bar_wraps_in_a_narrow_window_and_clips_nothing() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        install_theme(&ctx);
        let mut app = app(Some("/bin/true"));
        for width in [1180.0_f32, 520.0] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 700.0),
                )),
                ..egui::RawInput::default()
            };
            let update = frames(&ctx, &mut app, input, 3);
            for name in ["Open", "Browse…"] {
                let (_, node) = find(&update, Role::Button, name).expect(name);
                let bounds = node.bounds().expect("the button has a position");
                assert!(
                    bounds.x1 <= f64::from(width) && bounds.x0 >= 0.0,
                    "{name} is cut off at width {width}: {bounds:?}"
                );
            }
        }
    }

    #[test]
    fn the_masked_secret_field_leaves_the_secret_out_of_the_accessibility_tree() {
        const SECRET: &str = "tree-secret-0123456789-xyz";
        let (ctx, mut app) = live_app();
        let mode = beast_gui::tools::mode_by_id("workers-register").unwrap();
        let tool = beast_gui::tools::all_tools().find(|t| t.id == "workers").unwrap();
        app.model.open_tool(beast_gui::tools::Open::Tool(tool));
        app.model.tool_mode = tool.modes.iter().position(|m| m.id == mode.id).unwrap();
        let mut values = beast_gui::tools::defaults(mode, None);
        values[0] = "127.0.0.1:7878".into();
        values[1] = SECRET.into();
        *app.model.form(mode) = values;
        let update = frames(&ctx, &mut app, egui::RawInput::default(), 3);
        let all = texts(&update);
        assert!(all.contains(&"Shared secret"), "{all:?}");
        let secret_box = update
            .nodes
            .iter()
            .find(|(_, node)| node.role() == Role::PasswordInput)
            .expect("the secret box is a password input");
        assert!(text(&secret_box.1) != SECRET);
        for (_, node) in &update.nodes {
            let shown = format!("{:?} {:?}", node.label(), node.value());
            assert!(!shown.contains(SECRET), "the tree holds the secret: {shown}");
        }
        // And the line that says what will run names the variable, not the value.
        assert!(all.iter().any(|t| t.contains("--secret-env BEAST_GUI_SHARED_SECRET")), "{all:?}");
        assert!(!all.iter().any(|t| t.contains(SECRET)));
    }

    #[test]
    fn the_theme_choice_is_kept_and_comes_back_on_the_next_launch() {
        let config = tempfile::tempdir().unwrap();
        let dir = config.path().join("beast-gui");
        let ctx = egui::Context::default();
        install_theme(&ctx);
        let mut app = app(Some("/bin/true")).with_config(Some(dir.clone()));
        app.choose_theme(&ctx, egui::ThemePreference::Light);
        assert_eq!(beast_gui::remember::load_theme(&dir), Some(ThemeChoice::Light));
        assert_eq!(ctx.options(|o| o.theme_preference), egui::ThemePreference::Light);
        app.choose_theme(&ctx, egui::ThemePreference::Dark);
        assert_eq!(beast_gui::remember::load_theme(&dir), Some(ThemeChoice::Dark));
        assert_eq!(app.theme_note, None);
        // A new launch reads the file and applies it the way `main` does.
        let next = egui::Context::default();
        install_theme(&next);
        if let Some(choice) = beast_gui::remember::load_theme(&dir) {
            next.set_theme(preference_of(choice));
        }
        assert_eq!(next.options(|o| o.theme_preference), egui::ThemePreference::Dark);
        // Without a config directory nothing is written and nothing is claimed.
        let mut none = app_without_config();
        none.choose_theme(&ctx, egui::ThemePreference::System);
        assert_eq!(none.theme_note, None);
        // A directory that cannot be written says so.
        let blocked = config.path().join("file");
        std::fs::write(&blocked, "x").unwrap();
        let mut broken = app_without_config().with_config(Some(blocked.join("beast-gui")));
        broken.choose_theme(&ctx, egui::ThemePreference::Light);
        assert!(broken.theme_note.as_deref().unwrap().contains("not remembered"));
    }

    fn app_without_config() -> App {
        app(Some("/bin/true"))
    }

    fn palettes() -> [(&'static str, &'static Palette); 2] {
        [("dark", &DARK), ("light", &LIGHT)]
    }

    #[test]
    fn body_text_meets_wcag_aa_on_every_surface_it_is_drawn_on() {
        for (name, p) in palettes() {
            for (what, text) in [("text", p.text), ("weak text", p.weak)] {
                for (surface, fill) in [
                    ("window", p.window),
                    ("panel", p.panel),
                    ("surface", p.surface),
                    ("hovered surface", p.surface_hover),
                    ("text box", p.input),
                    ("code block", p.code_bg),
                    ("added line", p.added_bg),
                    ("removed line", p.removed_bg),
                ] {
                    let ratio = contrast_ratio(text, fill);
                    assert!(ratio >= 4.5, "{name}: {what} on {surface} is {ratio:.2}");
                }
            }
            // The primary button's label, in every state it can be drawn in.
            for (state, fill) in [("rest", p.accent), ("hover", p.accent_hover)] {
                let ratio = contrast_ratio(p.on_accent, fill);
                assert!(ratio >= 4.5, "{name}: button text on accent ({state}) is {ratio:.2}");
            }
            // Status sentences sit on cards, chips, the sidebar and the page.
            for (tone, color) in [("good", p.good), ("caution", p.caution), ("problem", p.problem)]
            {
                for (surface, fill) in
                    [("window", p.window), ("panel", p.panel), ("surface", p.surface)]
                {
                    let ratio = contrast_ratio(color, fill);
                    assert!(ratio >= 4.5, "{name}: {tone} on {surface} is {ratio:.2}");
                }
            }
            // The outline of a text box or a button must be seen against the page it sits on (3:1 for non-text).
            for (surface, fill) in [
                ("window", p.window),
                ("panel", p.panel),
                ("text box", p.input),
                ("code block", p.code_bg),
            ] {
                let ratio = contrast_ratio(p.border, fill);
                assert!(ratio >= 3.0, "{name}: the border on {surface} is {ratio:.2}");
            }
            // Selected text, and the focus ring against what it is drawn on (3:1 for non-text).
            let ratio = contrast_ratio(p.ring, p.selection);
            assert!(ratio >= 4.5, "{name}: selected text is {ratio:.2}");
            for (surface, fill) in [
                ("window", p.window),
                ("panel", p.panel),
                ("surface", p.surface),
                ("text box", p.input),
            ] {
                let ratio = contrast_ratio(p.ring, fill);
                assert!(ratio >= 3.0, "{name}: the focus ring on {surface} is {ratio:.2}");
            }
        }
    }

    #[test]
    fn the_theme_sets_comfortable_sizes_and_a_visible_focus_ring() {
        let ctx = egui::Context::default();
        install_theme(&ctx);
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            ctx.set_theme(theme);
            let style = ctx.style();
            assert!((style_size(&style, egui::TextStyle::Body) - 15.0).abs() < f32::EPSILON);
            assert!(style_size(&style, egui::TextStyle::Heading) >= 24.0);
            assert!(style.visuals.widgets.active.bg_stroke.width >= 2.0, "focus ring is thin");
            assert!(style.visuals.widgets.inactive.corner_radius.nw >= 6);
            assert_eq!(style.visuals.dark_mode, theme == egui::Theme::Dark);
        }
    }

    fn style_size(style: &egui::Style, text_style: egui::TextStyle) -> f32 {
        style.text_styles[&text_style].size
    }
}
