//! BEAST for Linux: a native egui window. It draws a `beast_gui::Model`.
//! It has no web view and does not load a URL. It spawns the local `beast`
//! CLI and does not read subscription tokens.

use std::path::PathBuf;
use std::time::Duration;

use beast_gui::remember::{config_dir, startup_workspace};
use beast_gui::{locate, Model, Tab};
use eframe::egui;

const NOTICE: &str = "BEAST calls the official CLI and does not read subscription tokens. \
                      The official CLI's own sandbox is outside BEAST's path jail.";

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
    let workspace = startup_workspace(workspace, config.as_deref());
    let model = Model::new(workspace, locate()).remembering(config);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("BEAST")
            .with_app_id("beast-gui")
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([760.0, 480.0]),
        ..eframe::NativeOptions::default()
    };
    eframe::run_native("BEAST", options, Box::new(|_cc| Ok(Box::new(App { model }))))
}

struct App {
    model: Model,
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx);
    }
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
        self.model.start();
        let live = self.model.tick();
        ctx.request_repaint_after(Duration::from_millis(if live { 100 } else { 500 }));

        egui::TopBottomPanel::top("workspace").show(ctx, |ui| self.workspace_bar(ui));
        if self.model.beast().is_none() {
            egui::CentralPanel::default().show(ctx, |ui| self.missing_beast(ui));
            return;
        }
        egui::SidePanel::left("sidebar").default_width(340.0).show(ctx, |ui| self.sidebar(ui));
        egui::CentralPanel::default().show(ctx, |ui| self.detail(ui));
    }

    fn workspace_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let label = ui.label("Workspace");
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut self.model.workspace_text).desired_width(380.0),
                )
                .labelled_by(label.id);
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Open").clicked() || enter {
                self.model.apply_workspace();
            }
            if ui
                .add_enabled(!self.model.browsing(), egui::Button::new("Browse…"))
                .on_hover_text("Choose the workspace folder in a file dialog.")
                .clicked()
            {
                self.model.browse();
            }
            match self.model.beast() {
                Some(path) => {
                    ui.label(format!("beast: {} ({})", path.display(), self.model.located.origin))
                }
                None => ui.label("beast: not found"),
            };
        });
        if let Some(note) = self.model.workspace_note() {
            ui.small(note);
        }
        if let Some(message) = &self.model.workspace_message {
            ui.small(message);
        }
    }

    fn missing_beast(&mut self, ui: &mut egui::Ui) {
        ui.heading("beast is not on this machine yet");
        ui.label(
            "This native app does not download a CLI, a toolchain, or a model. It looks for an \
             executable named beast and stops when that file is not there.",
        );
        ui.label("Search order: BEAST_BIN, the directory that contains this app, /usr/local/bin/beast, then PATH.");
        ui.label("From the BEAST repository:");
        ui.monospace("cargo build --release\nexport BEAST_BIN=\"$PWD/target/release/beast\"");
        ui.label("A new BEAST_BIN or PATH is read the next time you launch BEAST. Check again only re-reads the filesystem.");
        ui.label(NOTICE);
        if ui.button("Check again").clicked() {
            self.model.check_again();
        }
        ui.separator();
        ui.strong("Checked paths");
        ui.monospace(self.model.located.checked.join("\n"));
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        egui::TopBottomPanel::bottom("sidebar_footer").show_inside(ui, |ui| {
            ui.label(&self.model.subscription_status);
            if !self.model.subscription_output.is_empty() {
                read_only(ui, &self.model.subscription_output, 4);
            }
            ui.horizontal(|ui| {
                if self.model.activity().is_some() {
                    ui.spinner();
                }
                if ui
                    .add_enabled(
                        self.model.activity().is_none(),
                        egui::Button::new("Refresh Subscriptions"),
                    )
                    .clicked()
                {
                    self.model.load_subscriptions();
                }
            });
        });
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Sessions");
            if let Some(note) = &self.model.sessions_note {
                ui.label(note);
            } else if self.model.sessions.is_empty() {
                ui.label("No sessions in this workspace yet.");
            }
            let mut picked = None;
            for row in &self.model.sessions {
                let selected = self.model.selected_session.as_deref() == Some(row.id.as_str());
                let label = format!("{}  {}  {}", short(&row.id), row.status, row.model);
                if ui.selectable_label(selected, label).on_hover_text(&row.id).clicked() {
                    picked = Some(row.id.clone());
                }
            }
            if let Some(id) = picked {
                self.model.select_session(&id);
                self.model.tab = Tab::Session;
            }
            ui.separator();
            ui.heading("Subscriptions");
            let mut connect = None;
            for row in self.model.rows() {
                ui.horizontal(|ui| {
                    ui.strong(&row.name);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(row.connect_enabled, egui::Button::new("Connect"))
                            .on_hover_text("Runs beast connect. Does not read credential files.")
                            .clicked()
                        {
                            connect = Some(row.id.clone());
                        }
                    });
                });
                ui.label(&row.installed);
                if let Some(signed_in) = &row.signed_in {
                    ui.label(signed_in);
                }
                ui.small(&row.detail);
                ui.add_space(6.0);
            }
            if let Some(id) = connect {
                self.model.connect(&id);
            }
        });
    }

    fn detail(&mut self, ui: &mut egui::Ui) {
        ui.label(NOTICE);
        ui.small(self.model.provider_notes());
        ui.separator();
        let mut run = false;
        ui.horizontal(|ui| {
            let label = ui.label("Task");
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut self.model.task_text)
                        .hint_text("Task passed to beast run --task")
                        .desired_width(520.0),
                )
                .labelled_by(label.id);
            run |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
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
                    ui.selectable_value(&mut self.model.provider, "mock".into(), "mock (mock)");
                });
        });
        ui.label("Command");
        ui.add(
            egui::Label::new(
                egui::RichText::new(self.model.run_command_preview()).monospace().small(),
            )
            .wrap(),
        );
        ui.horizontal(|ui| {
            let reason = self.model.run_block_reason();
            run |= ui.add_enabled(reason.is_none(), egui::Button::new("Run")).clicked();
            if let Some(reason) = &reason {
                ui.label(reason);
            }
            if let Some(activity) = self.model.activity() {
                ui.spinner();
                ui.label(activity);
                if ui.button("Cancel").clicked() {
                    self.model.cancel();
                }
            }
        });
        if run {
            self.model.run_task();
        }
        ui.separator();
        ui.horizontal(|ui| {
            for (tab, name) in [
                (Tab::Run, "Run result"),
                (Tab::Session, "Session"),
                (Tab::Connect, "Connect output"),
            ] {
                ui.selectable_value(&mut self.model.tab, tab, name);
            }
        });
        match self.model.tab {
            Tab::Run => read_only(ui, &self.model.run_output, 18),
            Tab::Connect => {
                ui.monospace(self.model.connect_command_preview());
                read_only(ui, &self.model.connect_output, 14);
                ui.small(
                    "This view shows beast stdout and stderr. Editing it does not send anything back. \
                     The next process replaces the text. stdin is not a terminal.",
                );
            }
            Tab::Session => self.session_view(ui),
        }
    }

    fn session_view(&self, ui: &mut egui::Ui) {
        if let Some(note) = &self.model.watch_note {
            ui.label(note);
        }
        let Some(watch) = &self.model.watch else {
            ui.label("No session selected. Pick one in the sidebar, or run a task.");
            return;
        };
        let state = &watch.state;
        let live = if state.ended { "ended" } else { "following" };
        ui.strong(format!("{}  ({live})", state.session_id));
        ui.label(format!(
            "status {}   verdict {}   model {}",
            state.status,
            state.verdict.as_deref().unwrap_or("pending"),
            state.model
        ));
        ui.label(format!("tool: {}", state.current_tool().unwrap_or("(none running)")));
        ui.label(format!("stop: {}", state.stop.as_deref().unwrap_or("(none)")));
        for line in beast_tui::meter_lines(state) {
            ui.label(line);
        }
        ui.small(
            "Read-only: this view reads the stored events. Closing it does not touch the run.",
        );
        ui.separator();
        ui.label(format!("transcript  {} events", state.event_count));
        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            for line in &state.transcript {
                ui.monospace(line);
            }
        });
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
    use beast_gui::Located;
    use egui::accesskit::{Node, NodeId, Role, TreeUpdate};

    fn app(beast: Option<&str>) -> App {
        let workspace = tempfile::tempdir().unwrap().keep();
        let located = Located { path: beast.map(PathBuf::from), ..Located::default() };
        App { model: Model::new(workspace, located) }
    }

    /// Run frames with accessibility on and return the last full tree update.
    fn tree(app: &mut App) -> TreeUpdate {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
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

    fn find<'a>(update: &'a TreeUpdate, role: Role, name: &str) -> Option<&'a (NodeId, Node)> {
        update.nodes.iter().find(|(_, node)| node.role() == role && text(node) == name)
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
    fn the_main_window_names_the_task_box_and_run_and_says_why_run_is_off() {
        let update = tree(&mut app(Some("/bin/true")));
        let (task_label, _) = find(&update, Role::Label, "Task").expect("Task label");
        assert!(
            update
                .nodes
                .iter()
                .any(|(_, node)| node.role() == Role::TextInput
                    && node.labelled_by() == [*task_label]),
            "the task box is not named by its label"
        );
        let (_, run) = find(&update, Role::Button, "Run").expect("Run button");
        assert!(run.is_disabled(), "Run is off with no task");
        assert!(
            update.nodes.iter().any(|(_, node)| text(node).starts_with("Enter a task")),
            "the reason Run is off is not in the tree"
        );
        assert!(find(&update, Role::Button, "Refresh Subscriptions").is_some());
    }
}
