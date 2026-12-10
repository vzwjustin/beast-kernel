//! Everything the window shows and does, without drawing it.
//!
//! The window calls [`Model::tick`] each frame and draws the fields. Connect
//! and Run only spawn `beast`; nothing here opens a credential file.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use beast_store::SessionRow;

use crate::locate::Located;
use crate::picker::{Pick, Picker};
use crate::process::{Job, Output};
use crate::remember;
use crate::sessions::{self, Watch};
use crate::subscriptions::{self, Record, Row, CATALOG, MOCK, UNAVAILABLE_STATUS};

/// Characters kept in a text view. A longer output is cut and says so.
const OUTPUT_LIMIT: usize = 512 * 1024;
/// How often the session list is read again.
const SESSION_REFRESH: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Run,
    Session,
    Connect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Subscriptions,
    Connect,
    Run,
}

pub struct Model {
    pub workspace: PathBuf,
    /// The text box; it becomes `workspace` when applied.
    pub workspace_text: String,
    pub located: Located,
    pub records: Vec<Record>,
    pub subscription_status: String,
    pub subscriptions_unavailable: bool,
    pub subscription_output: String,
    pub task_text: String,
    pub provider: String,
    pub run_output: String,
    pub connect_output: String,
    pub tab: Tab,
    pub sessions: Vec<SessionRow>,
    pub sessions_note: Option<String>,
    pub selected_session: Option<String>,
    pub watch: Option<Watch>,
    pub watch_note: Option<String>,
    /// What the folder picker or the remembered workspace last had to say.
    pub workspace_message: Option<String>,
    picker: Picker,
    /// Where the last workspace is kept, or `None` to remember nothing.
    config_dir: Option<PathBuf>,
    job: Option<(Kind, Job)>,
    /// Session ids that existed when a run started, so the run's own session can be found.
    before_run: Option<Vec<String>>,
    auto_selected: bool,
    last_refresh: Option<Instant>,
    started: bool,
}

impl Model {
    #[must_use]
    pub fn new(workspace: PathBuf, located: Located) -> Self {
        Self {
            workspace_text: workspace.display().to_string(),
            workspace,
            located,
            records: Vec::new(),
            subscription_status: "Subscriptions have not been read yet.".into(),
            subscriptions_unavailable: false,
            subscription_output: String::new(),
            task_text: String::new(),
            provider: MOCK.into(),
            run_output: "No run yet. The JSON from beast run --json will show here.".into(),
            connect_output: "No connect yet. stdout and stderr from beast connect will show here."
                .into(),
            tab: Tab::Run,
            sessions: Vec::new(),
            sessions_note: None,
            selected_session: None,
            watch: None,
            watch_note: None,
            workspace_message: None,
            picker: Picker::default(),
            config_dir: None,
            job: None,
            before_run: None,
            auto_selected: false,
            last_refresh: None,
            started: false,
        }
    }

    /// Remember each workspace that is opened in `dir` (see [`remember`]).
    #[must_use]
    pub fn remembering(mut self, dir: Option<PathBuf>) -> Self {
        self.config_dir = dir;
        self
    }

    #[must_use]
    pub fn beast(&self) -> Option<&std::path::Path> {
        self.located.path.as_deref()
    }

    /// Read subscriptions once when `beast` is there. Later calls do nothing.
    pub fn start(&mut self) {
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        if self.beast().is_some() {
            self.load_subscriptions();
        }
        self.refresh_sessions();
        self.remember();
    }

    /// Keep the current workspace for the next launch, when it is a directory.
    fn remember(&mut self) {
        let Some(dir) = &self.config_dir else { return };
        let Ok(workspace) = self.workspace.canonicalize() else { return };
        if !workspace.is_dir() {
            return;
        }
        if let Err(error) = remember::save(dir, &workspace) {
            self.workspace_message = Some(format!("The workspace was not remembered: {error}"));
        }
    }

    /// Look for `beast` again. Reads the filesystem and `PATH` the app was started with.
    pub fn check_again(&mut self) {
        self.located = crate::locate::locate();
        if self.beast().is_none() {
            self.records.clear();
            self.subscriptions_unavailable = false;
            self.subscription_status = "beast is still not on this machine.".into();
            self.subscription_output.clear();
        } else {
            self.load_subscriptions();
        }
    }

    /// Use the text in `workspace_text` as the workspace.
    pub fn apply_workspace(&mut self) {
        let path = PathBuf::from(self.workspace_text.trim());
        if path == self.workspace {
            return;
        }
        self.workspace = path;
        self.selected_session = None;
        self.watch = None;
        self.watch_note = None;
        self.auto_selected = false;
        self.sessions.clear();
        self.refresh_sessions();
        self.remember();
        if self.beast().is_some() {
            self.load_subscriptions();
        } else {
            self.subscription_status =
                "Workspace set. Subscriptions wait until the beast binary is available.".into();
        }
    }

    /// Open the folder dialog, starting in the current workspace.
    pub fn browse(&mut self) {
        self.workspace_message = None;
        self.picker.open(&self.workspace);
    }

    #[must_use]
    pub fn browsing(&self) -> bool {
        self.picker.is_open()
    }

    fn poll_picker(&mut self) {
        match self.picker.poll() {
            Pick::Waiting => {}
            Pick::Nothing => {
                self.workspace_message = Some(
                    "No folder was chosen. Either the dialog was cancelled, or this desktop has \
                     no file-chooser portal and no zenity to show it. Type the path instead."
                        .into(),
                );
            }
            Pick::Folder(path) => self.use_folder(path),
        }
    }

    /// Make `path` the workspace, as if it had been typed and applied.
    pub fn use_folder(&mut self, path: PathBuf) {
        self.workspace_text = path.display().to_string();
        self.apply_workspace();
    }

    /// The text that says what the process is doing, or `None` when idle.
    #[must_use]
    pub fn activity(&self) -> Option<&'static str> {
        self.job.as_ref().map(|(kind, _)| match kind {
            Kind::Subscriptions => "Reading subscriptions…",
            Kind::Connect => "Running beast connect…",
            Kind::Run => "Running beast run…",
        })
    }

    fn begin(&mut self, kind: Kind, args: &[String]) {
        let Some(binary) = self.located.path.clone() else { return };
        if let Some((_, old)) = self.job.take() {
            old.cancel();
        }
        self.job = Some((kind, Job::spawn(&binary, args, &self.workspace)));
    }

    fn global(&self) -> Vec<String> {
        vec!["--workspace".into(), self.workspace.display().to_string()]
    }

    pub fn load_subscriptions(&mut self) {
        if self.beast().is_none() {
            return;
        }
        self.records.clear();
        self.subscriptions_unavailable = false;
        self.subscription_output.clear();
        self.subscription_status = "Reading subscriptions…".into();
        let mut args = self.global();
        args.extend(["subscriptions".into(), "--json".into()]);
        self.begin(Kind::Subscriptions, &args);
    }

    #[must_use]
    pub fn can_connect(&self, id: &str) -> bool {
        self.beast().is_some()
            && self.job.is_none()
            && subscriptions::can_connect(&self.records, id)
    }

    /// Run `beast connect <id>`. Only when beast reports the CLI installed with a login command.
    pub fn connect(&mut self, id: &str) {
        if self.job.is_some() {
            return;
        }
        if !self.can_connect(id) {
            self.connect_output = format!(
                "Connect stays off for {id}. It runs only when beast reports the CLI installed \
                 and a non-empty login_command. This app does not read credential files."
            );
            return;
        }
        self.connect_output = "Waiting for beast output…".into();
        self.tab = Tab::Connect;
        let mut args = self.global();
        args.extend(["connect".into(), self.cli_id(id)]);
        self.begin(Kind::Connect, &args);
    }

    /// Why Run is off, or `None` when it may run.
    #[must_use]
    pub fn run_block_reason(&self) -> Option<String> {
        if self.beast().is_none() {
            return Some("Run needs the beast binary.".into());
        }
        if self.job.is_some() {
            return Some("A beast process is still running.".into());
        }
        if self.task_text.trim().is_empty() {
            return Some("Enter a task. Run sends it as --task.".into());
        }
        subscriptions::run_block_reason(
            &self.records,
            &self.provider,
            self.subscriptions_unavailable,
        )
    }

    fn cli_id(&self, id: &str) -> String {
        if id == MOCK {
            return id.to_string();
        }
        subscriptions::find(&self.records, id).map_or_else(|| id.to_string(), |r| r.id.clone())
    }

    fn run_args(&self) -> Vec<String> {
        let mut args = self.global();
        args.extend([
            "run".into(),
            "--task".into(),
            self.task_text.trim().to_string(),
            "--provider".into(),
            self.cli_id(&self.provider),
            "--json".into(),
        ]);
        args
    }

    /// `beast run --task <task> --provider <id> --json`, followed live in the Session tab.
    pub fn run_task(&mut self) {
        if self.run_block_reason().is_some() {
            return;
        }
        self.before_run = Some(self.sessions.iter().map(|row| row.id.clone()).collect());
        self.run_output = "Waiting for beast output…".into();
        self.tab = Tab::Run;
        let args = self.run_args();
        self.begin(Kind::Run, &args);
    }

    /// Ask the running process to stop.
    pub fn cancel(&self) {
        if let Some((_, job)) = &self.job {
            job.cancel();
        }
    }

    /// The command Run would send, for the preview line.
    #[must_use]
    pub fn run_command_preview(&self) -> String {
        let mut args = self.run_args();
        if self.task_text.trim().is_empty() {
            args[4] = "<task>".into();
        }
        preview(&self.located, &args)
    }

    /// The command Connect would send for the provider selected in the form.
    #[must_use]
    pub fn connect_command_preview(&self) -> String {
        if !CATALOG.iter().any(|(id, _)| *id == self.provider) {
            return "Connect is for Claude, Codex, Cursor, and Gemini. mock has no login.".into();
        }
        let mut args = self.global();
        args.extend(["connect".into(), self.cli_id(&self.provider)]);
        preview(&self.located, &args)
    }

    /// What beast reported for the selected provider, and what the app will not do.
    #[must_use]
    pub fn provider_notes(&self) -> String {
        if self.provider == MOCK {
            return "mock is the local scripted provider. Run passes --provider mock. It is not a \
                    subscription login, and it does not read subscription tokens."
                .into();
        }
        let Some(record) = subscriptions::find(&self.records, &self.provider) else {
            return format!(
                "No subscription record for {}. Run stays off until beast reports can_run. \
                 Connect stays off until beast reports the CLI installed and a non-empty login_command.",
                self.provider
            );
        };
        let mut lines = vec![format!("can_run is {}.", record.can_run)];
        if record.login_command.is_empty() {
            lines.push("login_command is empty, so Connect stays off.".into());
        } else {
            lines.push(format!(
                "login_command: {}",
                record.login_command.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ")
            ));
            lines.push(
                "Connect runs beast connect. It does not run login_command itself and it does not read credential files."
                    .into(),
            );
        }
        lines.push(if record.reads_token_files {
            "beast says the official CLI reads token files. This app does not open them.".into()
        } else {
            "beast says the official CLI does not read token files. This app does not either."
                .into()
        });
        if let Some(binary) = &record.binary {
            lines.push(format!("binary: {binary}"));
        }
        if let Some(docs) = &record.docs_url {
            lines.push(format!("docs_url: {docs}"));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = subscriptions::rows(&self.records);
        for row in &mut rows {
            row.connect_enabled = self.can_connect(&row.id);
        }
        rows
    }

    /// A note when the workspace path is not a directory.
    #[must_use]
    pub fn workspace_note(&self) -> Option<&'static str> {
        (!self.workspace.is_dir()).then_some(
            "This workspace path is not a directory on disk. beast is still started with --workspace set to it, and the error shows in the result.",
        )
    }

    /// Read the session list now.
    pub fn refresh_sessions(&mut self) {
        self.last_refresh = Some(Instant::now());
        match sessions::list(&self.workspace) {
            Ok(rows) => {
                self.sessions = rows;
                self.sessions_note = None;
            }
            Err(error) => self.sessions_note = Some(error),
        }
        // A run started here: follow the session it created.
        if let Some(known) = &self.before_run {
            let created =
                self.sessions.iter().find(|row| !known.contains(&row.id)).map(|r| r.id.clone());
            if let Some(id) = created {
                self.before_run = None;
                self.select_session(&id);
                self.tab = Tab::Session;
                self.auto_selected = true;
            }
        } else if !self.auto_selected {
            // Opening the app shows the newest session.
            self.auto_selected = true;
            if let Some(id) = self.sessions.first().map(|row| row.id.clone()) {
                self.select_session(&id);
                self.tab = Tab::Session;
            }
        }
    }

    /// Follow `id` read-only. A session that has ended shows all its events at once.
    pub fn select_session(&mut self, id: &str) {
        self.selected_session = Some(id.to_string());
        self.watch_note = None;
        match Watch::open(&self.workspace, id) {
            Ok(mut watch) => {
                if let Err(error) = watch.poll() {
                    self.watch_note = Some(error);
                }
                self.watch = Some(watch);
            }
            Err(error) => {
                self.watch = None;
                self.watch_note = Some(error);
            }
        }
    }

    /// Advance the model: read process output, the session list, and the followed session.
    /// Returns whether anything is still changing, so the window knows to repaint soon.
    pub fn tick(&mut self) -> bool {
        self.poll_picker();
        self.poll_job();
        if self.last_refresh.is_none_or(|at| at.elapsed() >= SESSION_REFRESH) {
            self.refresh_sessions();
        }
        let mut live = self.job.is_some() || self.picker.is_open();
        if let Some(watch) = &mut self.watch {
            if !watch.state.ended {
                match watch.poll() {
                    Ok(ended) => live |= !ended,
                    Err(error) => self.watch_note = Some(error),
                }
            }
        }
        live
    }

    fn poll_job(&mut self) {
        let Some((kind, job)) = &self.job else { return };
        let kind = *kind;
        let output = job.snapshot();
        let finished = job.is_finished();
        match kind {
            Kind::Run => {
                self.run_output = if finished { final_text(&output) } else { live_text(&output) };
            }
            Kind::Connect => {
                self.connect_output = if finished {
                    bound(&format!(
                        "{}\n\nConnect does not read credential files.",
                        final_text(&output)
                    ))
                } else {
                    live_text(&output)
                };
            }
            Kind::Subscriptions => {
                if finished {
                    self.apply_subscriptions(&output);
                }
            }
        }
        if finished {
            self.job = None;
            // Read the list before forgetting the run, so a fast run's session is still found.
            self.refresh_sessions();
            self.before_run = None;
        }
    }

    fn apply_subscriptions(&mut self, output: &Output) {
        self.subscriptions_unavailable = false;
        self.records.clear();
        if let Some(launch) = &output.launch_error {
            self.subscription_status = "beast did not start.".into();
            self.subscription_output.clone_from(launch);
        } else if output.cancelled() {
            self.subscription_status = "Cancelled before beast subscriptions finished.".into();
            self.subscription_output = format_streams(output);
        } else if subscriptions::is_missing_command(output) {
            self.subscriptions_unavailable = true;
            self.subscription_status = UNAVAILABLE_STATUS.into();
            self.subscription_output = format_streams(output);
        } else {
            match subscriptions::parse(&output.stdout) {
                Ok(records) => {
                    let ids = records.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", ");
                    let code = output.status.unwrap_or(0);
                    if records.is_empty() {
                        self.subscription_status =
                            "beast subscriptions returned no records.".into();
                        self.subscription_output = format_streams(output);
                    } else if code == 0 {
                        self.subscription_status = format!(
                            "beast subscriptions returned {} records ({ids}).",
                            records.len()
                        );
                        self.subscription_output.clear();
                    } else {
                        self.subscription_status = format!(
                            "beast subscriptions exited {code} and returned {} records ({ids}).",
                            records.len()
                        );
                        self.subscription_output =
                            format_streams(&Output { stdout: String::new(), ..output.clone() });
                    }
                    self.records = records;
                }
                Err(error) => {
                    self.subscription_status = error;
                    self.subscription_output = format_streams(output);
                }
            }
        }
    }
}

fn preview(located: &Located, args: &[String]) -> String {
    let binary = located.path.as_ref().map_or_else(|| "beast".into(), |p| p.display().to_string());
    std::iter::once(binary.as_str())
        .chain(args.iter().map(String::as_str))
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

#[must_use]
pub fn shell_quote(value: &str) -> String {
    let plain = !value.is_empty()
        && value.chars().all(|c| c.is_ascii_alphanumeric() || "_./:@%=+-".contains(c));
    if plain {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn bound(text: &str) -> String {
    if text.chars().count() <= OUTPUT_LIMIT {
        return text.to_string();
    }
    let cut: String = text.chars().take(OUTPUT_LIMIT).collect();
    format!("{cut}\n\nOutput truncated in the window after {OUTPUT_LIMIT} characters.")
}

/// `stderr:` first, then `stdout:` when there is any.
fn format_streams(output: &Output) -> String {
    let (err, out) = (output.stderr.trim(), output.stdout.trim());
    let mut parts = vec!["stderr:", if err.is_empty() { "(empty)" } else { err }];
    if !out.is_empty() {
        parts.extend(["stdout:", out]);
    }
    bound(&parts.join("\n"))
}

fn live_text(output: &Output) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !output.stdout.is_empty() {
        parts.push(&output.stdout);
    }
    if !output.stderr.is_empty() {
        parts.extend(["stderr", &output.stderr]);
    }
    if parts.is_empty() {
        return "Waiting for beast output…".into();
    }
    bound(&parts.join("\n"))
}

/// The end-of-process text: exit code, pretty JSON when stdout is JSON, then stderr.
fn final_text(output: &Output) -> String {
    if let Some(launch) = &output.launch_error {
        return bound(&format!("beast did not start.\n{launch}"));
    }
    if output.cancelled() {
        return bound(&format!("{}\n\nCancelled.", live_text(output)));
    }
    let stdout = output.stdout.trim();
    let body = serde_json::from_str::<serde_json::Value>(stdout)
        .ok()
        .and_then(|value| serde_json::to_string_pretty(&value).ok())
        .unwrap_or_else(|| if stdout.is_empty() { "(no stdout)".into() } else { stdout.into() });
    let mut text = format!("exit {}\n\n{body}", output.status.unwrap_or(1));
    let err = output.stderr.trim();
    if !err.is_empty() {
        text.push_str(&format!("\n\nstderr\n{err}"));
    }
    bound(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_leaves_plain_words_and_quotes_the_rest() {
        assert_eq!(shell_quote("--workspace"), "--workspace");
        assert_eq!(shell_quote("say hi"), "'say hi'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn final_text_pretty_prints_json_and_keeps_the_exit_code_and_stderr() {
        let output = Output {
            stdout: r#"{"b":1,"a":"x"}"#.into(),
            stderr: "note\n".into(),
            status: Some(1),
            ..Output::default()
        };
        let text = final_text(&output);
        assert!(text.starts_with("exit 1\n\n{\n"), "{text}");
        assert!(text.contains("\"a\": \"x\"") && text.ends_with("stderr\nnote"));
    }

    #[test]
    fn run_stays_off_without_a_binary_or_a_task() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        assert_eq!(model.run_block_reason().unwrap(), "Run needs the beast binary.");
        model.located.path = Some(PathBuf::from("/bin/true"));
        assert!(model.run_block_reason().unwrap().starts_with("Enter a task"));
        model.task_text = "do it".into();
        assert_eq!(model.run_block_reason(), None);
        model.provider = "claude".into();
        assert!(model.run_block_reason().unwrap().contains("can_run"));
    }

    #[test]
    fn an_opened_workspace_is_remembered_and_a_missing_one_is_not() {
        let config = tempfile::tempdir().unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mut model = Model::new(first.path().to_path_buf(), Located::default())
            .remembering(Some(config.path().to_path_buf()));
        assert_eq!(remember::load(config.path()), None);
        model.start();
        assert_eq!(remember::load(config.path()), first.path().canonicalize().ok());
        // A folder chosen in the picker is applied and remembered like a typed one.
        model.use_folder(second.path().to_path_buf());
        assert_eq!(model.workspace, second.path());
        assert_eq!(model.workspace_text, second.path().display().to_string());
        assert_eq!(remember::load(config.path()), second.path().canonicalize().ok());
        // A path that is not a directory is used (beast reports the error) but not remembered.
        model.workspace_text = "/no/such/dir".into();
        model.apply_workspace();
        assert_eq!(remember::load(config.path()), second.path().canonicalize().ok());
        assert!(model.workspace_note().is_some());
    }

    #[test]
    fn nothing_is_written_without_a_config_dir() {
        let mut model = Model::new(std::env::temp_dir(), Located::default());
        model.start();
        assert!(model.workspace_message.is_none());
    }

    #[test]
    fn a_cancelled_picker_says_what_may_be_missing() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        model.picker.open_with(|| None);
        for _ in 0..200 {
            model.tick();
            if model.workspace_message.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let message = model.workspace_message.unwrap();
        assert!(
            message.contains("No folder was chosen") && message.contains("zenity"),
            "{message}"
        );
    }

    #[test]
    fn run_command_preview_is_the_command_run_sends() {
        let mut model = Model::new(PathBuf::from("/w x"), Located::default());
        assert!(model
            .run_command_preview()
            .ends_with("run --task '<task>' --provider mock --json"));
        model.task_text = "fix it".into();
        assert_eq!(
            model.run_command_preview(),
            "beast --workspace '/w x' run --task 'fix it' --provider mock --json"
        );
    }
}
