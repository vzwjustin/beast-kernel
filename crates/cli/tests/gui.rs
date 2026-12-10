//! The Linux app's non-drawing library, run against the real `beast` binary
//! on a temporary workspace. The scripted provider input is a test input.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use beast_gui::locate::{locate_with, LocateInput};
use beast_gui::sessions::{self, Watch};
use beast_gui::{Located, Model, Tab};

fn beast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_beast"))
}

fn run_beast(workspace: &Path, args: &[&str]) -> std::process::Output {
    Command::new(beast()).arg("--workspace").arg(workspace).args(args).output().unwrap()
}

/// A workspace with one finished session made by a scripted run.
fn workspace_with_session() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    assert!(run_beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"hello from the scripted provider"}]"#)
        .unwrap();
    let out = run_beast(
        dir.path(),
        &["run", "--task", "say hello", "--script", script.to_str().unwrap(), "--json"],
    );
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    let id = json["session_id"].as_str().unwrap().to_string();
    (dir, id)
}

fn model_for(dir: &Path) -> Model {
    let located = locate_with(&LocateInput {
        beast_bin: Some(beast().display().to_string()),
        ..LocateInput::default()
    });
    assert_eq!(located.origin, "BEAST_BIN");
    Model::new(dir.to_path_buf(), located)
}

fn tick_until(model: &mut Model, done: impl Fn(&Model) -> bool) {
    let start = Instant::now();
    while !done(model) {
        assert!(start.elapsed() < Duration::from_secs(60), "model did not settle");
        model.tick();
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn lists_and_follows_a_real_session_read_only() {
    let (dir, id) = workspace_with_session();
    let before = std::fs::metadata(dir.path().join(".beast/beast.db")).unwrap().modified().unwrap();

    let rows = sessions::list(dir.path()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].id.as_str(), rows[0].status.as_str()), (id.as_str(), "unverified"));

    let mut watch = Watch::open(dir.path(), &id).unwrap();
    assert!(watch.poll().unwrap(), "a finished session reports that it ended");
    let state = &watch.state;
    assert_eq!(state.objective, "say hello");
    assert!(state.transcript.contains(&"assistant: hello from the scripted provider".to_string()));
    assert!(state.ended && state.event_count > 0);
    // Reading again adds nothing and the database file was not written.
    let count = state.event_count;
    watch.poll().unwrap();
    assert_eq!(watch.state.event_count, count);
    let after = std::fs::metadata(dir.path().join(".beast/beast.db")).unwrap().modified().unwrap();
    assert_eq!(before, after);

    // A workspace with no database has no sessions, and a missing session is an error.
    let empty = tempfile::tempdir().unwrap();
    assert!(sessions::list(empty.path()).unwrap().is_empty());
    assert!(Watch::open(dir.path(), "no-such-session").unwrap().poll().is_err());
}

#[test]
fn the_model_reads_subscriptions_from_the_real_binary_and_shows_the_session() {
    let (dir, id) = workspace_with_session();
    let mut model = model_for(dir.path());
    model.start();
    tick_until(&mut model, |m| m.activity().is_none());

    // `beast subscriptions --json` printed the four records the catalog lists.
    assert_eq!(model.records.len(), 4, "{}", model.subscription_output);
    let names: Vec<_> = model.rows().into_iter().map(|row| row.id).collect();
    assert_eq!(names, ["claude", "codex", "cursor", "gemini"]);
    assert!(model.subscription_status.starts_with("beast subscriptions returned 4 records"));

    // Opening the app shows the newest session.
    assert_eq!(model.selected_session.as_deref(), Some(id.as_str()));
    assert_eq!(model.tab, Tab::Session);
    let watch = model.watch.as_ref().unwrap();
    assert!(watch.state.transcript.iter().any(|line| line.contains("scripted provider")));

    // Connect stays off, and spawns nothing, for a CLI beast reports as not installed.
    let off = model.records.iter().find(|r| !r.installed).map(|r| r.id.clone());
    if let Some(off) = off {
        model.connect(&off);
        assert!(model.activity().is_none());
        assert!(model.connect_output.contains("Connect stays off"));
    }
}

#[test]
fn run_spawns_beast_run_and_follows_the_new_session() {
    let (dir, old) = workspace_with_session();
    let mut model = model_for(dir.path());
    model.start();
    tick_until(&mut model, |m| m.activity().is_none());
    model.task_text = "second task".into();
    assert!(model.run_command_preview().contains("--provider mock --json"));
    model.run_task();
    assert_eq!(model.activity(), Some("Running beast run…"));
    tick_until(&mut model, |m| m.activity().is_none());

    // `beast run` exits 1 for an unverified session; the window shows that, with the JSON.
    assert!(model.run_output.starts_with("exit 1\n\n{"), "{}", model.run_output);
    assert!(model.run_output.contains("\"session_id\""));
    assert_eq!(model.sessions.len(), 2);
    let followed = model.selected_session.clone().unwrap();
    assert_ne!(followed, old, "the window follows the session the run created");
    assert!(model.run_output.contains(&followed));
    tick_until(&mut model, |m| m.watch.as_ref().is_some_and(|w| w.state.ended));
    assert_eq!(model.watch.as_ref().unwrap().state.objective, "second task");
}

#[test]
fn a_missing_binary_shows_where_it_looked_and_runs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let located = locate_with(&LocateInput {
        beast_bin: Some("/nonexistent/beast".into()),
        path_env: "/nonexistent-a".into(),
        ..LocateInput::default()
    });
    assert!(located.path.is_none());
    assert_eq!(located.checked, ["/nonexistent/beast", "/nonexistent-a/beast"]);
    let mut model = Model::new(dir.path().to_path_buf(), Located::default());
    model.task_text = "x".into();
    model.start();
    model.run_task();
    assert!(model.activity().is_none());
    assert_eq!(model.run_block_reason().unwrap(), "Run needs the beast binary.");
    assert!(!dir.path().join(".beast").exists(), "nothing was written to the workspace");
}
