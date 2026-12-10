//! The Linux app's tool pages, run against the real `beast` binary on temporary
//! workspaces. Each test fills a form the way the window does, runs it through
//! the same `Model` the window draws, and checks a real result and the sentence
//! the window would show for it. A test is skipped, with the reason printed,
//! only when an outside tool it needs (gdb, gcc) is not installed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use beast_gui::locate::{locate_with, LocateInput};
use beast_gui::tools::{self, Open};
use beast_gui::{Model, Tone, ToolRun};

fn beast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_beast"))
}

fn model_for(dir: &Path) -> Model {
    let located = locate_with(&LocateInput {
        beast_bin: Some(beast().display().to_string()),
        ..LocateInput::default()
    });
    Model::new(dir.to_path_buf(), located)
}

/// Fill the form of `mode` (fields by id; the rest keep their defaults), press
/// Run, and wait for the process to end.
fn run_mode(model: &mut Model, id: &str, fields: &[(&str, &str)]) -> ToolRun {
    let mode = tools::mode_by_id(id).unwrap_or_else(|| panic!("no mode {id}"));
    let mut values = tools::defaults(mode, None);
    for (field, value) in fields {
        let index = mode
            .fields
            .iter()
            .position(|f| f.id == *field)
            .unwrap_or_else(|| panic!("{id} has no field {field}"));
        values[index] = (*value).to_string();
    }
    *model.form(mode) = values;
    model.run_tool(mode);
    assert_eq!(model.tool_note, None, "{id}: the form was refused");
    wait(model)
}

fn wait(model: &mut Model) -> ToolRun {
    let start = Instant::now();
    while model.tool_run.as_ref().is_none_or(ToolRun::running) {
        assert!(start.elapsed() < Duration::from_secs(120), "the tool did not finish");
        model.tick();
        std::thread::sleep(Duration::from_millis(20));
    }
    model.tool_run.clone().unwrap()
}

fn headline(run: &ToolRun) -> String {
    run.human.as_ref().unwrap().headline.clone()
}

fn hint(run: &ToolRun) -> String {
    run.human.as_ref().unwrap().hint.clone().unwrap_or_default()
}

fn tone(run: &ToolRun) -> Tone {
    run.human.as_ref().unwrap().tone
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write(dir: &Path, path: &str, text: &str) {
    let file = dir.join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

/// A git repository on `main` with `files` committed.
fn repo(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "t@example.com"]);
    git(dir.path(), &["config", "user.name", "t"]);
    for (path, text) in files {
        write(dir.path(), path, text);
    }
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-qm", "base"]);
    // Most commands refuse a workspace that was never initialised.
    init(dir.path());
    dir
}

const LIB: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn retry_with_backoff(n: u32) -> u32 {\n    add(n as i32, 1) as u32\n}\n\npub fn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn adds() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n";

const CARGO: &str = "[package]\nname = \"tiny\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const LOCK: &str = "version = 3\n\n[[package]]\nname = \"tiny\"\nversion = \"0.1.0\"\n";

fn rust_repo() -> tempfile::TempDir {
    repo(&[("Cargo.toml", CARGO), ("Cargo.lock", LOCK), ("src/lib.rs", LIB)])
}

/// A branch off `main` with one file changed.
fn branch(dir: &Path, name: &str, edit: impl Fn(&str) -> String) {
    git(dir, &["checkout", "-q", "-b", name, "main"]);
    let text = std::fs::read_to_string(dir.join("src/lib.rs")).unwrap();
    write(dir, "src/lib.rs", &edit(&text));
    git(dir, &["commit", "-qam", name]);
    git(dir, &["checkout", "-q", "main"]);
}

fn diff_file(dir: &Path, branch: &str) -> String {
    let text = git(dir, &["diff", "main", branch]);
    let file = dir.join(format!("{branch}.diff"));
    std::fs::write(&file, text).unwrap();
    file.display().to_string()
}

fn init(dir: &Path) {
    let out = Command::new(beast()).arg("--workspace").arg(dir).arg("init").output().unwrap();
    assert!(out.status.success());
}

/// A session made by a scripted run (a test input), and its id.
fn session(dir: &Path) -> String {
    init(dir);
    let script = dir.join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"hello from the scripted provider"}]"#)
        .unwrap();
    let out = Command::new(beast())
        .arg("--workspace")
        .arg(dir)
        .args(["run", "--task", "say hello", "--script"])
        .arg(&script)
        .arg("--json")
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    json["session_id"].as_str().unwrap().to_string()
}

fn installed(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

#[test]
fn code_search_ranks_the_definition_that_matches_the_words() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "code-search", &[("task", "retry with backoff")]);
    assert_eq!(headline(&run), "Found 1 likely place", "{}", run.text);
    assert!(
        hint(&run).starts_with("Best match: src/lib.rs:5 retry_with_backoff"),
        "{}",
        hint(&run)
    );
    let none = run_mode(&mut model, "code-search", &[("task", "zebra giraffe")]);
    assert_eq!(headline(&none), "Nothing matched those words", "{}", none.text);
    assert!(run.command.contains("code-search --limit 10 'retry with backoff'"), "{}", run.command);
}

#[test]
fn impact_importers_definitions_and_cycles_read_the_import_graph() {
    let dir = repo(&[
        ("a.py", "import b\n\ndef run():\n    return b.helper()\n"),
        ("b.py", "import a\n\ndef helper():\n    return 1\n"),
    ]);
    let mut model = model_for(dir.path());
    let impact = run_mode(&mut model, "impact", &[("file", "b.py")]);
    assert_eq!(headline(&impact), "A change there can affect 1 file", "{}", impact.text);
    assert!(impact.text.contains("a.py"), "{}", impact.text);
    let importers = run_mode(&mut model, "importers", &[("file", "b.py")]);
    assert!(headline(&importers).contains("import"), "{}", headline(&importers));
    assert_eq!(tone(&importers), Tone::Good);
    let defined = run_mode(&mut model, "definitions", &[("name", "helper")]);
    assert_eq!(headline(&defined), "Defined in 1 place", "{}", defined.text);
    assert!(defined.text.contains("b.py:3 helper"), "{}", defined.text);
    let cycles = run_mode(&mut model, "cycles", &[]);
    assert_eq!(headline(&cycles), "Found 1 import cycle", "{}", cycles.text);
}

#[test]
fn tests_for_names_the_test_a_change_can_affect() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "tests-for", &[("files", "src/lib.rs")]);
    assert_eq!(headline(&run), "1 test may be affected", "{}", run.text);
    assert!(run.text.contains("adds"), "{}", run.text);
}

#[test]
fn callers_lists_the_call_sites_of_a_name() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "callers", &[("name", "add")]);
    assert_eq!(headline(&run), "Called from 2 places", "{}", run.text);
    assert!(run.text.contains("src/lib.rs:6 add"), "{}", run.text);
}

#[test]
fn genome_records_a_baseline_then_reports_drift_and_refuses_to_overwrite() {
    let dir = repo(&[
        ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
        (
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\" }\n",
        ),
        ("crates/b/Cargo.toml", "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    ]);
    let mut model = model_for(dir.path());
    let snapshot = run_mode(&mut model, "genome-snapshot", &[]);
    assert_eq!(headline(&snapshot), "Baseline saved: 2 crates, 1 dependency", "{}", snapshot.text);
    assert!(dir.path().join(".beast/genome.json").exists());
    let again = run_mode(&mut model, "genome-snapshot", &[]);
    assert_eq!(headline(&again), "A baseline already exists", "{}", again.text);
    assert_eq!(tone(&again), Tone::Caution);
    let replaced = run_mode(&mut model, "genome-snapshot", &[("overwrite", "1")]);
    assert_eq!(tone(&replaced), Tone::Good, "{}", replaced.text);
    let clean = run_mode(&mut model, "genome-drift", &[]);
    assert_eq!(headline(&clean), "No drift: the crates depend on each other as before");
    write(
        dir.path(),
        "crates/b/Cargo.toml",
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    let drift = run_mode(&mut model, "genome-drift", &[]);
    assert!(headline(&drift).starts_with("Drift: 1 added edge(s)"), "{}", drift.text);
    assert_eq!(tone(&drift), Tone::Problem, "exit 1 is not read as success");
}

#[test]
fn merge_joins_two_branches_and_names_the_conflict() {
    let dir = rust_repo();
    branch(dir.path(), "left", |t| t.replace("a - b", "a - b - 0"));
    branch(dir.path(), "right", |t| t.replace("    a + b\n", "    b + a\n"));
    branch(dir.path(), "clash", |t| t.replace("    a + b\n", "    a + b + 0\n"));
    let mut model = model_for(dir.path());
    let clean =
        run_mode(&mut model, "merge", &[("base", "main"), ("ours", "left"), ("theirs", "right")]);
    assert_eq!(headline(&clean), "Clean merge: no conflicts", "{}", clean.text);
    assert!(clean.text.contains("b + a"), "the merged diff is in the details: {}", clean.text);
    let verified = run_mode(
        &mut model,
        "merge",
        &[
            ("base", "main"),
            ("ours", "left"),
            ("theirs", "right"),
            ("verify", "1"),
            ("test_command", "true"),
        ],
    );
    assert_eq!(
        headline(&verified),
        "Clean merge, and the merged files passed the check",
        "{}",
        verified.text
    );
    let failing = run_mode(
        &mut model,
        "merge",
        &[
            ("base", "main"),
            ("ours", "left"),
            ("theirs", "right"),
            ("verify", "1"),
            ("test_command", "false"),
        ],
    );
    assert_eq!(headline(&failing), "No conflicts, but the merged files failed the check");
    let conflict =
        run_mode(&mut model, "merge", &[("base", "main"), ("ours", "right"), ("theirs", "clash")]);
    assert_eq!(headline(&conflict), "1 conflict(s): both sides changed the same code");
    assert_eq!(tone(&conflict), Tone::Problem);
    assert!(conflict.text.contains("same_definition"), "{}", conflict.text);
    // The checkout was never touched.
    assert_eq!(git(dir.path(), &["status", "--porcelain", "--untracked-files=no"]), "");
}

#[test]
fn conflicts_says_which_diff_stops_applying() {
    let dir = rust_repo();
    branch(dir.path(), "left", |t| t.replace("a - b", "a - b - 0"));
    branch(dir.path(), "right", |t| t.replace("    a + b\n", "    b + a\n"));
    branch(dir.path(), "clash", |t| t.replace("    a + b\n", "    a + b + 0\n"));
    let (left, right, clash) = (
        diff_file(dir.path(), "left"),
        diff_file(dir.path(), "right"),
        diff_file(dir.path(), "clash"),
    );
    let mut model = model_for(dir.path());
    let clean = run_mode(&mut model, "conflicts", &[("diffs", &format!("{left}\n{right}"))]);
    assert_eq!(headline(&clean), "The 2 diffs apply together", "{}", clean.text);
    let clash = run_mode(&mut model, "conflicts", &[("diffs", &format!("{right}\n{clash}"))]);
    assert_eq!(headline(&clash), "A diff does not apply after the earlier ones", "{}", clash.text);
    assert_eq!(tone(&clash), Tone::Problem);
}

#[test]
fn intent_reads_the_requirements_of_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let id = session(dir.path());
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "intent", &[("session", &id)]);
    assert_eq!(
        headline(&run),
        "The task has 1 requirement version",
        "{} / {}",
        run.text,
        hint(&run)
    );
    let diff = run_mode(&mut model, "intent-diff", &[("session", &id)]);
    assert_eq!(headline(&diff), "Compared the two versions", "{}", diff.text);
    let missing = run_mode(&mut model, "intent", &[("session", "no-such-session")]);
    assert_eq!(tone(&missing), Tone::Problem, "{}", missing.text);
}

#[test]
fn review_checks_the_uncommitted_change() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    let none = run_mode(&mut model, "review", &[]);
    assert_eq!(headline(&none), "Nothing to review", "{}", none.text);
    write(dir.path(), "src/lib.rs", &format!("{LIB}\npub fn extra() {{}}\n"));
    let some = run_mode(&mut model, "review", &[]);
    assert_eq!(headline(&some), "No problem found in 1 changed file", "{}", some.text);
}

#[test]
fn compete_ranks_candidate_diffs_by_the_test_command() {
    let dir = rust_repo();
    branch(dir.path(), "left", |t| t.replace("a - b", "a - b - 0"));
    branch(dir.path(), "right", |t| t.replace("    a + b\n", "    b + a\n"));
    let diffs = format!("{}\n{}", diff_file(dir.path(), "left"), diff_file(dir.path(), "right"));
    let mut model = model_for(dir.path());
    let pass = run_mode(&mut model, "compete", &[("diffs", &diffs), ("test_command", "true")]);
    // Which of two passing candidates wins depends on measured time, so only the shape is fixed.
    assert!(headline(&pass).ends_with(" came out on top"), "{}", pass.text);
    assert!(
        ["left", "right"].iter().any(|name| headline(&pass).starts_with(name)),
        "{}",
        pass.text
    );
    assert_eq!(hint(&pass), "2 of 2 passed the test command. Nothing was applied to your files.");
    let fail = run_mode(&mut model, "compete", &[("diffs", &diffs), ("test_command", "false")]);
    assert_eq!(headline(&fail), "No candidate passed the test command", "{}", fail.text);
    assert_eq!(tone(&fail), Tone::Problem);
}

#[test]
fn bisect_finds_the_first_commit_where_the_command_fails() {
    let dir = repo(&[("f.txt", "ok0\n")]);
    for index in 1..=3 {
        write(dir.path(), "f.txt", &format!("ok{index}\n"));
        git(dir.path(), &["commit", "-qam", &format!("c{index}")]);
    }
    write(dir.path(), "f.txt", "BAD\n");
    git(dir.path(), &["commit", "-qam", "breaks"]);
    write(dir.path(), "g.txt", "later\n");
    git(dir.path(), &["add", "g.txt"]);
    git(dir.path(), &["commit", "-qm", "after"]);
    let mut model = model_for(dir.path());
    let found = run_mode(
        &mut model,
        "bisect",
        &[("good", "main~4"), ("bad", "main"), ("test_command", "! grep -q BAD f.txt")],
    );
    assert!(headline(&found).ends_with(" breaks"), "{}", found.text);
    assert!(headline(&found).starts_with("The first bad commit is "), "{}", headline(&found));
    let flat = run_mode(
        &mut model,
        "bisect",
        &[("good", "main~4"), ("bad", "main"), ("test_command", "true")],
    );
    assert_eq!(headline(&flat), "No single breaking commit was found", "{}", flat.text);
    assert_eq!(tone(&flat), Tone::Caution);
}

#[test]
fn task_graphs_are_planned_listed_and_refused_when_policy_says_no() {
    let dir = tempfile::tempdir().unwrap();
    let id = session(dir.path());
    let graph = dir.path().join("graph.toml");
    std::fs::write(
        &graph,
        "[[task]]\nid = \"a\"\nrole = \"reviewer\"\ntask = \"look at a\"\n\n[[task]]\nid = \"b\"\nrole = \"reviewer\"\ntask = \"look at b\"\nafter = [\"a\"]\n",
    )
    .unwrap();
    let graph = graph.display().to_string();
    let mut model = model_for(dir.path());
    let plan = run_mode(&mut model, "tasks-plan", &[("file", &graph)]);
    assert_eq!(headline(&plan), "The graph is valid but cannot run here", "{}", plan.text);
    assert!(hint(&plan).contains("spawn_agent"), "{}", hint(&plan));
    let run = run_mode(&mut model, "tasks-run", &[("file", &graph)]);
    assert_eq!(headline(&run), "A safety rule refused it", "{}", run.text);
    assert!(hint(&run).contains("spawn_agent"), "{}", hint(&run));
    let list = run_mode(&mut model, "tasks-list", &[]);
    assert_eq!(headline(&list), "1 task recorded", "{}", list.text);
    let status = run_mode(&mut model, "tasks-status", &[("session", &id)]);
    assert_eq!(headline(&status), "beast could not use what was entered", "{}", status.text);
    assert!(hint(&status).contains("ran no task graph"), "{}", hint(&status));
}

#[test]
fn workers_lists_the_registry_and_the_jobs() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let mut model = model_for(dir.path());
    let list = run_mode(&mut model, "workers-list", &[]);
    assert_eq!(headline(&list), "No workers registered", "{}", list.text);
    let jobs = run_mode(&mut model, "workers-jobs", &[]);
    assert_eq!(headline(&jobs), "No jobs were sent to workers", "{}", jobs.text);
}

/// A real `beast workers serve` on loopback, started from the Start a worker form in a
/// window of its own (its serve slot), and stopped when dropped.
struct Worker {
    window: Model,
    addr: String,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.window.cancel_serve();
        let start = Instant::now();
        while self.window.running_serve().is_some() && start.elapsed() < Duration::from_secs(20) {
            self.window.tick();
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn serve(dir: &Path, secret: &str, fields: &[(&str, &str)]) -> Worker {
    let mut window = model_for(dir);
    let mode = tools::mode_by_id("workers-serve").unwrap();
    let mut values = tools::defaults(mode, None);
    let mut set = |field: &str, value: &str| {
        let index = mode.fields.iter().position(|f| f.id == field).unwrap();
        values[index] = value.to_string();
    };
    set("listen", "127.0.0.1:0");
    set("secret", secret);
    for (field, value) in fields {
        set(field, value);
    }
    *window.form(mode) = values;
    window.run_tool(mode);
    assert_eq!(window.tool_note, None, "the Start a worker form was refused");
    // The worker prints one line, with the port it got, as soon as it listens.
    let start = Instant::now();
    let addr = loop {
        assert!(start.elapsed() < Duration::from_secs(60), "the worker did not start");
        window.tick();
        let run = window.serve_run.as_ref().unwrap();
        assert!(run.running(), "the worker stopped: {}", run.text);
        let announced = run.text.lines().find_map(|line| {
            let line: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
            line.get("listening")?.as_str().map(String::from)
        });
        if let Some(addr) = announced {
            break addr;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Worker { window, addr }
}

#[test]
fn a_worker_is_registered_and_sent_a_job_from_the_forms_without_the_secret_leaking() {
    const SECRET: &str = "gui-form-secret-0123456789";
    let worker_dir = tempfile::tempdir().unwrap();
    init(worker_dir.path());
    let worker = serve(worker_dir.path(), SECRET, &[("id", "gui-worker")]);
    assert_eq!(
        worker.window.running_serve(),
        Some("Start a worker"),
        "the worker holds the serve slot, not the tool slot"
    );
    assert_eq!(worker.window.tool_block_reason(), None);

    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    write(dir.path(), "README.txt", "seed\n");
    write(
        dir.path(),
        "script.json",
        &serde_json::json!([
            {"type": "tool", "name": "write_file",
             "arguments": {"path": "out.txt", "content": "from-worker\n"}},
            {"type": "text", "text": "wrote out.txt"}
        ])
        .to_string(),
    );
    write(
        dir.path(),
        "good.toml",
        "id = \"c\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"body\"\npath = \"out.txt\"\ntext = \"from-worker\"\n",
    );
    let mut model = model_for(dir.path());

    // A wrong secret is refused by the worker, and the card does not quote it.
    let wrong = "some-other-secret-9876543210";
    let refused = run_mode(
        &mut model,
        "workers-register",
        &[("addr", worker.addr.as_str()), ("secret", wrong)],
    );
    assert_eq!(tone(&refused), Tone::Problem, "{}", refused.text);
    assert!(!format!("{refused:?}").contains(wrong), "{refused:?}");

    let registered = run_mode(
        &mut model,
        "workers-register",
        &[("addr", worker.addr.as_str()), ("secret", SECRET)],
    );
    assert_eq!(headline(&registered), "Worker registered", "{}", registered.text);

    let list = run_mode(&mut model, "workers-list", &[]);
    assert_eq!(headline(&list), "1 worker registered", "{}", list.text);

    let sent = run_mode(
        &mut model,
        "workers-submit",
        &[
            ("task", "write out.txt"),
            ("script", "script.json"),
            ("contract", "good.toml"),
            ("secret", SECRET),
            ("wait", "120"),
        ],
    );
    assert_eq!(headline(&sent), "The worker's verdict is verified", "{}", sent.text);
    assert_eq!(tone(&sent), Tone::Good);
    let results = dir.path().join(".beast/dist/results");
    assert!(results.is_dir(), "the result was brought back under {}", results.display());
    assert!(
        !dir.path().join("out.txt").exists(),
        "the returned diff is not applied to the workspace"
    );

    // The secret is in no card, preview or output the window kept, and in no argument.
    for run in [&refused, &registered, &sent] {
        assert!(!format!("{run:?}").contains(SECRET), "{run:?}");
        assert!(!run.command.contains(SECRET) && !run.text.contains(SECRET));
        assert!(run.command.contains("--secret-env BEAST_GUI_SHARED_SECRET"), "{}", run.command);
    }
    let mode = tools::mode_by_id("workers-submit").unwrap();
    let preview = model.tool_command(mode).unwrap_or_default();
    assert!(!preview.contains(SECRET), "{preview}");

    // Apply the verified job's diff from its form: it lands in this workspace, once.
    let job = std::fs::read_dir(&results)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .to_string_lossy()
        .into_owned();
    let applied = run_mode(&mut model, "workers-apply", &[("job", &job)]);
    assert_eq!(headline(&applied), "Applied the diff to 1 file", "{}", applied.text);
    assert_eq!(tone(&applied), Tone::Good);
    assert_eq!(std::fs::read_to_string(dir.path().join("out.txt")).unwrap(), "from-worker\n");
    let twice = run_mode(&mut model, "workers-apply", &[("job", &job)]);
    assert_eq!(tone(&twice), Tone::Problem, "the same diff does not apply twice: {}", twice.text);

    // A job that has ended cannot be cancelled, and the card does not quote the secret.
    let late = run_mode(&mut model, "workers-cancel", &[("job", &job), ("secret", SECRET)]);
    assert_eq!(tone(&late), Tone::Problem, "{}", late.text);
    assert!(hint(&late).contains("not running"), "{}", hint(&late));

    // A job that is still running on the worker is cancelled from its form. It is sent
    // from a second process (as from a terminal) because the window's tool slot would
    // be held by the send, and the worker is serving in its own slot beside both.
    write(
        dir.path(),
        "nap.json",
        &serde_json::json!([
            {"type": "tool", "name": "shell", "arguments": {"command": "sleep 120"}},
            {"type": "text", "text": "never reached"}
        ])
        .to_string(),
    );
    let mut sender = Command::new(beast())
        .env("BEAST_TEST_GUI_SENDER_SECRET", SECRET)
        .current_dir(dir.path())
        .arg("--workspace")
        .arg(dir.path())
        .args(["--json", "workers", "submit", "--task", "nap", "--script", "nap.json"])
        .args(["--wait-secs", "120"])
        .args(["--secret-env", "BEAST_TEST_GUI_SENDER_SECRET"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("sender process");
    let start = Instant::now();
    let running = loop {
        let out = Command::new(beast())
            .args(["--json", "workers", "jobs", "--workspace"])
            .arg(dir.path())
            .output()
            .unwrap();
        let jobs: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let found = jobs["jobs"].as_array().into_iter().flatten().find_map(|row| {
            (row["state"] == "running").then(|| row["id"].as_str().unwrap().to_string())
        });
        if let Some(id) = found {
            break id;
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = sender.kill();
            panic!("the sleeping job never started");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // The worker may not have taken the job yet; it says so and the form is run again.
    let cancelled = loop {
        let run = run_mode(&mut model, "workers-cancel", &[("job", &running), ("secret", SECRET)]);
        if tone(&run) == Tone::Good {
            break run;
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = sender.kill();
            panic!("the job was never cancelled: {}", run.text);
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(headline(&cancelled), format!("Job {running} was cancelled"), "{}", cancelled.text);
    let ended = Instant::now();
    let status = loop {
        if let Some(status) = sender.try_wait().unwrap() {
            break status;
        }
        // The worker takes about 20 seconds to hand back a cancelled job (see KNOWN_ISSUES).
        if ended.elapsed() > Duration::from_secs(90) {
            let _ = sender.kill();
            panic!("the cancelled send did not end");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success(), "a cancelled send does not exit 0");
    let jobs = run_mode(&mut model, "workers-jobs", &[]);
    assert!(jobs.text.contains("\"cancelled\""), "{}", jobs.text);

    // Forget the worker from its form; the registry is empty and a second try says so.
    let removed = run_mode(&mut model, "workers-remove", &[("id", "gui-worker")]);
    assert_eq!(headline(&removed), "Worker forgotten", "{}", removed.text);
    let list = run_mode(&mut model, "workers-list", &[]);
    assert_eq!(headline(&list), "No workers registered", "{}", list.text);
    let again = run_mode(&mut model, "workers-remove", &[("id", "gui-worker")]);
    assert_eq!(tone(&again), Tone::Problem, "{}", again.text);

    // None of it kept the secret, in a card, a command or the worker's own window.
    let serving = worker.window.serve_run.as_ref().unwrap();
    for run in [&applied, &twice, &late, &cancelled, &removed, serving] {
        assert!(!format!("{run:?}").contains(SECRET), "{run:?}");
    }
    for run in [&late, &cancelled, serving] {
        assert!(run.command.contains("--secret-env BEAST_GUI_SHARED_SECRET"), "{}", run.command);
    }
    assert!(worker.window.running_serve().is_some(), "the worker served through all of it");
}

#[test]
fn bench_runs_the_smoke_suite_and_compares_two_results() {
    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/smoke.toml");
    assert!(suite.is_file(), "{}", suite.display());
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let mut model = model_for(dir.path());
    let suite = suite.canonicalize().unwrap().display().to_string();
    let run = run_mode(&mut model, "bench-run", &[("suite", &suite)]);
    assert_eq!(
        headline(&run),
        "Pass rate 66.7% (2 passed, 1 failed, 0 errored of 3)",
        "{}",
        run.text
    );
    assert_eq!(tone(&run), Tone::Caution, "one task is a negative control");
    run_mode(&mut model, "bench-run", &[("suite", &suite)]);
    let mut results: Vec<String> = std::fs::read_dir(dir.path().join(".beast/bench"))
        .unwrap()
        .map(|entry| entry.unwrap().path().display().to_string())
        .collect();
    results.sort();
    assert_eq!(results.len(), 2, "{results:?}");
    let compare =
        run_mode(&mut model, "bench-compare", &[("left", &results[0]), ("right", &results[1])]);
    assert_eq!(headline(&compare), "Pass rate 66.7% -> 66.7% (+0.0 points)", "{}", compare.text);
}

#[test]
fn debug_script_runs_under_gdb_and_names_the_failing_line() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let mut model = model_for(dir.path());
    write(dir.path(), "bad.txt", "launch ./no-such-program\n");
    let bad = run_mode(&mut model, "debug-script", &[("file", "bad.txt")]);
    assert_eq!(headline(&bad), "The script stopped at a failing line", "{}", bad.text);
    assert!(hint(&bad).starts_with("[FAILED] line 1"), "{}", hint(&bad));
    if !installed("gdb") || !installed("gcc") {
        println!("skipped the passing half: gdb and gcc are both needed to debug a real program");
        return;
    }
    write(dir.path(), "t.c", "int main(void){int x=1;return x;}\n");
    let built = Command::new("gcc").args(["-g", "t.c", "-o", "t"]).current_dir(dir.path()).status();
    assert!(built.unwrap().success());
    write(dir.path(), "ok.txt", "launch ./t\nexpect main\nstop\n");
    let ok = run_mode(&mut model, "debug-script", &[("file", "ok.txt")]);
    assert_eq!(headline(&ok), "The script ran to the end", "{}", ok.text);
}

#[test]
fn debug_explains_how_a_session_ended() {
    let dir = tempfile::tempdir().unwrap();
    let id = session(dir.path());
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "debug", &[("session", &id)]);
    assert_eq!(headline(&run), "The session ended with the verdict incomplete", "{}", run.text);
    assert_eq!(hint(&run), "0 checks were not met, 0 tool errors.");
}

#[test]
fn sbom_lists_the_packages_of_a_tiny_cargo_project() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    let run = run_mode(&mut model, "sbom", &[]);
    assert_eq!(headline(&run), "The bill of materials lists 1 package", "{}", run.text);
    assert!(run.text.contains("CycloneDX") && run.text.contains("tiny@0.1.0"), "{}", run.text);
    let empty = tempfile::tempdir().unwrap();
    let mut model = model_for(empty.path());
    let none = run_mode(&mut model, "sbom", &[]);
    assert_eq!(tone(&none), Tone::Problem, "{}", none.text);
    assert_eq!(headline(&none), "beast could not use what was entered");
}

#[test]
fn package_writes_a_release_and_verifies_it() {
    let dir = rust_repo();
    write(dir.path(), "README.md", "# tiny\n");
    write(dir.path(), "program", "not really a program\n");
    let mut model = model_for(dir.path());
    let made = run_mode(&mut model, "package", &[("out", "dist"), ("binary", "program")]);
    assert_eq!(headline(&made), "Wrote 2 files", "{}", made.text);
    assert!(dir.path().join("dist/SHA256SUMS").is_file());
    let checked = run_mode(&mut model, "package-verify", &[("dir", "dist")]);
    assert_eq!(headline(&checked), "All 2 files match their checksums", "{}", checked.text);
    // Corrupt one file: the check must fail, not report success.
    let sbom = dir.path().join("dist/sbom.cdx.json");
    std::fs::write(&sbom, "tampered").unwrap();
    let bad = run_mode(&mut model, "package-verify", &[("dir", "dist")]);
    assert_eq!(tone(&bad), Tone::Problem, "{}", bad.text);
}

#[test]
fn extensions_list_keys_and_refuse_an_unsigned_manifest() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    write(dir.path(), "hooks.toml", "# a manifest with no signature\n");
    let mut model = model_for(dir.path());
    let list = run_mode(&mut model, "ext-list", &[]);
    assert_eq!(headline(&list), "0 manifests, 0 trusted keys", "{}", list.text);
    let verify =
        run_mode(&mut model, "ext-verify", &[("manifest", "hooks.toml"), ("kind", "hooks")]);
    assert_eq!(headline(&verify), "Not trusted: the manifest is unsigned", "{}", verify.text);
    assert_eq!(tone(&verify), Tone::Problem);
}

#[test]
fn lessons_are_added_listed_and_found() {
    let dir = tempfile::tempdir().unwrap();
    init(dir.path());
    let mut model = model_for(dir.path());
    let none = run_mode(&mut model, "lessons-list", &[]);
    assert_eq!(headline(&none), "No lessons", "{}", none.text);
    let add = run_mode(
        &mut model,
        "lessons-add",
        &[
            ("signature", "backoff"),
            ("invariant", "retry with backoff"),
            ("root_cause", "tight loop"),
        ],
    );
    assert_eq!(headline(&add), "Lesson saved", "{}", add.text);
    assert_eq!(hint(&add), "Tasks that mention \"backoff\" will get it in their context.");
    let list = run_mode(&mut model, "lessons-list", &[]);
    assert_eq!(headline(&list), "1 lesson", "{}", list.text);
    let found = run_mode(&mut model, "lessons-find", &[("text", "retry backoff")]);
    assert_eq!(headline(&found), "1 lesson", "{}", found.text);
}

/// Every command in the real `beast --help` has a page or is in More commands,
/// and every command a page runs is one the binary has.
#[test]
fn every_beast_command_has_a_page_or_is_in_more_commands() {
    let dir = tempfile::tempdir().unwrap();
    let mut model = model_for(dir.path());
    model.load_commands();
    let start = Instant::now();
    while model.commands.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(60), "no command list");
        model.tick();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(model.commands_note, None);
    let curated = tools::curated_commands();
    let more: Vec<String> = model.more_commands().into_iter().map(|c| c.name).collect();
    for command in &model.commands {
        assert!(
            curated.contains(&command.name.as_str()) || more.contains(&command.name),
            "`beast {}` has no page and is not in More commands",
            command.name
        );
    }
    let real: Vec<&str> = model.commands.iter().map(|c| c.name.as_str()).collect();
    for word in &curated {
        assert!(
            real.contains(word),
            "a page runs `beast {word}`, which beast --help does not list"
        );
    }
    assert!(more.contains(&"search".to_string()) && more.contains(&"run".to_string()), "{more:?}");
    assert!(!more.contains(&"merge".to_string()), "a curated command is not repeated");
}

#[test]
fn a_command_from_more_commands_shows_its_help_and_runs_with_free_arguments() {
    let dir = rust_repo();
    let mut model = model_for(dir.path());
    model.open_tool(Open::More("search".into()));
    let start = Instant::now();
    while !model.more_help.contains_key("search") {
        assert!(start.elapsed() < Duration::from_secs(60), "no help text");
        model.tick();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        model.more_help["search"].contains("Usage: beast search"),
        "{}",
        model.more_help["search"]
    );
    model.more_args = "'retry_with_backoff'".into();
    assert!(model.more_command().unwrap().ends_with("search retry_with_backoff"));
    model.run_more();
    let run = wait(&mut model);
    assert_eq!(run.key, "more:search");
    assert_eq!(headline(&run), "beast search finished", "{}", run.text);
    assert!(run.text.contains("src/lib.rs:5:pub fn retry_with_backoff"), "{}", run.text);
    // The CLI's own refusal shows as it is, in a problem card.
    model.more_args = "''".into();
    model.run_more();
    let refused = wait(&mut model);
    assert_eq!(tone(&refused), Tone::Problem, "{}", refused.text);
    assert!(hint(&refused).contains("empty"), "{}", hint(&refused));
}
