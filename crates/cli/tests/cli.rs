use std::process::Command;

fn beast(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_beast"));
    command.arg("--workspace").arg(dir).args(args);
    command.output().expect("beast binary")
}

#[test]
fn doctor_reports_unavailable_capabilities_and_a_scripted_run_stays_single_agent() {
    let dir = tempfile::tempdir().unwrap();
    let doctor = beast(dir.path(), &["doctor", "--json"]);
    assert!(doctor.status.success(), "{}", String::from_utf8_lossy(&doctor.stderr));
    let doctor_body = String::from_utf8(doctor.stdout).unwrap();
    assert!(doctor_body.contains("\"name\":\"sqlite\""));
    assert!(doctor_body.contains("\"name\":\"formal_verification\",\"available\":false"));
    assert!(doctor_body.contains("\"name\":\"tree_sitter\",\"available\":true"));

    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"no code change"}]"#).unwrap();
    let run = beast(
        dir.path(),
        &[
            "run",
            "--task",
            "fix the typo in the comment",
            "--script",
            script.to_str().unwrap(),
            "--json",
        ],
    );
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(
        body.contains("\"delegations\":0"),
        "lightweight task launched extra agents: {body}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(body.contains("Incomplete") || body.contains("incomplete"));
}

#[test]
fn debug_names_the_stop_of_a_stalled_session_and_fails_on_an_unknown_one() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    let call = r#"{"type":"tool","name":"read_file","arguments":{"path":"missing.txt"}}"#;
    std::fs::write(&script, format!("[{call},{call},{call},{call}]")).unwrap();
    let run = beast(
        dir.path(),
        &["run", "--task", "read it", "--script", script.to_str().unwrap(), "--json"],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
    // A run that did not succeed points at `debug` on stderr and keeps stdout as JSON.
    let hint = String::from_utf8_lossy(&run.stderr).to_string();
    assert!(hint.contains(&format!("beast debug {session}")), "{hint}");

    let debug = beast(dir.path(), &["debug", &session, "--json"]);
    assert!(debug.status.success(), "{}", String::from_utf8_lossy(&debug.stderr));
    let report = json_of(&debug);
    assert_eq!(report["status"], "blocked");
    assert!(report["notable_events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["kind"] == "stagnation"));
    assert!(!beast(dir.path(), &["debug", "no-such-session"]).status.success());
}

/// The `tool_result` events of a session, in order, through the `export` command.
fn tool_results(dir: &std::path::Path, session: &str) -> Vec<serde_json::Value> {
    let export = beast(dir, &["export", session]);
    assert!(export.status.success(), "{}", String::from_utf8_lossy(&export.stderr));
    json_of(&export)["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "tool_result")
        .map(|event| event["payload"].clone())
        .collect()
}

/// A server on 127.0.0.1 that counts the requests it gets.
fn counting_server() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&count);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = [0u8; 1024];
            let _ = stream.read(&mut head);
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, count)
}

#[test]
fn the_default_policy_denies_http_request_and_pty_is_denied_without_exec_through_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    // Both tools are offered to a standard task and not to a lightweight one.
    let standard = beast(dir.path(), &["tools", "--profile", "standard", "--json"]);
    let offered = String::from_utf8_lossy(&standard.stdout).to_string();
    assert!(offered.contains("\"pty\"") && offered.contains("\"http_request\""), "{offered}");
    let light =
        String::from_utf8_lossy(&beast(dir.path(), &["tools", "--json"]).stdout).to_string();
    assert!(!light.contains("\"pty\"") && !light.contains("\"http_request\""), "{light}");

    let (port, requests) = counting_server();
    // The default policy: no network, so nothing is fetched, even from this
    // machine. `exec` is taken away as well.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("deny = []"), "{text}");
    std::fs::write(&config, text.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    let script = dir.path().join("script.json");
    let fetch = format!(
        r#"{{"type":"tool","name":"http_request","arguments":{{"url":"http://127.0.0.1:{port}/"}}}}"#
    );
    let terminal = r#"{"type":"tool","name":"pty","arguments":{"action":"start","command":"echo ran > ran.txt"}}"#;
    std::fs::write(&script, format!("[{fetch},{terminal}]")).unwrap();
    let run = beast(
        dir.path(),
        &[
            "run",
            "--task",
            "fetch and open a terminal",
            "--script",
            script.to_str().unwrap(),
            "--json",
        ],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
    let results = tool_results(dir.path(), &session);
    assert_eq!(results.len(), 2, "{results:?}");
    for (result, tool, expected) in
        [(&results[0], "http_request", "Network"), (&results[1], "pty", "Exec")]
    {
        assert_eq!(result["is_error"], true, "{tool}: {result}");
        let output = result["output"].as_str().unwrap();
        assert!(output.contains("denied") && output.contains(expected), "{tool}: {output}");
    }
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!dir.path().join("ran.txt").exists());

    // Granting `network` is still not enough without a listed host.
    let granted =
        std::fs::read_to_string(&config).unwrap().replace("allow = []", "allow = [\"network\"]");
    std::fs::write(&config, &granted).unwrap();
    let run = beast(
        dir.path(),
        &["run", "--task", "fetch again", "--script", script.to_str().unwrap(), "--json"],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
    let results = tool_results(dir.path(), &session);
    assert!(results[0]["output"].as_str().unwrap().contains("network_hosts"), "{}", results[0]);
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);

    // With the host listed the same call goes through.
    std::fs::write(
        &config,
        granted.replace(
            "allow = [\"network\"]",
            "allow = [\"network\"]\nnetwork_hosts = [\"127.0.0.1\"]",
        ),
    )
    .unwrap();
    let run = beast(
        dir.path(),
        &["run", "--task", "fetch once more", "--script", script.to_str().unwrap(), "--json"],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
    let results = tool_results(dir.path(), &session);
    assert_eq!(results[0]["is_error"], false, "{}", results[0]);
    assert!(results[0]["output"].as_str().unwrap().ends_with("ok"), "{}", results[0]);
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    // `exec` is still denied, so the terminal was still refused.
    assert_eq!(results[1]["is_error"], true, "{}", results[1]);
}

#[test]
fn intent_lists_the_task_as_version_one_and_flags_a_stray_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    let write = |path: &str| {
        format!(
            r#"{{"type":"tool","name":"write_file","arguments":{{"path":"{path}","content":"x\n"}}}}"#
        )
    };
    std::fs::write(&script, format!("[{},{}]", write("notes/a.txt"), write("stray.txt"))).unwrap();
    let run = beast(
        dir.path(),
        &["run", "--task", "create notes/a.txt", "--script", script.to_str().unwrap(), "--json"],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();

    let intent = beast(dir.path(), &["intent", &session, "--json"]);
    assert!(intent.status.success(), "{}", String::from_utf8_lossy(&intent.stderr));
    let report = json_of(&intent);
    assert_eq!(report["versions"][0]["version"], 1);
    assert_eq!(report["versions"][0]["paths"][0], "notes/a.txt");
    assert_eq!(report["drift"]["outside_the_instructions"], serde_json::json!(["stray.txt"]));
    assert!(!beast(dir.path(), &["intent", "no-such-session"]).status.success());
}

#[test]
fn an_intent_contract_rejects_a_stray_edit_and_intent_diff_shows_the_stored_versions() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let contract = dir.path().join("contract.toml");
    std::fs::write(
        &contract,
        "id = \"scope\"\n[[requirements]]\ntype = \"intent\"\nid = \"in-scope\"\n",
    )
    .unwrap();
    let write = |path: &str| {
        format!(
            r#"{{"type":"tool","name":"write_file","arguments":{{"path":"{path}","content":"x\n"}}}}"#
        )
    };
    let run_with = |files: &[&str]| {
        let script = dir.path().join("script.json");
        let steps: Vec<String> = files.iter().map(|file| write(file)).collect();
        std::fs::write(&script, format!("[{}]", steps.join(","))).unwrap();
        beast(
            dir.path(),
            &[
                "run",
                "--task",
                "create notes/a.txt",
                "--script",
                script.to_str().unwrap(),
                "--contract",
                contract.to_str().unwrap(),
                "--json",
            ],
        )
    };
    let stray = run_with(&["notes/a.txt", "stray.txt"]);
    assert!(!stray.status.success());
    let body = json_of(&stray);
    assert_eq!(body["verdict"], "rejected", "{body}");
    let stray_session = body["session_id"].as_str().unwrap();
    let inspected = beast(dir.path(), &["inspect", stray_session, "--json"]);
    assert!(String::from_utf8_lossy(&inspected.stdout).contains("stray.txt"), "{body}");

    let tidy = run_with(&["notes/a.txt"]);
    assert!(tidy.status.success(), "{}", String::from_utf8_lossy(&tidy.stdout));
    let session = json_of(&tidy)["session_id"].as_str().unwrap().to_string();
    let diff = beast(dir.path(), &["intent", "diff", &session, "1", "1", "--json"]);
    assert!(diff.status.success(), "{}", String::from_utf8_lossy(&diff.stderr));
    assert_eq!(json_of(&diff)["scope"]["added"], serde_json::json!([]));
    assert!(!beast(dir.path(), &["intent", "diff", &session, "1", "9"]).status.success());
}

#[test]
fn subscriptions_probe_official_clis_and_connect_does_not_spawn_an_empty_login() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    write_exe(
        &bin.join("claude"),
        r#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "  --tools <tools...>  --strict-mcp-config  --disable-slash-commands  --safe-mode  --include-partial-messages"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo "logged in"
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "login" ]; then
  echo "login-started"
  exit 0
fi
if [ "$1" = "-p" ]; then
  if [ -n "$ANTHROPIC_API_KEY" ] || [ -n "$ANTHROPIC_AUTH_TOKEN" ]; then
    echo "api key leaked" >&2
    exit 3
  fi
  printf '%s\n' '{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}'
  printf '%s\n' '{"result":"claude says hi"}'
  exit 0
fi
echo "unexpected claude $*" >&2
exit 1
"#,
    );
    write_exe(
        &bin.join("codex"),
        "#!/bin/sh\nif [ \"$1\" = login ] && [ \"$2\" = status ]; then exit 0; fi\nexit 0\n",
    );
    write_exe(&bin.join("gemini"), "#!/bin/sh\nexit 0\n");
    write_exe(
        &bin.join("agent"),
        "#!/bin/sh\nif [ \"$1\" = --help ]; then echo 'Usage: agent chat'; exit 0; fi\nexit 1\n",
    );

    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
    );
    let subscriptions = beast_at(dir.path(), &path, &["subscriptions", "--json"]);
    assert!(subscriptions.status.success(), "{}", String::from_utf8_lossy(&subscriptions.stderr));
    let body = String::from_utf8(subscriptions.stdout).unwrap();
    assert!(!body.contains("\"reads_token_files\":true"), "{body}");
    let claude = section_after(&body, "claude");
    assert!(claude.contains("\"installed\":true"), "{body}");
    assert!(claude.contains("\"signed_in\":true"), "{body}");
    assert!(claude.contains("\"can_run\":true"), "{body}");
    let gemini = section_after(&body, "gemini");
    assert!(gemini.contains("\"signed_in\":null"), "{body}");
    assert!(gemini.contains("\"login_command\":[]"), "{body}");
    let cursor = section_after(&body, "cursor");
    assert!(cursor.contains("\"can_run\":false"), "{body}");
    assert!(cursor.contains("BEAST will not guess a private protocol."), "{body}");

    let gemini_login = beast_at(dir.path(), &path, &["connect", "gemini"]);
    assert_eq!(
        gemini_login.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&gemini_login.stderr)
    );
    let gemini_err = String::from_utf8_lossy(&gemini_login.stderr);
    assert!(gemini_err.contains("Sign in with Google"), "{gemini_err}");
    assert!(!dir.path().join(".beast/connect-gemini.log").exists());

    let missing =
        beast_at(dir.path(), "/nonexistent-beast-subscription-path", &["connect", "claude"]);
    assert_eq!(missing.status.code(), Some(7), "{}", String::from_utf8_lossy(&missing.stderr));
    let unknown = beast_at(dir.path(), &path, &["connect", "nosuch"]);
    assert_eq!(unknown.status.code(), Some(2));

    let started = beast_at(dir.path(), &path, &["connect", "claude", "--json"]);
    assert!(started.status.success(), "{}", String::from_utf8_lossy(&started.stderr));
    let started_body = String::from_utf8(started.stdout).unwrap();
    assert!(started_body.contains("\"started\":true"), "{started_body}");
    assert!(started_body.contains("auth"), "{started_body}");
    assert!(started_body.contains("login"), "{started_body}");
    assert!(!started_body.contains("login-started"), "{started_body}");
    assert!(dir.path().join(".beast/connect-claude.log").is_file());

    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let mut run_command = std::process::Command::new(env!("CARGO_BIN_EXE_beast"));
    run_command
        .env("PATH", &path)
        .env("ANTHROPIC_API_KEY", "sk-should-not-leak")
        .env("ANTHROPIC_AUTH_TOKEN", "sk-should-not-leak")
        .arg("--workspace")
        .arg(dir.path())
        .args(["run", "--provider", "claude", "--task", "say hello", "--json"]);
    let run = run_command.output().expect("beast binary");
    let run_body = String::from_utf8(run.stdout).unwrap();
    assert!(
        run_body.contains("claude says hi"),
        "stdout {run_body}\nstderr {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run_body.contains("\"provider_error\":null"), "{run_body}");
    assert!(
        run_body.contains("the model was the official Claude Code CLI with its own tools, MCP servers, and commands turned off. BEAST ran every tool call under its policy. BEAST did not read its tokens."),
        "{run_body}"
    );
    assert!(!run_body.contains("sk-should-not-leak"), "{run_body}");
    // The CLI chose the model, so the record does not name the scripted default.
    let report: serde_json::Value = serde_json::from_str(run_body.trim()).unwrap();
    let inspected =
        json_of(&beast(dir.path(), &["inspect", report["session_id"].as_str().unwrap(), "--json"]));
    assert_eq!(inspected["session"]["model"], "claude-cli", "{inspected}");
    assert_eq!(inspected["certificate"]["body"]["model"], "claude-cli", "{inspected}");
}

fn wait_for_child(
    mut child: std::process::Child,
    limit: std::time::Duration,
) -> std::process::Output {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().expect("wait"),
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let output = child.wait_with_output().expect("wait");
                panic!(
                    "pty helper still running after {}s\nstdout {}\nstderr {}",
                    limit.as_secs(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(error) => panic!("try_wait failed: {error}"),
        }
    }
}

fn beast_at(dir: &std::path::Path, path: &str, args: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_beast"));
    command.env("PATH", path).arg("--workspace").arg(dir).args(args);
    command.output().expect("beast binary")
}

fn section_after<'a>(body: &'a str, id: &str) -> &'a str {
    let marker = format!("\"id\":\"{id}\"");
    let rest = body.split(&marker).nth(1).unwrap_or_else(|| panic!("missing {id} in {body}"));
    rest.split("\"id\":").next().unwrap_or(rest)
}

#[test]
fn mission_without_keys_prints_the_objective() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"no code change"}]"#).unwrap();
    let task = "paint the mission objective";
    let run =
        beast(dir.path(), &["run", "--task", task, "--script", script.to_str().unwrap(), "--json"]);
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(
        body.contains("\"session_id\""),
        "stdout {body}\nstderr {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let session = json_string_field(&body, "session_id");

    let mission = beast(dir.path(), &["mission", &session]);
    assert!(mission.status.success(), "{}", String::from_utf8_lossy(&mission.stderr));
    let text = String::from_utf8(mission.stdout).unwrap();
    assert!(text.contains(&format!("objective: {task}")), "{text}");

    let replay = beast(dir.path(), &["mission", &session, "--keys", "jq"]);
    assert!(replay.status.success(), "{}", String::from_utf8_lossy(&replay.stderr));
    let replay_text = String::from_utf8(replay.stdout).unwrap();
    assert!(replay_text.contains(&session), "{replay_text}");
}

#[test]
fn mission_interactive_on_a_pty_quits_on_q() {
    let master = std::fs::OpenOptions::new().read(true).write(true).open("/dev/ptmx");
    let master = match master {
        Ok(file) => file,
        Err(error) => panic!("opening /dev/ptmx failed: {error}"),
    };
    drop(master);

    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"no code change"}]"#).unwrap();
    let task = "paint the mission objective";
    let run =
        beast(dir.path(), &["run", "--task", task, "--script", script.to_str().unwrap(), "--json"]);
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(
        body.contains("\"session_id\""),
        "stdout {body}\nstderr {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let session = json_string_field(&body, "session_id");

    let helper = dir.path().join("mission_interactive_pty.py");
    std::fs::write(&helper, include_str!("mission_interactive_pty.py")).unwrap();

    let child = Command::new("python3")
        .arg(&helper)
        .arg(env!("CARGO_BIN_EXE_beast"))
        .arg(dir.path())
        .arg(&session)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("python pty helper");
    // The helper kills beast at 5s. This bound only stops a stuck helper from hanging the test.
    let output = wait_for_child(child, std::time::Duration::from_secs(8));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let beast_exit = stdout.trim().parse::<i32>().unwrap_or_else(|_| {
        panic!("pty helper did not report the beast exit code\nstdout {stdout}\nstderr {stderr}")
    });
    assert_eq!(beast_exit, 0, "stderr {stderr}");
}

#[test]
fn watch_on_a_pty_draws_the_session_quits_on_q_and_restores_the_terminal() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    // The run is still going while the view is open: its one tool call sleeps.
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"shell","arguments":{"command":"sleep 30"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let mut run = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["run", "--task", "paintwatchframe", "--script", script.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("background run");
    let store = beast_store::Store::open_read_only(&beast_store::db_path(dir.path())).unwrap();
    let started = std::time::Instant::now();
    let session = loop {
        let ids = beast_tui::session_ids(&store).unwrap_or_default();
        let ready = ids.first().filter(|id| {
            store.events(id).is_ok_and(|events| {
                events.iter().any(|event| event.kind == "run_budget")
                    && events.iter().any(|event| event.kind == "model_response")
            })
        });
        if let Some(id) = ready {
            break id.clone();
        }
        assert!(started.elapsed().as_secs() < 30, "the background run never started");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    let helper = dir.path().join("mission_interactive_pty.py");
    std::fs::write(&helper, include_str!("mission_interactive_pty.py")).unwrap();
    let child = Command::new("python3")
        .arg(&helper)
        .arg(env!("CARGO_BIN_EXE_beast"))
        .arg(dir.path())
        .arg(&session)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python pty helper");
    let output = wait_for_child(child, std::time::Duration::from_secs(15));
    let _ = run.kill();
    let _ = run.wait();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let seen: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        panic!("no report from the pty helper\nstdout {stdout}\nstderr {stderr}")
    });

    let frame = seen["frame"].as_str().unwrap();
    for word in [session.as_str(), "following", "paintwatchframe", "shell", "running"] {
        assert!(frame.contains(word), "{word} missing from the frame {frame}");
    }
    // The meter reads the run's recorded budget, not only the config.
    // Ratatui does not send the spaces of a line, so the words run together.
    assert!(frame.contains("toolcalls0of40"), "{frame}");
    assert_eq!(seen["raw_while_running"], true, "{seen}");
    assert_eq!(seen["exit"], 0, "q must end the view cleanly: {seen}");
    assert_eq!(seen["entered_alt_screen"], true, "{seen}");
    assert_eq!(seen["left_alt_screen"], true, "{seen}");
    assert_eq!(seen["cursor_shown"], true, "{seen}");
    assert_eq!(seen["cooked_after"], true, "{seen}");
}

#[test]
fn session_list_prints_sessions_in_the_command_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let empty = beast(dir.path(), &["session", "list"]);
    assert!(empty.status.success(), "{}", String::from_utf8_lossy(&empty.stderr));
    assert_eq!(String::from_utf8(empty.stdout).unwrap().trim(), "(none)");

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"no code change"}]"#).unwrap();
    let first = scripted_session(dir.path(), &script);
    let second = scripted_session(dir.path(), &script);

    let config_path = dir.path().join(".beast/config.toml");
    let config = std::fs::read_to_string(&config_path).unwrap();
    let recorded = config
        .lines()
        .find(|line| line.starts_with("workspace "))
        .unwrap_or_else(|| panic!("workspace missing in {config}"));
    let recorded_path = recorded.split('"').nth(1).unwrap_or_else(|| panic!("{recorded}"));
    let other_path = other.path().canonicalize().unwrap().display().to_string();
    let updated = config.replacen(&format!("\"{recorded_path}\""), &format!("\"{other_path}\""), 1);
    assert_ne!(updated, config, "failed to retarget workspace in {config}");
    std::fs::write(&config_path, updated).unwrap();
    let foreign = scripted_session(dir.path(), &script);

    let listed = beast(dir.path(), &["session", "list"]);
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    let text = String::from_utf8(listed.stdout).unwrap();
    let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_session_line(&text, &first);
    assert_session_line(&text, &second);
    assert!(!text.contains(&foreign), "{text}");

    let json = beast(dir.path(), &["session", "list", "--json"]);
    assert!(json.status.success(), "{}", String::from_utf8_lossy(&json.stderr));
    let body = String::from_utf8(json.stdout).unwrap();
    assert!(body.contains(&format!("\"id\":\"{first}\"")), "{body}");
    assert!(body.contains(&format!("\"id\":\"{second}\"")), "{body}");
    assert!(!body.contains(&foreign), "{body}");
}

fn scripted_session(dir: &std::path::Path, script: &std::path::Path) -> String {
    let run = beast(
        dir,
        &["run", "--task", "record a session", "--script", script.to_str().unwrap(), "--json"],
    );
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(
        body.contains("\"session_id\""),
        "stdout {body}\nstderr {}",
        String::from_utf8_lossy(&run.stderr)
    );
    json_string_field(&body, "session_id")
}

fn assert_session_line(text: &str, id: &str) {
    let line = text
        .lines()
        .find(|line| line.starts_with(id))
        .unwrap_or_else(|| panic!("missing {id} in {text}"));
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some(id), "{line}");
    assert!(parts.next().is_some(), "{line}");
    assert!(parts.next().is_none(), "{line}");
}

#[test]
fn mcp_stdio_denies_echo_names_beast_and_stops_at_eof() {
    use std::io::Write;
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    use beast_kernel::Decision;
    use beast_runtime::authorize_mcp_tool;

    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let policy = beast_runtime::BeastConfig::load(dir.path()).unwrap().policy_for(dir.path());
    let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
        panic!("default policy must deny echo");
    };

    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hi"}},
        })
    )
    .unwrap();
    drop(stdin);

    let start = Instant::now();
    let output = loop {
        match child.try_wait() {
            Ok(Some(_)) => break child.wait_with_output().expect("wait"),
            Ok(None) if start.elapsed() > Duration::from_secs(8) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("beast mcp did not stop at EOF");
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("try_wait failed: {error}"),
        }
    };
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    let initialized: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(initialized["result"]["serverInfo"]["name"], "beast");
    assert!(initialized.get("error").is_none(), "{initialized}");
    let denied: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert!(denied.get("result").is_none(), "{denied}");
    assert_eq!(denied["error"]["message"], reason);
    assert!(stdout.contains(&reason), "{stdout}");
}

#[test]
fn experiment_commit_records_the_summary_and_rejects_a_moved_base() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let repo = dir.path().join("repo");
    init_repo(&repo);
    let worktree = repo.join(".beast").join("worktrees").join("exp");
    git_ok(&repo, &["worktree", "add", "--detach", worktree.to_str().unwrap(), "HEAD"]);
    let revision = git_stdout(&repo, &["rev-parse", "HEAD"]);
    let summary = "land the experiment";

    let committed = beast(
        dir.path(),
        &[
            "experiment",
            "commit",
            "--session",
            "exp-session",
            "--repo",
            repo.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--revision",
            &revision,
            "--summary",
            summary,
        ],
    );
    assert!(committed.status.success(), "{}", String::from_utf8_lossy(&committed.stderr));

    let replay = beast(dir.path(), &["replay", "exp-session"]);
    assert!(replay.status.success(), "{}", String::from_utf8_lossy(&replay.stderr));
    let text = String::from_utf8(replay.stdout).unwrap();
    assert!(text.contains("experiment_result"), "{text}");
    assert!(text.contains(summary), "{text}");

    std::fs::write(repo.join("README"), "two\n").unwrap();
    commit_all(&repo, "second");

    let failed = beast(
        dir.path(),
        &[
            "experiment",
            "commit",
            "--session",
            "exp-session",
            "--repo",
            repo.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--revision",
            &revision,
            "--summary",
            "stored success",
        ],
    );
    let failed_text = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(!failed.status.success(), "{failed_text}");
    assert!(failed_text.contains("base revision moved"), "{failed_text}");
    assert!(!failed_text.contains("stored success"), "{failed_text}");

    let replay_after = beast(dir.path(), &["replay", "exp-session"]);
    assert!(replay_after.status.success(), "{}", String::from_utf8_lossy(&replay_after.stderr));
    let stored = String::from_utf8(replay_after.stdout).unwrap();
    assert!(stored.contains(summary), "{stored}");
    assert!(!stored.contains("stored success"), "{stored}");
    assert_eq!(stored.matches("experiment_result").count(), 1, "{stored}");
}

#[test]
fn experiment_run_records_true_and_replay_contains_it() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let repo = dir.path().join("repo");
    init_repo(&repo);

    let ran = beast(
        dir.path(),
        &[
            "experiment",
            "run",
            "--session",
            "exp-session",
            "--repo",
            repo.to_str().unwrap(),
            "--name",
            "exp",
            "--program",
            "true",
            "--arg",
            "ignored",
            "--arg",
            "also-ignored",
        ],
    );
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));

    let replay = beast(dir.path(), &["replay", "exp-session"]);
    assert!(replay.status.success(), "{}", String::from_utf8_lossy(&replay.stderr));
    let text = String::from_utf8(replay.stdout).unwrap();
    assert!(text.contains("true"), "{text}");
}

#[test]
fn experiment_run_refuses_sh_without_a_worktree() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let repo = dir.path().join("not-a-repo");
    std::fs::create_dir(&repo).unwrap();
    let failed = beast(
        dir.path(),
        &[
            "experiment",
            "run",
            "--session",
            "exp-session",
            "--repo",
            repo.to_str().unwrap(),
            "--name",
            "exp",
            "--program",
            "sh",
        ],
    );
    let failed_text = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(!failed.status.success(), "{failed_text}");
    assert!(failed_text.contains("refused"), "{failed_text}");
    assert!(!repo.join(".beast").exists(), "{failed_text}");
}

#[test]
fn graph_importers_prints_a_rs() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.rs"), "use crate::b;\n").unwrap();

    let listed = beast(dir.path(), &["graph", "--importers", "b"]);
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    let text = String::from_utf8(listed.stdout).unwrap();
    assert!(text.contains("a.rs"), "{text}");

    let plain = beast(dir.path(), &["graph"]);
    assert!(plain.status.success(), "{}", String::from_utf8_lossy(&plain.stderr));
    let plain_text = String::from_utf8(plain.stdout).unwrap();
    assert!(plain_text.contains("symbols are parsed; imports are inferred"), "{plain_text}");
}

#[test]
fn search_prints_a_matching_comment_and_rejects_an_empty_query() {
    let dir = tempfile::tempdir().unwrap();
    let relative = "src/note.rs";
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join(relative),
        "// unique-cli-needle-92b0\nfn file_body_should_stay_hidden_92b0() {}\n",
    )
    .unwrap();

    let found = beast(dir.path(), &["search", "unique-cli-needle-92b0"]);
    assert!(found.status.success(), "{}", String::from_utf8_lossy(&found.stderr));
    let stdout = String::from_utf8(found.stdout).unwrap();
    assert!(
        stdout.lines().any(|line| line == "src/note.rs:1:// unique-cli-needle-92b0"),
        "{stdout}"
    );

    let empty = beast(dir.path(), &["search", ""]);
    assert!(!empty.status.success(), "empty query should fail");
    let empty_out = String::from_utf8_lossy(&empty.stdout);
    let empty_err = String::from_utf8_lossy(&empty.stderr);
    assert!(empty_err.contains("query"), "{empty_err}");
    assert!(!empty_out.contains("unique-cli-needle-92b0"), "{empty_out}");
    assert!(!empty_err.contains("unique-cli-needle-92b0"), "{empty_err}");
    assert!(!empty_out.contains("file_body_should_stay_hidden_92b0"), "{empty_out}");
    assert!(!empty_err.contains("file_body_should_stay_hidden_92b0"), "{empty_err}");

    let missing = beast(dir.path(), &["search"]);
    assert!(!missing.status.success(), "{}", String::from_utf8_lossy(&missing.stderr));
    let missing_text = format!(
        "{}{}",
        String::from_utf8_lossy(&missing.stdout),
        String::from_utf8_lossy(&missing.stderr)
    );
    assert!(!missing_text.contains("unique-cli-needle-92b0"), "{missing_text}");
    assert!(!missing_text.contains("file_body_should_stay_hidden_92b0"), "{missing_text}");

    let miss = beast(dir.path(), &["search", "no-such-cli-needle-92b0"]);
    assert!(miss.status.success(), "{}", String::from_utf8_lossy(&miss.stderr));
    let miss_out = String::from_utf8(miss.stdout).unwrap();
    assert!(miss_out.contains("(none)"), "{miss_out}");
    assert!(!miss_out.contains("unique-cli-needle-92b0"), "{miss_out}");
}

#[cfg(unix)]
#[test]
fn search_does_not_print_a_symlink_outside_the_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = "outside-cli-only-92b0";
    std::fs::write(outside.path().join("secret.rs"), format!("// {secret}\n")).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
    std::fs::write(dir.path().join("inside.rs"), "// unique-cli-needle-92b0\n").unwrap();

    let leaked = beast(dir.path(), &["search", secret]);
    assert!(leaked.status.success(), "{}", String::from_utf8_lossy(&leaked.stderr));
    let leaked_text = format!(
        "{}{}",
        String::from_utf8_lossy(&leaked.stdout),
        String::from_utf8_lossy(&leaked.stderr)
    );
    assert!(!leaked_text.contains(secret), "{leaked_text}");
    assert!(String::from_utf8_lossy(&leaked.stdout).contains("(none)"), "{leaked_text}");

    let found = beast(dir.path(), &["search", "unique-cli-needle-92b0"]);
    assert!(found.status.success(), "{}", String::from_utf8_lossy(&found.stderr));
    let stdout = String::from_utf8(found.stdout).unwrap();
    assert!(stdout.contains("inside.rs"), "{stdout}");
    assert!(stdout.contains("unique-cli-needle-92b0"), "{stdout}");
    assert!(!stdout.contains(secret), "{stdout}");
}

#[test]
fn callers_prints_helper_and_none_for_a_definition_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.rs"), "fn documented() {\n    helper();\n}\n").unwrap();

    let helper = beast(dir.path(), &["callers", "helper"]);
    assert!(helper.status.success(), "{}", String::from_utf8_lossy(&helper.stderr));
    let helper_out = String::from_utf8(helper.stdout).unwrap();
    assert!(helper_out.contains("helper"), "{helper_out}");

    let documented = beast(dir.path(), &["callers", "documented"]);
    assert!(documented.status.success(), "{}", String::from_utf8_lossy(&documented.stderr));
    let documented_out = String::from_utf8(documented.stdout).unwrap();
    assert!(documented_out.contains("(none)"), "{documented_out}");

    let empty = beast(dir.path(), &["callers", ""]);
    assert!(!empty.status.success(), "empty name should fail");
    let empty_err = String::from_utf8_lossy(&empty.stderr);
    assert!(empty_err.contains("name"), "{empty_err}");
}

#[test]
fn callers_labels_path_and_method_calls_and_reads_std_macro_arguments() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        "fn uses() {\n    add(1, 2);\n    math::add(1, 2);\n    counter.add(1);\n    assert_eq!(add(1, 2), 3);\n    my_macro!(add(1, 2));\n}\n",
    )
    .unwrap();

    let out = beast(dir.path(), &["callers", "add"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        vec![
            "lib.rs:2 add",
            "lib.rs:5 add",
            "lib.rs:3 add (path math::add)",
            "lib.rs:4 add (method, receiver type unknown)",
        ],
        "{stdout}"
    );
}

/// A workspace whose Python and TypeScript files reach their modules through
/// `from pkg import mod`, `import ... as`, default imports, namespace imports
/// and `require`.
fn write_import_binding_workspace(root: &std::path::Path) {
    let files: [(&str, &str); 12] = [
        ("pkg/__init__.py", ""),
        ("pkg/mod.py", "def func():\n    return 1\n"),
        ("pkg/other.py", "def func():\n    return 2\n"),
        (
            "app.py",
            "from pkg import mod\nfrom pkg import other as o\nimport pkg.other as p\n\ndef run():\n    mod.func()\n    o.func()\n    p.func()\n",
        ),
        (
            "test_mod.py",
            "from pkg import mod\n\ndef test_mod():\n    assert mod.func() == 1\n",
        ),
        ("web/foo.ts", "export default function foo() {}\nexport function bar() {}\n"),
        ("web/ns.ts", "export function nsfn() {}\n"),
        ("web/cjs.js", "function cjsfn() {}\nmodule.exports = { cjsfn };\n"),
        ("web/add.ts", "export default function add() {}\n"),
        (
            "web/app.ts",
            "import foo from \"./foo\";\nimport * as ns from \"./ns\";\nimport plus from \"./add\";\nconst cjs = require(\"./cjs\");\n\nfoo.bar();\nns.nsfn();\ncjs.cjsfn();\nplus();\n",
        ),
        ("web/app.test.ts", "import foo from \"./foo\";\n\ntest(\"bar\", () => {\n  foo.bar();\n});\n"),
        ("web/other.ts", "export function bar() {}\n"),
    ];
    for (path, text) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
}

fn stdout_lines(out: &std::process::Output) -> Vec<String> {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // The index lists files in directory order, which differs between file
    // systems, so the lines are compared sorted.
    let mut lines: Vec<String> =
        String::from_utf8(out.stdout.clone()).unwrap().lines().map(str::to_string).collect();
    lines.sort();
    lines
}

#[test]
fn callers_follows_python_from_imports_and_typescript_default_namespace_and_require_bindings() {
    let dir = tempfile::tempdir().unwrap();
    write_import_binding_workspace(dir.path());

    // `mod` and `o` are modules by `from pkg import ...`, `p` by `import ... as`.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "func"])),
        vec![
            "app.py:6 func (path mod.func, resolved to pkg/mod.py)",
            "app.py:7 func (path o.func, resolved to pkg/other.py)",
            "app.py:8 func (path p.func, resolved to pkg/other.py)",
            "test_mod.py:4 func (path mod.func, resolved to pkg/mod.py)",
        ]
    );
    // A default import's member, through a path call, and the bare default
    // import. `web/other.ts` also defines `bar`; no call reaches it.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "bar"])),
        vec![
            "web/app.test.ts:4 bar (path foo.bar, resolved to web/foo.ts)",
            "web/app.ts:6 bar (path foo.bar, resolved to web/foo.ts)",
        ]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "nsfn"])),
        vec!["web/app.ts:7 nsfn (path ns.nsfn, resolved to web/ns.ts)"]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "cjsfn"])),
        vec!["web/app.ts:8 cjsfn (path cjs.cjsfn, resolved to web/cjs.js)"]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "add"])),
        vec!["web/app.ts:9 add (default import plus from web/add.ts)"]
    );
}

#[test]
fn graph_impact_follows_python_from_imports_and_typescript_bindings_and_require() {
    let dir = tempfile::tempdir().unwrap();
    write_import_binding_workspace(dir.path());
    std::fs::create_dir_all(dir.path().join("pkg/sub")).unwrap();
    std::fs::write(dir.path().join("pkg/sub/__init__.py"), "def inner():\n    pass\n").unwrap();
    std::fs::write(dir.path().join("uses_sub.py"), "from pkg import sub\n\nsub.inner()\n").unwrap();
    std::fs::write(dir.path().join("web/index.ts"), "export default function main() {}\n").unwrap();
    std::fs::write(dir.path().join("web/uses_index.ts"), "import m from \"./index\";\nm();\n")
        .unwrap();

    let impact = |file: &str| {
        let mut files: Vec<String> =
            json_of(&beast(dir.path(), &["graph", "--impact", file, "--json"]))
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect();
        files.sort();
        files
    };
    assert_eq!(impact("pkg/mod.py"), vec!["app.py", "test_mod.py"]);
    assert_eq!(impact("pkg/other.py"), vec!["app.py"]);
    // The stem of a package's file is `__init__`; only the binding finds it.
    assert_eq!(impact("pkg/sub/__init__.py"), vec!["uses_sub.py"]);
    assert_eq!(impact("web/cjs.js"), vec!["web/app.ts"]);
    assert_eq!(impact("web/ns.ts"), vec!["web/app.ts"]);
    assert_eq!(impact("web/foo.ts"), vec!["web/app.test.ts", "web/app.ts"]);
    assert_eq!(impact("web/index.ts"), vec!["web/uses_index.ts"]);
}

#[test]
fn tests_for_follows_import_bindings_to_the_file_a_call_reaches() {
    let dir = tempfile::tempdir().unwrap();
    write_import_binding_workspace(dir.path());

    // `test_mod.py` reaches `pkg/mod.py` through `from pkg import mod`.
    let python = stdout_lines(&beast(dir.path(), &["tests-for", "pkg/mod.py"]));
    assert!(
        python.iter().any(|line| line.starts_with(
            "test_mod.py:3 test_mod  [direct] calls func (path mod.func) defined in pkg/mod.py"
        )),
        "{python:?}"
    );
    // A change to `pkg/other.py`, which also defines `func`, does not select it.
    let other = stdout_lines(&beast(dir.path(), &["tests-for", "pkg/other.py"]));
    assert!(other.iter().all(|line| !line.contains("test_mod")), "{other:?}");

    // `web/app.test.ts` calls `foo.bar()` for a default import of `./foo`.
    let web = stdout_lines(&beast(dir.path(), &["tests-for", "web/foo.ts"]));
    assert!(
        web.iter().any(|line| line.starts_with(
            "web/app.test.ts  [direct] calls bar (path foo.bar) defined in web/foo.ts"
        )),
        "{web:?}"
    );
    // `web/other.ts` also defines `bar`, but `foo` is `web/foo.ts`.
    let unrelated = stdout_lines(&beast(dir.path(), &["tests-for", "web/other.ts"]));
    assert!(unrelated.iter().all(|line| !line.contains("app.test.ts")), "{unrelated:?}");
}

/// A Go module with a package imported by path, an alias, and a decoy package
/// whose directory name is a substring of the first.
fn write_go_workspace(root: &std::path::Path) {
    let files: [(&str, &str); 7] = [
        ("go.mod", "module example.com/app // comment\n\ngo 1.22\n"),
        ("calc/add.go", "package calc\n\nfunc Add(a, b int) int { return a + b }\n"),
        ("calc/sub.go", "package calc\n\nfunc Sub(a, b int) int { return a - b }\n"),
        ("calcium/add.go", "package calcium\n\nfunc Add(a, b int) int { return a + b }\n"),
        (
            "cmd/main.go",
            "package main\n\nimport (\n\t\"fmt\"\n\tmath \"example.com/app/calc\"\n)\n\nfunc main() { fmt.Println(math.Add(1, 2)) }\n",
        ),
        (
            "cmd/main_test.go",
            "package main\n\nimport \"testing\"\nimport \"example.com/app/calc\"\n\nfunc TestSub(t *testing.T) { _ = calc.Sub(3, 1) }\n",
        ),
        ("cmd/other.go", "package main\n\nimport \"example.com/app/calcium\"\n\nfunc other() { _ = calcium.Add(1, 2) }\n"),
    ];
    for (path, text) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
}

#[test]
fn go_imports_resolve_through_go_mod_for_callers_impact_and_tests_for() {
    let dir = tempfile::tempdir().unwrap();
    write_go_workspace(dir.path());

    // `math.Add` reaches `calc/add.go` through the alias, not `calcium/add.go`.
    let callers = stdout_lines(&beast(dir.path(), &["callers", "Add"]));
    assert!(
        callers
            .iter()
            .any(|line| line
                .starts_with("cmd/main.go:8 Add (path math.Add, resolved to calc/add.go")),
        "{callers:?}"
    );
    assert!(
        callers.iter().any(|line| line
            .starts_with("cmd/other.go:5 Add (path calcium.Add, resolved to calcium/add.go")),
        "{callers:?}"
    );

    let impact = |file: &str| {
        let mut files: Vec<String> =
            json_of(&beast(dir.path(), &["graph", "--impact", file, "--json"]))
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect();
        files.sort();
        files
    };
    // Every file of the imported package is reached, a longer directory name is not.
    assert_eq!(impact("calc/add.go"), vec!["cmd/main.go", "cmd/main_test.go"]);
    assert_eq!(impact("calc/sub.go"), vec!["cmd/main.go", "cmd/main_test.go"]);
    assert_eq!(impact("calcium/add.go"), vec!["cmd/other.go"]);

    // A change to `calc/sub.go` selects the test that calls `calc.Sub`.
    let tests = stdout_lines(&beast(dir.path(), &["tests-for", "calc/sub.go"]));
    assert!(
        tests.iter().any(|line| line.starts_with(
            "cmd/main_test.go:6 TestSub  [direct] calls Sub (path calc.Sub) defined in calc/sub.go"
        )),
        "{tests:?}"
    );
}

/// Write `files` under `root` and return a function that lists, sorted, the
/// files `beast graph --impact <file>` reports.
fn impact_of(root: &std::path::Path, files: &[(&str, &str)]) -> impl Fn(&str) -> Vec<String> {
    for (path, text) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
    let root = root.to_path_buf();
    move |file: &str| {
        let mut found: Vec<String> = json_of(&beast(&root, &["graph", "--impact", file, "--json"]))
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect();
        found.sort();
        found
    }
}

#[test]
fn go_replace_go_work_and_build_tags_decide_which_files_an_import_reaches() {
    let dir = tempfile::tempdir().unwrap();
    let import = |paths: &[&str]| {
        let imports: String = paths.iter().map(|path| format!("\t\"{path}\"\n")).collect();
        format!("package main\n\nimport (\n{imports})\n")
    };
    let util = "package util\n\nfunc F() {}\n";
    let impact = impact_of(
        dir.path(),
        &[
            (
                "go.work",
                "go 1.22\nuse (\n\t./app\n\t./lib\n)\nreplace example.com/ext => ./third/ext\n",
            ),
            ("app/go.mod", "module example.com/app\n"),
            (
                "app/main.go",
                &import(&[
                    "example.com/lib/util",
                    "example.com/other/util",
                    "example.com/ext/util",
                ]),
            ),
            ("lib/go.mod", "module example.com/lib\n"),
            ("lib/util/util.go", util),
            ("lib/util/gen.go", "//go:build ignore\n\npackage util\n\nfunc Gen() {}\n"),
            ("other/go.mod", "module example.com/other\n"),
            ("other/util/util.go", util),
            ("third/ext/util/util.go", util),
            ("svc/go.mod", "module example.com/svc\n\nreplace example.com/dep => ../dep\n"),
            ("svc/main.go", &import(&["example.com/dep/util"])),
            ("dep/util/util.go", util),
        ],
    );
    // The workspace module, a `go.work` replace, and a `go.mod` replace each resolve.
    assert_eq!(impact("lib/util/util.go"), vec!["app/main.go"]);
    assert_eq!(impact("third/ext/util/util.go"), vec!["app/main.go"]);
    assert_eq!(impact("dep/util/util.go"), vec!["svc/main.go"]);
    // A module the workspace does not `use` does not resolve from inside it.
    assert_eq!(impact("other/util/util.go"), Vec::<String>::new());
    // A file the build tags leave out is not part of the package, and a note says so.
    assert_eq!(impact("lib/util/gen.go"), Vec::<String>::new());
    let notes = stderr_of(&beast(dir.path(), &["graph", "--impact", "lib/util/gen.go", "--json"]));
    assert!(notes.contains("lib/util/gen.go: left out of its Go package"), "{notes}");
}

#[test]
fn go_tags_from_the_index_config_bring_a_constrained_file_into_its_package() {
    let dir = tempfile::tempdir().unwrap();
    let impact = impact_of(
        dir.path(),
        &[
            ("go.mod", "module example.com/app\n"),
            ("util/util.go", "package util\n\nfunc F() {}\n"),
            (
                "util/slow.go",
                "//go:build integration && !short\n\npackage util\n\nfunc Slow() {}\n",
            ),
            ("util/old.go", "// +build e2e\n\npackage util\n"),
            (
                "main.go",
                "package main\n\nimport \"example.com/app/util\"\n\nfunc main() { util.Slow() }\n",
            ),
        ],
    );
    assert!(beast(dir.path(), &["init"]).status.success());
    // No tags: the constrained files are out of the package, with a note each.
    assert_eq!(impact("util/slow.go"), Vec::<String>::new());
    let notes = stderr_of(&beast(dir.path(), &["graph", "--impact", "util/slow.go", "--json"]));
    assert!(notes.contains("util/slow.go: left out of its Go package"), "{notes}");
    assert!(notes.contains("is off with no build tags set"), "{notes}");
    let before = stdout_lines(&beast(dir.path(), &["callers", "Slow"]));
    assert!(before.iter().all(|line| !line.contains("util/slow.go")), "{before:?}");

    // `[index] go_tags` turns them on: the importer now depends on the files.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("[index]\ngo_tags = []"), "{text}");
    std::fs::write(&config, text.replace("go_tags = []", "go_tags = [\"integration\", \"e2e\"]"))
        .unwrap();
    assert_eq!(impact("util/slow.go"), vec!["main.go"]);
    assert_eq!(impact("util/old.go"), vec!["main.go"]);
    let callers = stdout_lines(&beast(dir.path(), &["callers", "Slow"]));
    assert!(
        callers.iter().any(
            |line| line.starts_with("main.go:5 Slow (path util.Slow, resolved to util/slow.go")
        ),
        "{callers:?}"
    );
    let notes = stderr_of(&beast(dir.path(), &["graph", "--impact", "util/slow.go", "--json"]));
    assert!(!notes.contains("util/slow.go: left out"), "{notes}");

    // A name that is not a build tag is refused, not read as a tag that never matches.
    std::fs::write(&config, text.replace("go_tags = []", "go_tags = [\"a;b\"]")).unwrap();
    let refused = beast(dir.path(), &["callers", "Slow"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("go_tags"), "{refused:?}");
}

#[test]
fn a_go_work_vendor_directory_and_dynamic_imports_decide_what_impact_and_callers_reach() {
    let dir = tempfile::tempdir().unwrap();
    let impact = impact_of(
        dir.path(),
        &[
            ("go.work", "go 1.22\nuse (\n\t./app\n\t./lib\n)\n"),
            ("app/go.mod", "module example.com/app\n\ngo 1.22\n"),
            (
                "app/main.go",
                "package main\n\nimport (\n\t\"example.com/lib/util\"\n\t\"example.com/ext/pkg\"\n\t\"example.com/ext/unlisted\"\n)\n",
            ),
            ("lib/go.mod", "module example.com/lib\n"),
            ("lib/util/util.go", "package util\n\nfunc F() {}\n"),
            (
                "vendor/modules.txt",
                "## workspace\n# example.com/ext v1.0.0\n## explicit; go 1.21\nexample.com/ext/pkg\n",
            ),
            ("vendor/example.com/ext/pkg/pkg.go", "package pkg\n"),
            ("vendor/example.com/ext/unlisted/u.go", "package unlisted\n"),
            ("web/util.ts", "export function f() {}\n"),
            ("web/other.ts", "export function f() {}\n"),
            (
                "web/app.ts",
                "export async function run() {\n  const m = await import(\"./util\");\n  m.f();\n}\n",
            ),
            ("web/lazy.ts", "export const load = () => import(\"./util\");\n"),
        ],
    );
    // A workspace module resolves in place, a listed vendored package resolves into
    // vendor/, and a package modules.txt does not list reaches nothing.
    assert_eq!(impact("lib/util/util.go"), vec!["app/main.go"]);
    assert_eq!(impact("vendor/example.com/ext/pkg/pkg.go"), vec!["app/main.go"]);
    assert_eq!(impact("vendor/example.com/ext/unlisted/u.go"), Vec::<String>::new());
    // A dynamic import of a string literal is a module edge, and the awaited
    // namespace binds `m`, so `m.f()` reaches `web/util.ts` and not `web/other.ts`.
    assert_eq!(impact("web/util.ts"), vec!["web/app.ts", "web/lazy.ts"]);
    assert_eq!(impact("web/other.ts"), Vec::<String>::new());
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "f"])),
        vec!["web/app.ts:3 f (path m.f, resolved to web/util.ts)"]
    );
}

#[test]
fn graph_impact_ignores_a_python_import_that_only_contains_the_stem_in_its_text() {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in [
        ("pkg/__init__.py", ""),
        ("pkg/mod.py", "def f():\n    pass\n"),
        ("pkg/modern.py", "def g():\n    pass\n"),
        ("user.py", "from pkg import modern\n\nmodern.g()\n"),
        ("web/lib.ts", "export function a() {}\n"),
        ("web/lib2.ts", "export function b() {}\n"),
        ("web/app.ts", "import { b } from \"./lib2\";\nb();\n"),
    ] {
        let full = dir.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
    let impact = |file: &str| {
        json_of(&beast(dir.path(), &["graph", "--impact", file, "--json"]))
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    // The text of `from pkg import modern` contains `mod`; the resolved import
    // names `pkg/modern.py` only. Likewise `"./lib2"` contains `lib`.
    assert_eq!(impact("pkg/mod.py"), Vec::<String>::new());
    assert_eq!(impact("pkg/modern.py"), vec!["user.py"]);
    assert_eq!(impact("web/lib.ts"), Vec::<String>::new());
    assert_eq!(impact("web/lib2.ts"), vec!["web/app.ts"]);
}

#[test]
fn rust_cfg_gated_use_and_mod_are_skipped_only_when_a_default_feature_decides_it() {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in [
        ("Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[features]\ndefault = [\"fast\"]\nfast = []\nslow = []\n"),
        (
            "src/lib.rs",
            "#[cfg(feature = \"fast\")]\nmod on;\n#[cfg(feature = \"slow\")]\nmod off;\n#[cfg(unix)]\nmod platform;\n",
        ),
        ("src/on.rs", "pub fn f() {}\n"),
        ("src/off.rs", "pub fn f() {}\n"),
        ("src/platform.rs", "pub fn p() {}\n"),
        (
            "src/user.rs",
            "#[cfg(feature = \"slow\")]\nuse crate::off::f;\n#[cfg(feature = \"fast\")]\nuse crate::on::f as g;\n\npub fn run() { g(); }\n",
        ),
    ] {
        let full = dir.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
    let out = beast(dir.path(), &["graph", "--impact", "src/off.rs", "--json"]);
    assert_eq!(json_of(&out), serde_json::json!([]));
    let notes = stderr_of(&out);
    assert!(
        notes.contains("src/user.rs:2: skipped use under #[cfg(feature = \"slow\")]"),
        "{notes}"
    );
    assert!(
        notes.contains("src/lib.rs:4: skipped mod under #[cfg(feature = \"slow\")]"),
        "{notes}"
    );
    assert!(notes.contains("src/lib.rs:6: kept mod under #[cfg(unix)]"), "{notes}");
    // The enabled variant is still followed.
    let on = beast(dir.path(), &["graph", "--impact", "src/on.rs", "--json"]);
    assert_eq!(json_of(&on), serde_json::json!(["src/user.rs"]));
}

#[test]
fn rust_cfg_follows_a_dependents_features_and_an_enclosing_inline_mod() {
    let dir = tempfile::tempdir().unwrap();
    let impact = impact_of(
        dir.path(),
        &[
            ("Cargo.toml", "[workspace]\nmembers = [\"core\", \"app\"]\n"),
            ("core/Cargo.toml", "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[features]\ndefault = []\nextra = []\nnever = []\n"),
            ("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[features]\nunused = []\n\n[dependencies]\ncore = { path = \"../core\", features = [\"extra\"] }\n"),
            (
                "core/src/lib.rs",
                "#[cfg(feature = \"extra\")]\nmod extra;\n#[cfg(feature = \"never\")]\nmod never;\n#[cfg(feature = \"never\")]\nmod wrapped {\n    use crate::extra::e;\n}\n",
            ),
            ("core/src/extra.rs", "pub fn e() {}\n"),
            ("core/src/never.rs", "pub fn n() {}\n"),
        ],
    );
    // `extra` is not a default feature of `core`, but `app` turns it on.
    assert_eq!(impact("core/src/extra.rs"), vec!["core/src/lib.rs"]);
    assert_eq!(impact("core/src/never.rs"), Vec::<String>::new());
    // The `use` inside the inline `mod` that `never` gates off does not reach `extra.rs`.
    let notes =
        stderr_of(&beast(dir.path(), &["graph", "--impact", "core/src/extra.rs", "--json"]));
    assert!(
        notes.contains("core/src/lib.rs:7: skipped use under #[cfg(feature = \"never\")]"),
        "{notes}"
    );
    assert!(!notes.contains("lib.rs:2: skipped"), "{notes}");
}

/// A workspace with a Python package, a TypeScript directory and a Rust crate
/// that forward names from the files that define them, and a decoy file in
/// each that defines the same names.
fn write_reexport_workspace(root: &std::path::Path) {
    let files: [(&str, &str); 17] = [
        ("pkg/__init__.py", "from .mod import f\nfrom .mod import g as h\nfrom .more import *\n"),
        ("pkg/mod.py", "def f():\n    return 1\n\ndef g():\n    return 2\n"),
        ("pkg/more.py", "def m():\n    return 3\n"),
        ("pkg/decoy.py", "def f():\n    return 4\n\ndef g():\n    return 5\n\ndef m():\n    return 6\n"),
        (
            "test_pkg.py",
            "import pkg\nfrom pkg import f, h, m\n\ndef test_bare():\n    assert f() == 1\n\ndef test_alias():\n    assert h() == 2\n\ndef test_star():\n    assert m() == 3\n\ndef test_attribute():\n    assert pkg.f() == 1\n",
        ),
        ("web/lib/index.ts", "export { x } from \"./ymod\";\nexport * from \"./more\";\n"),
        ("web/lib/ymod.ts", "export function x() {}\n"),
        ("web/lib/more.ts", "export function mo() {}\n"),
        ("web/decoy.ts", "export function x() {}\nexport function mo() {}\n"),
        (
            "web/app.test.ts",
            "import { x, mo } from \"./lib\";\n\ntest(\"both\", () => {\n  x();\n  mo();\n});\n",
        ),
        (
            "rs/src/lib.rs",
            "mod math;\nmod other;\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn uses_other() {\n        assert_eq!(other::add(1, 2), 3);\n    }\n}\n",
        ),
        ("rs/src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
        ("rs/src/other.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
        ("rs/Cargo.toml", "[package]\nname = \"rs\"\nversion = \"0.1.0\"\n"),
        ("README.md", "notes\n"),
        ("pkg/README.md", "notes\n"),
        ("web/README.md", "notes\n"),
    ];
    for (path, text) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
}

#[test]
fn callers_follows_reexports_to_the_defining_file_and_a_rust_module_qualifier() {
    let dir = tempfile::tempdir().unwrap();
    write_reexport_workspace(dir.path());

    // `from pkg import f` and `pkg.f()` reach `pkg/mod.py` through
    // `pkg/__init__.py`, not `pkg/decoy.py`.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "f"])),
        vec![
            "test_pkg.py:14 f (path pkg.f, resolved to pkg/mod.py, re-exported by pkg/__init__.py)",
            "test_pkg.py:5 f (imported from pkg/mod.py, re-exported by pkg/__init__.py)",
        ]
    );
    // The call is `h()`; `pkg/mod.py` defines it as `g`.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "g"])),
        vec!["test_pkg.py:8 g (imported as h from pkg/mod.py)"]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "m"])),
        vec!["test_pkg.py:11 m (imported from pkg/more.py, re-exported by pkg/__init__.py)"]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "x"])),
        vec![
            "web/app.test.ts:4 x (imported from web/lib/ymod.ts, re-exported by web/lib/index.ts)"
        ]
    );
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "mo"])),
        vec![
            "web/app.test.ts:5 mo (imported from web/lib/more.ts, re-exported by web/lib/index.ts)"
        ]
    );
    // `other::add()` in the crate's test names `rs/src/other.rs`.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "add"])),
        vec!["rs/src/lib.rs:10 add (path other::add, resolved to rs/src/other.rs)"]
    );
}

#[test]
fn graph_impact_follows_reexports_to_the_importers_of_the_package_or_directory() {
    let dir = tempfile::tempdir().unwrap();
    write_reexport_workspace(dir.path());
    let impact = |file: &str| {
        let mut files: Vec<String> =
            json_of(&beast(dir.path(), &["graph", "--impact", file, "--json"]))
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect();
        files.sort();
        files
    };
    assert_eq!(impact("pkg/mod.py"), vec!["pkg/__init__.py", "test_pkg.py"]);
    assert_eq!(impact("pkg/more.py"), vec!["pkg/__init__.py", "test_pkg.py"]);
    assert_eq!(impact("pkg/decoy.py"), Vec::<String>::new());
    assert_eq!(impact("web/lib/ymod.ts"), vec!["web/app.test.ts", "web/lib/index.ts"]);
    assert_eq!(impact("web/decoy.ts"), Vec::<String>::new());
}

#[test]
fn callers_and_impact_follow_a_rust_pub_use_chain_in_a_real_project() {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in [
        ("src/lib.rs", "mod util;\nmod facade;\nmod other;\nmod app;\nmod near;\n"),
        ("src/util.rs", "pub fn helper() -> i32 {\n    1\n}\n"),
        ("src/facade.rs", "pub use crate::util::helper as assist;\n"),
        // Same name as the real definition, reached by no `use`.
        ("src/other.rs", "pub fn helper() -> i32 {\n    2\n}\npub fn util_note() {}\n"),
        ("src/app.rs", "use crate::facade::assist;\n\npub fn run() -> i32 {\n    assist()\n}\n"),
        ("src/near.rs", "use crate::other::util_note;\n"),
    ] {
        let full = dir.path().join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }
    // The call is `assist()`; the definition is `helper` in `src/util.rs`.
    assert_eq!(
        stdout_lines(&beast(dir.path(), &["callers", "helper"])),
        vec!["src/app.rs:4 helper (imported as assist from src/util.rs)"]
    );
    let impact = |file: &str| {
        let mut files: Vec<String> =
            json_of(&beast(dir.path(), &["graph", "--impact", file, "--json"]))
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_string())
                .collect();
        files.sort();
        files
    };
    // `app.rs` reaches `util.rs` through `facade.rs`. `near.rs` names `util` in
    // its text (`util_note`) but resolves to `other.rs`, so it is not selected.
    assert_eq!(impact("src/util.rs"), vec!["src/app.rs", "src/facade.rs"]);
    assert_eq!(impact("src/other.rs"), vec!["src/near.rs"]);
}

#[test]
fn tests_for_selects_by_the_defining_file_through_reexports_and_a_rust_module_qualifier() {
    let dir = tempfile::tempdir().unwrap();
    write_reexport_workspace(dir.path());
    let selected_tests = |file: &str| -> Vec<String> {
        stdout_lines(&beast(dir.path(), &["tests-for", file]))
            .into_iter()
            .filter(|line| line.contains("[direct]"))
            .collect()
    };

    let module = selected_tests("pkg/mod.py");
    assert_eq!(module.len(), 3, "{module:?}");
    assert!(
        module.iter().any(|line| line.contains("test_attribute")
            && line.contains(
                "calls f (path pkg.f) defined in pkg/mod.py (re-exported by pkg/__init__.py)"
            )),
        "{module:?}"
    );
    assert!(module.iter().all(|line| !line.contains("test_star")), "{module:?}");
    let star = selected_tests("pkg/more.py");
    assert_eq!(star.len(), 1, "{star:?}");
    assert!(star[0].contains("test_star"), "{star:?}");
    // The decoy defines `f`, `g` and `m`, but no test reaches it.
    assert!(selected_tests("pkg/decoy.py").is_empty());

    let web = selected_tests("web/lib/ymod.ts");
    assert_eq!(web.len(), 1, "{web:?}");
    assert!(web[0].contains("calls x defined in web/lib/ymod.ts (re-exported by web/lib/index.ts)"));
    assert!(selected_tests("web/decoy.ts").is_empty());

    // `other::add()` is `rs/src/other.rs`; a change to `rs/src/math.rs`, which
    // also defines `add`, does not select the test.
    let other = selected_tests("rs/src/other.rs");
    assert_eq!(other.len(), 1, "{other:?}");
    assert!(other[0].contains("uses_other"), "{other:?}");
    assert!(
        other[0].contains("calls add (path other::add) defined in rs/src/other.rs"),
        "{other:?}"
    );
    assert!(selected_tests("rs/src/math.rs").is_empty());
}

#[test]
fn code_search_ranks_by_word_match_shows_score_parts_and_rejects_bad_input() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    init_repo(&repo);
    std::fs::create_dir_all(repo.join("src/provider")).unwrap();
    std::fs::create_dir_all(repo.join("src/ui")).unwrap();
    std::fs::write(
        repo.join("src/provider/retry.rs"),
        "/// Retry a failed request with exponential backoff.\npub fn retry_with_backoff() {}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/provider/client.rs"),
        "pub fn send_request() {\n    retry_with_backoff();\n}\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/provider/notes.rs"), "pub fn unrelated_helper() {}\n").unwrap();
    std::fs::write(repo.join("src/ui/render.rs"), "pub fn draw_screen() {}\n").unwrap();
    commit_all(&repo, "sources");
    // Only the path-only match has an uncommitted change.
    std::fs::write(repo.join("src/provider/notes.rs"), "pub fn unrelated_helper() {}\n// edited\n")
        .unwrap();

    let out = beast(&repo, &["code-search", "retry failed provider requests with backoff"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let hits: Vec<&str> = stdout.lines().skip(1).collect();
    assert!(stdout.lines().next().unwrap().contains("not semantic"), "{stdout}");
    // Best first; the unrelated file's definition matched only on its path.
    assert!(
        hits[0].starts_with("src/provider/retry.rs:2 retry_with_backoff (fn) score "),
        "{stdout}"
    );
    assert!(hits[1].starts_with("src/provider/client.rs:1 send_request (fn)"), "{stdout}");
    assert!(hits[2].starts_with("src/provider/notes.rs:1 unrelated_helper (fn)"), "{stdout}");
    assert_eq!(hits.len(), 3, "draw_screen shares no word: {stdout}");
    // The score parts: the comment matched, the call site counted, the dirty file marked.
    assert!(hits[0].contains("doc ") && !hits[0].contains("doc 0.00"), "{stdout}");
    assert!(hits[0].contains("(1 call site(s) by name)"), "{stdout}");
    assert!(hits[0].contains("dirty 0.00"), "{stdout}");
    assert!(hits[2].contains("name 0.00") && hits[2].contains("dirty 0.50"), "{stdout}");
    assert!(hits[2].ends_with("matched provider[path]"), "{stdout}");

    let one = beast(&repo, &["code-search", "--limit", "1", "retry backoff"]);
    assert!(one.status.success(), "{}", String::from_utf8_lossy(&one.stderr));
    assert_eq!(String::from_utf8(one.stdout).unwrap().lines().count(), 2);

    let none = beast(&repo, &["code-search", "zebra"]);
    assert!(none.status.success(), "{}", String::from_utf8_lossy(&none.stderr));
    assert!(String::from_utf8(none.stdout).unwrap().contains("(none)"));

    let blank = beast(&repo, &["code-search", "the of"]);
    assert!(!blank.status.success(), "a task with no searchable word should fail");
    assert!(String::from_utf8_lossy(&blank.stderr).contains("searchable word"));
    let zero = beast(&repo, &["code-search", "--limit", "0", "retry"]);
    assert!(!zero.status.success());
}

#[test]
fn tests_for_selects_from_git_changes_and_named_files_and_says_when_none() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    init_repo(&repo);
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/math.rs"), "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n")
        .unwrap();
    std::fs::write(
        repo.join("src/checks.rs"),
        "#[test]\nfn uses_add() {\n    let sum = add(1, 2);\n    assert_eq!(sum, 3);\n}\n\n#[test]\nfn uses_a_method_named_add() {\n    counter.add(1);\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/other.rs"),
        "#[test]\nfn untouched() {\n    let one = 1;\n    assert_eq!(one, 1);\n}\n",
    )
    .unwrap();
    commit_all(&repo, "code");

    let clean = beast(&repo, &["tests-for"]);
    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));
    let clean_out = String::from_utf8(clean.stdout).unwrap();
    assert!(clean_out.contains("no changed files"), "{clean_out}");
    assert!(clean_out.contains("no affected tests found"), "{clean_out}");
    assert!(clean_out.contains("not a substitute for the full suite"), "{clean_out}");

    std::fs::write(repo.join("src/math.rs"), "pub fn add(a: i32, b: i32) -> i32 {\n    b + a\n}\n")
        .unwrap();
    let dirty = beast(&repo, &["tests-for"]);
    assert!(dirty.status.success(), "{}", String::from_utf8_lossy(&dirty.stderr));
    let dirty_out = String::from_utf8(dirty.stdout).unwrap();
    assert!(
        dirty_out.contains("src/checks.rs:2 uses_add  [direct] calls add defined in src/math.rs"),
        "{dirty_out}"
    );
    assert!(
        dirty_out.contains("src/checks.rs:8 uses_a_method_named_add  [inferred] calls .add (method, receiver type unknown) matching add defined in src/math.rs (inferred)"),
        "{dirty_out}"
    );
    let direct_at = dirty_out.find("uses_add ").unwrap();
    let method_at = dirty_out.find("uses_a_method_named_add").unwrap();
    assert!(direct_at < method_at, "a method-call match ranks after a direct one: {dirty_out}");
    assert!(!dirty_out.contains("untouched"), "{dirty_out}");

    let named = json_of(&beast(&repo, &["tests-for", "src/other.rs", "--json"]));
    assert_eq!(named["changed"], serde_json::json!(["src/other.rs"]));
    assert_eq!(named["tests"][0]["function"], "untouched");
    assert_eq!(named["tests"][0]["rule"], "in_changed_file");
    assert_eq!(named["tests"].as_array().unwrap().len(), 1);

    let unrelated = beast(&repo, &["tests-for", "README"]);
    assert!(unrelated.status.success());
    let unrelated_out = String::from_utf8(unrelated.stdout).unwrap();
    assert!(unrelated_out.contains("no affected tests found"), "{unrelated_out}");

    let outside = beast(&repo, &["tests-for", "../elsewhere.rs"]);
    assert!(!outside.status.success(), "a path outside the workspace must be refused");

    let plain = dir.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    let no_git = beast(&plain, &["tests-for"]);
    assert!(!no_git.status.success(), "no git and no files must fail");
    assert!(String::from_utf8_lossy(&no_git.stderr).contains("pass the files"));
}

#[test]
fn reduce_keeps_only_the_line_containing_the_needle() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let kept = "only FAIL-92b0 stays";
    let dropped_left = "noise-left-92b0";
    let dropped_right = "noise-right-92b0";
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["reduce", "--needle", "FAIL-92b0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{dropped_left}").unwrap();
    writeln!(stdin, "{kept}").unwrap();
    writeln!(stdin, "{dropped_right}").unwrap();
    drop(stdin);

    let output = stop_at_eof(child);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout, format!("{kept}\n"));
    assert!(!stdout.contains(dropped_left), "{stdout}");
    assert!(!stdout.contains(dropped_right), "{stdout}");
}

#[test]
fn gaps_prints_test_empty_and_none_when_the_test_asserts() {
    let dir = tempfile::tempdir().unwrap();
    let empty_path = dir.path().join("empty.rs");
    std::fs::write(&empty_path, "fn test_empty() {}").unwrap();
    std::fs::write(dir.path().join("ok.rs"), "fn test_ok() { assert_eq!(1, 1); }").unwrap();

    let empty = beast(dir.path(), &["gaps", "empty.rs"]);
    assert!(empty.status.success(), "{}", String::from_utf8_lossy(&empty.stderr));
    assert_eq!(String::from_utf8(empty.stdout).unwrap(), "test_empty\n");

    assert!(empty.stderr.is_empty(), "a file with no assertion gets no note");

    let ok = beast(dir.path(), &["gaps", "ok.rs"]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(
        String::from_utf8_lossy(&ok.stderr),
        "note: 1 assertion(s) found in the file; counting them is not a verdict\n"
    );
    assert_eq!(String::from_utf8(ok.stdout).unwrap(), "(none)\n");

    let inside = beast(dir.path(), &["gaps", empty_path.to_str().unwrap()]);
    assert!(inside.status.success(), "{}", String::from_utf8_lossy(&inside.stderr));
    assert_eq!(String::from_utf8(inside.stdout).unwrap(), "test_empty\n");
}

#[test]
fn gaps_rejects_parent_and_absolute_paths_outside_the_workspace_without_reading() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("empty.rs"), "fn test_empty() {}").unwrap();

    let outside = tempfile::tempdir().unwrap();
    let secret = "fn test_secret_gap_92b0() {}";
    let outside_file = outside.path().join("secret.rs");
    std::fs::write(&outside_file, secret).unwrap();

    let parent = beast(dir.path(), &["gaps", "sub/../empty.rs"]);
    assert!(!parent.status.success(), "parent path should fail");
    let parent_text = format!(
        "{}{}",
        String::from_utf8_lossy(&parent.stdout),
        String::from_utf8_lossy(&parent.stderr)
    );
    assert!(parent_text.contains("workspace"), "{parent_text}");
    assert!(!parent_text.contains("test_empty"), "{parent_text}");
    assert!(parent.stdout.is_empty(), "{parent_text}");

    let dotted = dir.path().join("sub").join("..").join("empty.rs");
    let absolute_parent = beast(dir.path(), &["gaps", dotted.to_str().unwrap()]);
    assert!(!absolute_parent.status.success(), "absolute parent path should fail");
    let dotted_text = format!(
        "{}{}",
        String::from_utf8_lossy(&absolute_parent.stdout),
        String::from_utf8_lossy(&absolute_parent.stderr)
    );
    assert!(dotted_text.contains("workspace"), "{dotted_text}");
    assert!(!dotted_text.contains("test_empty"), "{dotted_text}");
    assert!(absolute_parent.stdout.is_empty(), "{dotted_text}");

    let escaped = beast(dir.path(), &["gaps", outside_file.to_str().unwrap()]);
    assert!(!escaped.status.success(), "absolute path outside the workspace should fail");
    let escaped_text = format!(
        "{}{}",
        String::from_utf8_lossy(&escaped.stdout),
        String::from_utf8_lossy(&escaped.stderr)
    );
    assert!(escaped_text.contains("workspace"), "{escaped_text}");
    assert!(!escaped_text.contains("test_secret_gap_92b0"), "{escaped_text}");
    assert!(escaped.stdout.is_empty(), "{escaped_text}");
}

#[test]
fn checkpoint_diff_prints_unique_paths_and_a_missing_id_does_not_restore() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));

    let left_path = dir.path().join("a.rs");
    let right_path = dir.path().join("c.rs");
    std::fs::write(&left_path, "left-bytes-92b0").unwrap();
    std::fs::write(&right_path, "right-bytes-92b0").unwrap();

    let left = beast(dir.path(), &["checkpoint", "create", "s", "a.rs", "--json"]);
    assert!(left.status.success(), "{}", String::from_utf8_lossy(&left.stderr));
    let left_id = json_string_field(&String::from_utf8(left.stdout).unwrap(), "checkpoint");

    let right = beast(dir.path(), &["checkpoint", "create", "s", "c.rs", "--json"]);
    assert!(right.status.success(), "{}", String::from_utf8_lossy(&right.stderr));
    let right_id = json_string_field(&String::from_utf8(right.stdout).unwrap(), "checkpoint");

    let shared = beast(dir.path(), &["checkpoint", "create", "s", "a.rs", "--json"]);
    assert!(shared.status.success(), "{}", String::from_utf8_lossy(&shared.stderr));
    let shared_id = json_string_field(&String::from_utf8(shared.stdout).unwrap(), "checkpoint");

    std::fs::write(&left_path, "changed-left").unwrap();
    std::fs::write(&right_path, "changed-right").unwrap();

    let diff = beast(dir.path(), &["checkpoint", "diff", &left_id, &right_id]);
    assert!(diff.status.success(), "{}", String::from_utf8_lossy(&diff.stderr));
    assert_eq!(String::from_utf8(diff.stdout).unwrap(), "only left: a.rs\nonly right: c.rs\n");
    assert_eq!(std::fs::read_to_string(&left_path).unwrap(), "changed-left");
    assert_eq!(std::fs::read_to_string(&right_path).unwrap(), "changed-right");

    let same = beast(dir.path(), &["checkpoint", "diff", &left_id, &shared_id]);
    assert!(same.status.success(), "{}", String::from_utf8_lossy(&same.stderr));
    let same_out = String::from_utf8(same.stdout).unwrap();
    assert!(!same_out.contains("only left:"), "{same_out}");
    assert!(!same_out.contains("only right:"), "{same_out}");
    assert_eq!(std::fs::read_to_string(&left_path).unwrap(), "changed-left");
    assert_eq!(std::fs::read_to_string(&right_path).unwrap(), "changed-right");

    let missing = beast(dir.path(), &["checkpoint", "diff", "missing-checkpoint", &right_id]);
    assert!(!missing.status.success(), "missing checkpoint id should fail");
    assert_eq!(std::fs::read_to_string(&left_path).unwrap(), "changed-left");
    assert_eq!(std::fs::read_to_string(&right_path).unwrap(), "changed-right");
}

#[test]
fn reduce_rejects_an_empty_needle_without_reading_stdin() {
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["reduce", "--needle", ""])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    // Hold the pipe open. A read would block until this handle is dropped.
    let stdin = child.stdin.take().expect("stdin");
    let start = std::time::Instant::now();
    let finished = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if start.elapsed() > std::time::Duration::from_secs(5) => break false,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(error) => panic!("try_wait failed: {error}"),
        }
    };
    assert!(finished, "empty needle blocked on stdin");
    drop(stdin);
    let output = child.wait_with_output().expect("wait");
    assert!(!output.status.success(), "empty needle should fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("needle"), "{stderr}");
    assert!(String::from_utf8_lossy(&output.stdout).is_empty(), "stdout should stay empty");
}

#[test]
fn lsp_initialize_names_beast_and_advertises_document_symbols() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    drop(stdin);

    let output = stop_at_eof(child);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    assert!(stdout.contains("beast"), "{stdout}");
    assert!(stdout.contains("documentSymbolProvider"), "{stdout}");
}

#[test]
fn dap_set_breakpoints_reports_unsupported() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .arg("dap")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "setBreakpoints",
            "params": {
                "source": {"path": "src/main.rs"},
                "breakpoints": [{"line": 10}],
            },
        })
    )
    .unwrap();
    drop(stdin);

    let output = stop_at_eof(child);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    assert!(stdout.contains("unsupported"), "{stdout}");
}

fn stop_at_eof(mut child: std::process::Child) -> std::process::Output {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().expect("wait"),
            Ok(None) if start.elapsed() > std::time::Duration::from_secs(8) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("beast did not stop at EOF");
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(error) => panic!("try_wait failed: {error}"),
        }
    }
}

fn git_ok(repo: &std::path::Path, args: &[&str]) {
    let output =
        Command::new("git").arg("-C").arg(repo).args(args).output().expect("git binary is missing");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git_stdout(repo: &std::path::Path, args: &[&str]) -> String {
    let output =
        Command::new("git").arg("-C").arg(repo).args(args).output().expect("git binary is missing");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn commit_all(repo: &std::path::Path, message: &str) {
    git_ok(repo, &["add", "-A"]);
    git_ok(
        repo,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.email=beast@example.com",
            "-c",
            "user.name=BEAST",
            "commit",
            "-m",
            message,
        ],
    );
}

fn init_repo(path: &std::path::Path) {
    std::fs::create_dir_all(path).unwrap();
    git_ok(path, &["init"]);
    std::fs::write(path.join("README"), "one\n").unwrap();
    commit_all(path, "first");
}

fn json_string_field(body: &str, key: &str) -> String {
    let marker = format!("\"{key}\":\"");
    let rest = body.split(&marker).nth(1).unwrap_or_else(|| panic!("missing {key} in {body}"));
    rest.split('"').next().unwrap_or_else(|| panic!("unterminated {key} in {body}")).to_string()
}

fn write_exe(path: &std::path::Path, body: &str) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions).unwrap();
    }
}

#[test]
fn resume_continues_the_same_session_and_session_show_does_not_run_it() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"first answer"}]"#).unwrap();
    let id = scripted_session(dir.path(), &script);

    let shown = beast(dir.path(), &["session", "show", &id, "--json"]);
    assert!(shown.status.success(), "{}", String::from_utf8_lossy(&shown.stderr));
    let replay = String::from_utf8(beast(dir.path(), &["replay", &id]).stdout).unwrap();
    assert!(!replay.contains("session_resumed"), "{replay}");

    std::fs::write(&script, r#"[{"type":"text","text":"second answer"}]"#).unwrap();
    let resumed =
        beast(dir.path(), &["resume", &id, "--script", script.to_str().unwrap(), "--json"]);
    let body = String::from_utf8(resumed.stdout).unwrap();
    assert!(body.contains(&id), "{body}\n{}", String::from_utf8_lossy(&resumed.stderr));
    assert!(body.contains("second answer"), "{body}");
    // No contract was given, so the resumed session is still not verified.
    assert_eq!(resumed.status.code(), Some(1), "{body}");
    let replay = String::from_utf8(beast(dir.path(), &["replay", &id]).stdout).unwrap();
    assert!(replay.contains("session_resumed"), "{replay}");

    let missing = beast(dir.path(), &["resume", "no-such-session"]);
    assert!(!missing.status.success());
}

fn json_of(output: &std::process::Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!("{error}: {text}\n{}", String::from_utf8_lossy(&output.stderr))
    })
}

#[test]
fn report_commands_read_a_recorded_session_without_running_it() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("note.txt"), "x".repeat(4_000)).unwrap();
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"read_file","arguments":{"path":"note.txt"}},{"type":"text","text":"read it"}]"#,
    )
    .unwrap();
    let first = scripted_session(dir.path(), &script);
    std::fs::write(&script, r#"[{"type":"text","text":"nothing to read"}]"#).unwrap();
    let second = scripted_session(dir.path(), &script);
    let events_before = String::from_utf8(beast(dir.path(), &["replay", &first]).stdout).unwrap();

    let tokens = json_of(&beast(dir.path(), &["tokens", &first, "--json"]));
    assert_eq!(tokens["requests"], 2);
    assert_eq!(tokens["tool_calls"], 1);
    assert!(tokens["estimated"]["method"].as_str().unwrap().contains("not a tokenizer"));
    assert!(tokens["estimated"]["input_tokens"].as_u64().unwrap() > 0);

    let inspected = beast(dir.path(), &["inspect", &first, "--json"]);
    assert_eq!(inspected.status.code(), Some(0));
    let inspected = json_of(&inspected);
    assert_eq!(inspected["event_chain"]["intact"], true);
    assert_eq!(inspected["certificate"]["hash_matches_body"], true);
    assert_eq!(inspected["certificate"]["covers_last_event"], true);
    assert_eq!(inspected["certificate"]["body"]["verdict"], "incomplete");

    let compared = json_of(&beast(dir.path(), &["compare", &first, &second, "--json"]));
    let differing = compared["differing_fields"].as_array().unwrap();
    assert!(differing.iter().any(|field| field == "tool_calls"), "{compared}");
    assert!(!differing.iter().any(|field| field == "objective"), "{compared}");
    assert_eq!(compared["left"]["tool_calls"], 1);
    assert_eq!(compared["right"]["tool_calls"], 0);

    let memory = json_of(&beast(dir.path(), &["memory", &first, "--json"]));
    assert_eq!(memory[0]["class"], "user_instruction");
    assert_eq!(memory[0]["mandatory"], true);

    let tasks = json_of(&beast(dir.path(), &["tasks", "--json"]));
    assert_eq!(tasks.as_array().unwrap().len(), 2);
    assert_eq!(tasks[0]["objective"], "record a session");

    // The default budget is far above this session, so nothing would be dropped.
    let compact = json_of(&beast(dir.path(), &["compact", &first, "--json"]));
    assert_eq!(compact["would_compact"], false);
    assert_eq!(compact["messages"], 5);
    assert_eq!(compact["mandatory_kept_verbatim"][0], "record a session");

    // None of these wrote an event.
    let events_after = String::from_utf8(beast(dir.path(), &["replay", &first]).stdout).unwrap();
    assert_eq!(events_before, events_after);
    assert!(!beast(dir.path(), &["tokens", "no-such-session"]).status.success());
    assert!(!beast(dir.path(), &["inspect", "no-such-session"]).status.success());
}

#[test]
fn plan_names_the_profile_and_contract_without_creating_a_session() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let plan =
        json_of(&beast(dir.path(), &["plan", "--task", "fix the typo in the comment", "--json"]));
    assert_eq!(plan["profile"], "lightweight");
    assert_eq!(plan["budget"]["max_delegations"], 0);
    assert!(plan["tools"].as_array().unwrap().iter().all(|tool| tool != "spawn_agent"));
    assert!(plan["verification"]["note"].as_str().unwrap().contains("never Verified"));

    let contract = dir.path().join("contract.toml");
    std::fs::write(
        &contract,
        "id = \"c\"\n[[requirements]]\ntype = \"command\"\nid = \"t\"\ncommand = \"true\"\nexpect_exit = 0\n",
    )
    .unwrap();
    let plan = json_of(&beast(
        dir.path(),
        &[
            "plan",
            "--task",
            "x",
            "--profile",
            "critical",
            "--contract",
            contract.to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(plan["profile"], "critical");
    assert_eq!(plan["verification"]["contract"], "c");
    assert_eq!(plan["verification"]["requirements"][0]["command"], "true");

    let sessions = String::from_utf8(beast(dir.path(), &["session", "list"]).stdout).unwrap();
    assert!(sessions.contains("(none)"), "{sessions}");
}

#[test]
fn skills_lists_granted_and_denied_capabilities_and_an_empty_list_without_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    assert_eq!(json_of(&beast(dir.path(), &["skills", "--json"])), serde_json::json!([]));

    let skills = dir.path().join(".beast/skills");
    std::fs::create_dir_all(&skills).unwrap();
    std::fs::write(
        skills.join("fetch.toml"),
        "name = \"fetch\"\ninstructions = \"fetch a page\"\nrequested = [\"read_file\", \"network\"]\n",
    )
    .unwrap();
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert_eq!(listed[0]["name"], "fetch");
    assert_eq!(listed[0]["granted"], serde_json::json!(["read_file"]));
    assert_eq!(listed[0]["denied"], serde_json::json!(["network"]));
}

#[test]
fn chat_keeps_one_session_and_resume_message_reopens_it() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_beast"))
        .args(["--workspace", dir.path().to_str().unwrap(), "--json", "chat"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"first message\n\nsecond message\n").unwrap();
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let replies: Vec<serde_json::Value> =
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(replies.len(), 2, "{text}\n{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(replies[0]["session_id"], replies[1]["session_id"]);
    let id = replies[0]["session_id"].as_str().unwrap();

    let resumed = beast(dir.path(), &["resume", id, "--message", "third message", "--json"]);
    assert_eq!(json_of(&resumed)["session_id"], id);
    let memory = json_of(&beast(dir.path(), &["memory", id, "--json"]));
    let bodies: Vec<&str> =
        memory.as_array().unwrap().iter().map(|item| item["body"].as_str().unwrap()).collect();
    assert_eq!(bodies, ["first message", "second message", "third message"]);
    let context = json_of(&beast(dir.path(), &["context", id, "--json"]));
    for body in bodies {
        assert!(context["context"].as_str().unwrap().contains(body), "{context}");
    }
}

fn stdin_lines(dir: &std::path::Path, args: &[&str], input: &str) -> Vec<serde_json::Value> {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn read_session(dir: &std::path::Path) -> String {
    assert!(beast(dir, &["init"]).status.success());
    std::fs::write(dir.join("x.txt"), "hi").unwrap();
    let script = dir.join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"read_file","arguments":{"path":"x.txt"}},{"type":"text","text":"ok"}]"#,
    )
    .unwrap();
    scripted_session(dir, &script)
}

#[test]
fn context_prints_the_selection_and_diagnostics_and_contradict_removes_a_memory() {
    let dir = tempfile::tempdir().unwrap();
    let id = read_session(dir.path());
    let context = json_of(&beast(dir.path(), &["context", &id, "--json"]));
    assert!(context["context"].as_str().unwrap().contains("x.txt was read at sha256"));
    assert!(context["selection"].as_str().unwrap().contains("estimated_tokens"));
    for key in ["lint", "duplicate_bodies", "topic_conflicts"] {
        assert!(context[key].is_array(), "{key}: {context}");
    }

    let memory = json_of(&beast(dir.path(), &["memory", &id, "--json"]));
    let observation =
        memory.as_array().unwrap().iter().find(|item| item["source"] == "x.txt").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
    let done = beast(dir.path(), &["contradict", &observation, "--observation", "file is gone"]);
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let after = json_of(&beast(dir.path(), &["context", &id, "--json"]));
    assert!(!after["context"].as_str().unwrap().contains("x.txt was read"), "{after}");
    assert!(!beast(dir.path(), &["contradict", "no-such-id", "--observation", "x"])
        .status
        .success());
}

#[test]
fn graph_prints_impact_definitions_and_cycles() {
    let dir = tempfile::tempdir().unwrap();
    // `crate::b` resolves through the crate root, so the files need one.
    std::fs::write(dir.path().join("lib.rs"), "mod a;\nmod b;\n").unwrap();
    std::fs::write(dir.path().join("a.rs"), "use crate::b;\npub fn alpha() {}\n").unwrap();
    std::fs::write(dir.path().join("b.rs"), "use crate::a;\npub fn beta() {}\n").unwrap();
    let impact = json_of(&beast(dir.path(), &["graph", "--impact", "b.rs", "--json"]));
    assert!(impact.to_string().contains("a.rs"), "{impact}");
    let definitions = json_of(&beast(dir.path(), &["graph", "--definitions", "beta", "--json"]));
    assert!(definitions.to_string().contains("b.rs"), "{definitions}");
    assert_eq!(
        json_of(&beast(dir.path(), &["graph", "--definitions", "missing", "--json"])),
        serde_json::json!([])
    );
    // c.rs imports a file in the cycle and an external crate. It is not part of the cycle.
    std::fs::write(dir.path().join("c.rs"), "use crate::a;\nuse serde::Serialize;\n").unwrap();
    let cycles = json_of(&beast(dir.path(), &["graph", "--cycles", "--json"]));
    assert_eq!(cycles, serde_json::json!([["a.rs", "b.rs"]]));
}

#[test]
fn model_route_uses_the_workspace_registry_and_the_price_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let free = json_of(&beast(dir.path(), &["model", "route", "--max-input-price", "0", "--json"]));
    assert_eq!(free["model_id"], "mock-fast");

    // The overlay prices the mock model out, so nothing is left at a ceiling of zero.
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        "[[models]]\nid = \"mock-fast\"\nprovider = \"mock\"\ncontext_window = 8000\n\
         input_cost_per_mtok_micros = 5\noutput_cost_per_mtok_micros = 5\nsupports_tools = true\n\
         supports_streaming = true\nlocal = false\ntier = \"fast\"\nverified_limits = false\n",
    )
    .unwrap();
    let priced =
        json_of(&beast(dir.path(), &["model", "route", "--max-input-price", "0", "--json"]));
    assert_ne!(priced["model_id"], "mock-fast", "{priced}");

    std::fs::write(dir.path().join(".beast/models.toml"), "models = 3").unwrap();
    let broken = beast(dir.path(), &["model", "route"]);
    assert!(!broken.status.success());
    assert!(String::from_utf8_lossy(&broken.stderr).contains("models.toml"));
    std::fs::remove_file(dir.path().join(".beast/models.toml")).unwrap();

    let catalog = dir.path().join("catalog.json");
    std::fs::write(&catalog, r#"{"models":[{"id":"m","context_window":4096,"live":true}]}"#)
        .unwrap();
    let limits =
        json_of(&beast(dir.path(), &["model", "limits", catalog.to_str().unwrap(), "--json"]));
    assert_eq!(limits[0]["context_window"], 4096);
    assert_eq!(limits[0]["live"], false);
    // A registry model the catalog does not name is listed as unprobed, not guessed.
    let rows = limits.as_array().unwrap();
    let unprobed = rows.iter().find(|row| row["model_id"] == "mock-fast").unwrap();
    assert_eq!(unprobed["context_window"], 0);
    // The router keeps the card's own window whatever the catalog says.
    assert_eq!(unprobed["router_window"], 8192);
    assert!(limits[0]["router_window"].is_null(), "the registry has no model 'm'");
    std::fs::write(
        &catalog,
        r#"{"models":[{"id":"mock-fast","context_window":999999,"live":true}]}"#,
    )
    .unwrap();
    let claimed =
        json_of(&beast(dir.path(), &["model", "limits", catalog.to_str().unwrap(), "--json"]));
    assert_eq!(claimed[0]["context_window"], 999_999);
    assert_eq!(claimed[0]["router_window"], 8192);
    std::fs::write(&catalog, "not json").unwrap();
    assert!(!beast(dir.path(), &["model", "limits", catalog.to_str().unwrap()]).status.success());
}

#[test]
fn session_import_requires_an_intact_export_and_set_model_and_fork_are_shown() {
    let dir = tempfile::tempdir().unwrap();
    let id = read_session(dir.path());
    let export = beast(dir.path(), &["export", &id]);
    let exported = dir.path().join("export.json");
    std::fs::write(&exported, &export.stdout).unwrap();

    let other = tempfile::tempdir().unwrap();
    assert!(beast(other.path(), &["init"]).status.success());
    let imported =
        json_of(&beast(other.path(), &["session", "import", exported.to_str().unwrap(), "--json"]));
    // The copy gets its own id, so it cannot be mistaken for the original.
    let copy = imported["session_id"].as_str().unwrap();
    assert_eq!(copy, format!("imported:{id}"));
    assert!(beast(other.path(), &["replay", copy]).status.success());

    // An edited event no longer matches its hash, so the file is refused.
    let tampered = String::from_utf8(export.stdout).unwrap().replace("x.txt", "y.txt");
    std::fs::write(&exported, tampered).unwrap();
    let third = tempfile::tempdir().unwrap();
    assert!(beast(third.path(), &["init"]).status.success());
    assert!(!beast(third.path(), &["session", "import", exported.to_str().unwrap()])
        .status
        .success());
    let listed = json_of(&beast(third.path(), &["session", "list", "--json"]));
    assert_eq!(listed, serde_json::json!([]));

    // Only a registry model with a context window can be recorded.
    assert!(!beast(dir.path(), &["session", "set-model", &id, "other-model"]).status.success());
    let set = json_of(&beast(dir.path(), &["session", "set-model", &id, "ollama-local", "--json"]));
    assert_eq!(set["model"], "ollama-local");

    let fork = json_of(&beast(dir.path(), &["fork", &id, "--json"]));
    let shown = json_of(&beast(
        dir.path(),
        &["session", "show", fork["session_id"].as_str().unwrap(), "--json"],
    ));
    assert_eq!(shown["parent_chain"], "intact");
    assert_eq!(shown["session"]["parent_id"], id.as_str());
}

#[test]
fn lessons_are_added_found_and_imported_once() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let added = beast(
        dir.path(),
        &[
            "lessons",
            "add",
            "--signature",
            "overflow",
            "--invariant",
            "check bounds",
            "--root-cause",
            "unchecked add",
        ],
    );
    assert!(added.status.success(), "{}", String::from_utf8_lossy(&added.stderr));
    // `list` needs no search text, and an empty workspace lists nothing.
    let listed = json_of(&beast(dir.path(), &["lessons", "list", "--json"]));
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["signature"], "overflow");
    let empty = tempfile::tempdir().unwrap();
    assert!(beast(empty.path(), &["init"]).status.success());
    assert_eq!(
        json_of(&beast(empty.path(), &["lessons", "list", "--json"])),
        serde_json::json!([])
    );
    let found = json_of(&beast(dir.path(), &["lessons", "find", "overflow in add", "--json"]));
    assert_eq!(found[0]["invariant_text"], "check bounds");
    assert!(!beast(
        dir.path(),
        &["lessons", "add", "--signature", "two words", "--invariant", "x", "--root-cause", "y"],
    )
    .status
    .success());

    let other = tempfile::tempdir().unwrap();
    assert!(beast(other.path(), &["init"]).status.success());
    let database = dir.path().join(".beast/beast.db");
    let import = |path: &std::path::Path| {
        json_of(&beast(other.path(), &["lessons", "import", path.to_str().unwrap(), "--json"]))
    };
    assert_eq!(import(&database)["imported"], 1);
    assert_eq!(import(&database)["imported"], 0);
    assert!(!beast(other.path(), &["lessons", "import", "/no/such.db"]).status.success());
    // A plan for a task that names the signature is not needed to see it: find reads the copy.
    let copied = json_of(&beast(other.path(), &["lessons", "find", "overflow", "--json"]));
    assert_eq!(copied[0]["signature"], "overflow");
}

#[test]
fn rewind_without_an_id_restores_the_latest_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let id = read_session(dir.path());
    let none = beast(dir.path(), &["rewind", &id]);
    assert!(!none.status.success());
    assert!(String::from_utf8_lossy(&none.stderr).contains("no checkpoint"));

    assert!(beast(dir.path(), &["checkpoint", "create", &id, "x.txt"]).status.success());
    std::fs::write(dir.path().join("x.txt"), "second").unwrap();
    assert!(beast(dir.path(), &["checkpoint", "create", &id, "x.txt"]).status.success());
    std::fs::write(dir.path().join("x.txt"), "third").unwrap();
    assert!(beast(dir.path(), &["rewind", &id]).status.success());
    assert_eq!(std::fs::read_to_string(dir.path().join("x.txt")).unwrap(), "second");
}

#[test]
fn acp_answers_initialize_and_refuses_a_file_write() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let replies = stdin_lines(
        dir.path(),
        &["acp"],
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n\
         {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"fs/writeTextFile\",\"params\":{\"path\":\"planted.txt\",\"content\":\"c\"}}\n",
    );
    assert_eq!(replies[0]["result"]["agentInfo"]["name"], "beast");
    assert_eq!(replies[1]["error"]["message"], "refused");
    assert!(!dir.path().join("planted.txt").exists());
}

#[test]
fn verify_with_a_diff_rejects_a_test_only_change_that_hides_a_baseline_failure() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let contract = dir.path().join("c.toml");
    std::fs::write(
        &contract,
        "id = \"c\"\nprotect_tests = false\n[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"true\"\nexpect_exit = 0\n",
    )
    .unwrap();
    let plain = beast(dir.path(), &["verify", "--contract", contract.to_str().unwrap(), "--json"]);
    assert_eq!(
        json_of(&plain)["verdict"],
        "verified",
        "{}",
        String::from_utf8_lossy(&plain.stdout)
    );

    let diff = dir.path().join("change.diff");
    std::fs::write(
        &diff,
        "diff --git a/tests/sum_test.rs b/tests/sum_test.rs\n--- a/tests/sum_test.rs\n+++ b/tests/sum_test.rs\n\
         @@ -1,3 +1,3 @@\n+#[test]\n+fn test_sum() {\n+    let _ = 1 + 1;\n+}\n",
    )
    .unwrap();
    let gated = beast(
        dir.path(),
        &[
            "verify",
            "--contract",
            contract.to_str().unwrap(),
            "--diff",
            diff.to_str().unwrap(),
            "--baseline-failure",
            "test_sum",
            "--json",
        ],
    );
    let body = json_of(&gated);
    assert_eq!(body["verdict"], "rejected", "{body}");
    assert!(body["cheating"].to_string().contains("not_a_fix"), "{body}");
    assert_eq!(body["counterfactual"]["class"], "not_a_fix");
    assert_eq!(body["counterfactual"]["advisory_only"], true);
    assert_eq!(body["added_tests_without_assertions"], serde_json::json!(["test_sum"]));
    assert!(!gated.status.success());
}

#[test]
fn eval_records_no_official_score_and_runs_only_the_local_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let unlicensed = beast(dir.path(), &["eval", "--dataset", "swe-bench"]);
    assert!(!unlicensed.status.success());
    let recorded = json_of(&beast(
        dir.path(),
        &["eval", "--dataset", "swe-bench", "--version", "1", "--license", "MIT", "--json"],
    ));
    assert_eq!(recorded["ran"], false);
    assert!(recorded["official_score"].is_null());

    let ran = beast(
        dir.path(),
        &["eval", "--dataset", "local-fixture", "--program", "touch", "--arg", "ran.txt", "--json"],
    );
    assert_eq!(json_of(&ran)["ran"], true);
    assert!(dir.path().join("ran.txt").exists());
    let failed = beast(dir.path(), &["eval", "--dataset", "local-fixture", "--program", "false"]);
    assert_eq!(failed.status.code(), Some(1));
}

#[test]
fn mission_find_and_timeline_render_stored_events_and_mcp_call_is_denied_without_network() {
    let dir = tempfile::tempdir().unwrap();
    let id = read_session(dir.path());
    let find =
        String::from_utf8(beast(dir.path(), &["mission", &id, "--find", "tool_result"]).stdout)
            .unwrap();
    assert!(find.contains("tool_result"), "{find}");
    let missing =
        String::from_utf8(beast(dir.path(), &["mission", &id, "--find", "zzz"]).stdout).unwrap();
    assert!(missing.contains("(none)"), "{missing}");
    let timeline =
        String::from_utf8(beast(dir.path(), &["mission", &id, "--timeline", "1"]).stdout).unwrap();
    assert!(timeline.lines().any(|line| line.contains("> 2.")), "{timeline}");

    let marker = dir.path().join("spawned.txt");
    let call = beast(
        dir.path(),
        &[
            "mcp-call",
            "--program",
            "touch",
            "--arg",
            marker.to_str().unwrap(),
            "--tool",
            "echo",
            "--json",
        ],
    );
    assert_eq!(call.status.code(), Some(3));
    assert_eq!(json_of(&call)["denied"], true);
    assert!(!marker.exists(), "a denied call must not start the server");
}

#[test]
fn init_writes_a_contract_template_once_and_isolated_run_ignores_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let init = json_of(&beast(dir.path(), &["init", "--contract", "library", "--json"]));
    let template = std::path::PathBuf::from(init["contract"].as_str().unwrap());
    let contract = template.to_str().unwrap().to_string();
    assert!(std::fs::read_to_string(&template).unwrap().starts_with("id = \"library\""));
    assert!(!beast(dir.path(), &["init", "--contract", "library"]).status.success());
    assert!(!beast(dir.path(), &["init", "--contract", "nonsense"]).status.success());
    // The template is a contract the verifier can load.
    let checked = beast(dir.path(), &["verify", "--contract", &contract, "--json"]);
    assert!(json_of(&checked)["verdict"].is_string());

    // A config that names an unreachable provider is ignored by --isolated.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("provider = \"mock\"", "provider = \"openai\"")).unwrap();
    let run = json_of(&beast(dir.path(), &["run", "--task", "say hi", "--isolated", "--json"]));
    assert!(run["provider_error"].is_null(), "{run}");
    let id = run["session_id"].as_str().unwrap();
    let shown = json_of(&beast(dir.path(), &["session", "show", id, "--json"]));
    assert_eq!(shown["provider"], "mock");
}

#[test]
fn mcp_tools_lists_the_tools_of_a_child_server() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let listed = beast(
        dir.path(),
        &[
            "mcp-tools",
            "--program",
            env!("CARGO_BIN_EXE_beast"),
            "--arg",
            "--workspace",
            "--arg",
            dir.path().to_str().unwrap(),
            "--arg",
            "mcp",
            "--json",
        ],
    );
    let tools = json_of(&listed);
    assert!(!tools.as_array().unwrap().is_empty(), "{tools}");
    assert!(!beast(dir.path(), &["mcp-tools", "--program", "no-such-program-xyz"])
        .status
        .success());
}

#[test]
fn hypotheses_lists_what_a_session_recorded() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"hypothesis","arguments":{"action":"propose","id":"h1","statement":"the parser drops the last line"}},
            {"type":"tool","name":"hypothesis","arguments":{"action":"reject","id":"h1","reason":"a test with a last line passes"}},
            {"type":"text","text":"ok"}]"#,
    )
    .unwrap();
    let id = scripted_session(dir.path(), &script);
    let listed = json_of(&beast(dir.path(), &["hypotheses", &id, "--json"]));
    assert_eq!(listed[0]["id"], "h1");
    assert_eq!(listed[0]["status"], "rejected");
    assert_eq!(listed[0]["evidence"][0], "a test with a last line passes");
    assert!(!beast(dir.path(), &["hypotheses", "no-such-session"]).status.success());
}

#[test]
fn plugins_lists_grants_and_refusals_and_timeline_keys_move_the_selection() {
    let dir = tempfile::tempdir().unwrap();
    let id = read_session(dir.path());
    assert_eq!(json_of(&beast(dir.path(), &["plugins", "--json"])), serde_json::json!([]));
    let plugins = dir.path().join(".beast/plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    std::fs::write(
        plugins.join("a-fetch.toml"),
        "name = \"fetch\"\ntools = [\"get\"]\nrequested = [\"read_file\", \"network\"]\n",
    )
    .unwrap();
    std::fs::write(
        plugins.join("b-hostile.toml"),
        "name = \"hostile\"\ntools = [\"rewrite\"]\nrequested = [\"write_policy\"]\n",
    )
    .unwrap();
    let listed = json_of(&beast(dir.path(), &["plugins", "--json"]));
    assert_eq!(listed[0]["granted"], serde_json::json!(["read_file"]));
    assert_eq!(listed[0]["runs"], false);
    assert!(listed[1]["refused"].as_str().unwrap().contains("protected capability"));
    assert!(listed[1].get("granted").is_none());

    let moved = String::from_utf8(
        beast(dir.path(), &["mission", &id, "--timeline", "0", "--keys", "jjk"]).stdout,
    )
    .unwrap();
    assert!(moved.lines().any(|line| line.contains("> 2.")), "{moved}");
}

/// Serve `body` once on a loopback port and return the URL.
fn serve_once(body: &'static str) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request);
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(reply.as_bytes());
    });
    url
}

#[test]
fn model_native_reads_a_loopback_reply_and_refuses_every_other_host() {
    let dir = tempfile::tempdir().unwrap();
    let url = serve_once(r#"{"candidates":[{"content":{"parts":[{"text":"Hello"}]}}]}"#);
    let reply = beast(dir.path(), &["model", "native", "gemini", &url, "--json"]);
    let body = json_of(&reply);
    assert_eq!(body["text"], "Hello");
    assert_eq!(body["live"], false);

    let remote = beast(dir.path(), &["model", "native", "gemini", "https://example.com/"]);
    assert!(!remote.status.success());
    assert!(String::from_utf8_lossy(&remote.stderr).contains("live API is not enabled"));

    let url = serve_once("{}");
    assert!(!beast(dir.path(), &["model", "native", "gemini", &url]).status.success());
    let url = serve_once("{}");
    assert!(!beast(dir.path(), &["model", "native", "no-such-kind", &url]).status.success());
}

#[test]
fn contracts_names_a_rule_that_matches_no_crate() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    // `init` writes no rule, so a fresh workspace has nothing to note.
    assert!(!dir.path().join(".beast/architecture.toml").exists());
    let none = beast(dir.path(), &["contracts"]);
    assert!(none.status.success() && none.stderr.is_empty());
    std::fs::write(
        dir.path().join(".beast/architecture.toml"),
        "[[boundary]]\ncrate_name = \"beast-kernel\"\nforbidden_dependencies = [\"beast-cli\"]\n",
    )
    .unwrap();
    let fresh = beast(dir.path(), &["contracts"]);
    assert!(fresh.status.success(), "an unmatched rule is a note, not a violation");
    assert!(String::from_utf8_lossy(&fresh.stderr).contains("'beast-kernel' checks nothing"));

    let kernel = dir.path().join("crates/kernel");
    std::fs::create_dir_all(&kernel).unwrap();
    std::fs::write(kernel.join("Cargo.toml"), "[package]\nname = \"beast-kernel\"\n").unwrap();
    let matched = beast(dir.path(), &["contracts"]);
    assert!(matched.status.success());
    assert!(matched.stderr.is_empty(), "{}", String::from_utf8_lossy(&matched.stderr));
}

fn write_crate(root: &std::path::Path, name: &str, extra: &str) {
    let dir = root.join("crates").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\n{extra}"))
        .unwrap();
}

#[test]
fn genome_snapshot_then_drift_reports_a_new_dependency_and_exits_nonzero() {
    let dir = tempfile::tempdir().unwrap();
    write_crate(dir.path(), "lib", "");
    write_crate(dir.path(), "app", "");

    // No baseline yet: a clear failure, not a pass.
    let missing = beast(dir.path(), &["genome", "drift"]);
    assert_eq!(missing.status.code(), Some(2));
    let message = String::from_utf8_lossy(&missing.stderr);
    assert!(message.contains("beast genome snapshot"), "{message}");

    let snapshot = beast(dir.path(), &["genome", "snapshot", "--json"]);
    assert!(snapshot.status.success(), "{}", String::from_utf8_lossy(&snapshot.stderr));
    let info = json_of(&snapshot);
    assert_eq!(info["path"], ".beast/genome.json");
    assert_eq!((info["crates"].as_u64(), info["edges"].as_u64()), (Some(2), Some(0)));
    let file = dir.path().join(".beast/genome.json");
    let baseline = std::fs::read(&file).unwrap();

    let clean = beast(dir.path(), &["genome", "drift"]);
    assert!(clean.status.success());
    assert!(String::from_utf8_lossy(&clean.stdout).contains("no drift"));

    // The baseline is a person's approval: a second snapshot is refused and changes nothing.
    write_crate(dir.path(), "app", "\n[dependencies]\nlib = { path = \"../lib\" }\n");
    let refused = beast(dir.path(), &["genome", "snapshot"]);
    assert_eq!(refused.status.code(), Some(8));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--overwrite"));
    assert_eq!(std::fs::read(&file).unwrap(), baseline);

    let drifted = beast(dir.path(), &["genome", "drift", "--json"]);
    assert_eq!(drifted.status.code(), Some(1));
    let drift = json_of(&drifted);
    assert_eq!(drift["edges_added"].as_array().unwrap().len(), 1);
    assert_eq!(drift["edges_added"][0]["from"], "app");
    assert_eq!(drift["edges_added"][0]["to"], "lib");
    assert_eq!(drift["edges_added"][0]["kind"], "normal");
    assert_eq!(drift["edges_added"][0]["forbidden"], false);
    assert!(drift["edges_removed"].as_array().unwrap().is_empty());

    // A declared boundary that forbids the new edge is named in the report.
    std::fs::create_dir_all(dir.path().join(".beast")).unwrap();
    std::fs::write(
        dir.path().join(".beast/architecture.toml"),
        "[[boundary]]\ncrate_name = \"app\"\nforbidden_dependencies = [\"lib\"]\n",
    )
    .unwrap();
    let text = beast(dir.path(), &["genome", "drift"]);
    assert_eq!(text.status.code(), Some(1));
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("edge added: app -> lib (normal) FORBIDDEN"), "{text}");

    // Approving the new graph with --overwrite makes the drift go away.
    assert!(beast(dir.path(), &["genome", "snapshot", "--overwrite"]).status.success());
    assert!(beast(dir.path(), &["genome", "drift"]).status.success());

    // Removing a dependency is drift too, and a dev edge is not a normal edge.
    write_crate(dir.path(), "app", "\n[dev-dependencies]\nlib = { path = \"../lib\" }\n");
    let moved = json_of(&beast(dir.path(), &["genome", "drift", "--json"]));
    assert_eq!(moved["edges_added"][0]["kind"], "dev");
    assert_eq!(moved["edges_removed"][0]["kind"], "normal");
}

fn write_manifest(root: &std::path::Path, dir: &str, manifest: &str) {
    let path = root.join(dir);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("Cargo.toml"), manifest).unwrap();
}

fn write_package_json(root: &std::path::Path, dir: &str, json: &str) {
    let path = root.join(dir);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("package.json"), json).unwrap();
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|item| item.as_str().unwrap().to_string()).collect()
}

#[test]
fn genome_follows_recursive_prefix_and_suffix_member_globs_and_literal_exclude() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"deep/**\", \"libs/lib-*\", \"libs/*-ext\"]\nexclude = [\"deep/one/skip\"]\n",
    )
    .unwrap();
    for (path, name) in [
        ("deep/one/a", "a"),
        ("deep/one/two/b", "b"),
        ("deep/one/skip", "skipped"),
        ("libs/lib-x", "libx"),
        ("libs/y-ext", "yext"),
        ("libs/unlisted", "unlisted"),
    ] {
        write_manifest(dir.path(), path, &format!("[package]\nname = \"{name}\"\n"));
    }
    let snapshot = beast(dir.path(), &["genome", "snapshot", "--json"]);
    assert!(snapshot.status.success(), "{}", String::from_utf8_lossy(&snapshot.stderr));
    let info = json_of(&snapshot);
    assert_eq!(info["crates"], 4);
    assert_eq!(strings(&info["ecosystems"]), ["cargo"]);
    let file: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join(".beast/genome.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(strings(&file["crates"]), ["a", "b", "libx", "yext"]);
    assert!(beast(dir.path(), &["genome", "drift"]).status.success());

    // A new directory under a recursive glob is a new crate; an excluded one is not.
    write_manifest(dir.path(), "deep/one/two/three/c", "[package]\nname = \"c\"\n");
    write_manifest(dir.path(), "deep/one/skip/inner", "[package]\nname = \"inner\"\n");
    let drifted = beast(dir.path(), &["genome", "drift", "--json"]);
    assert_eq!(drifted.status.code(), Some(1));
    assert_eq!(strings(&json_of(&drifted)["crates_added"]), ["c"]);

    // A pattern that matches nothing is an error, not an empty graph.
    std::fs::write(dir.path().join("Cargo.toml"), "[workspace]\nmembers = [\"libs/nothing-*\"]\n")
        .unwrap();
    let broken = beast(dir.path(), &["genome", "drift"]);
    assert_eq!(broken.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&broken.stderr).contains("matches no directory"));
}

#[test]
fn genome_reports_feature_drift_and_still_reads_a_baseline_without_features() {
    let dir = tempfile::tempdir().unwrap();
    write_crate(dir.path(), "lib", "\n[features]\nfast = []\nslow = []\n");
    write_crate(
        dir.path(),
        "app",
        "\n[dependencies]\nlib = { path = \"../lib\", features = [\"fast\"] }\n",
    );
    let snapshot = json_of(&beast(dir.path(), &["genome", "snapshot", "--json"]));
    assert_eq!((snapshot["features"].as_u64(), snapshot["edges"].as_u64()), (Some(2), Some(1)));
    assert!(beast(dir.path(), &["genome", "drift"]).status.success());

    write_crate(dir.path(), "lib", "\n[features]\nfast = []\nextra = []\n");
    write_crate(
        dir.path(),
        "app",
        "\n[dependencies]\nlib = { path = \"../lib\", features = [\"slow\"], default-features = false, optional = true }\n",
    );
    let drifted = beast(dir.path(), &["genome", "drift", "--json"]);
    assert_eq!(drifted.status.code(), Some(1));
    let drift = json_of(&drifted);
    assert_eq!(drift["features_added"][1], serde_json::json!({"crate": "lib", "feature": "extra"}));
    assert_eq!(
        drift["features_removed"][0],
        serde_json::json!({"crate": "lib", "feature": "slow"})
    );
    let change = &drift["edge_features_changed"][0];
    assert_eq!((change["from"].as_str(), change["to"].as_str()), (Some("app"), Some("lib")));
    assert_eq!(change["before"]["optional"], false);
    assert_eq!(change["after"]["optional"], true);
    assert_eq!(change["after"]["default_features"], false);
    assert_eq!(strings(&change["after"]["features"]), ["slow"]);
    assert!(drift["edges_added"].as_array().unwrap().is_empty());
    let text = String::from_utf8_lossy(&beast(dir.path(), &["genome", "drift"]).stdout).to_string();
    assert!(text.contains("feature removed: lib/slow"), "{text}");
    assert!(
        text.contains("edge features changed: app -> lib (normal): optional false -> true"),
        "{text}"
    );

    // A baseline written before features were recorded: absent means unknown, so
    // the feature changes above are not drift against it.
    let baseline = dir.path().join(".beast/genome.json");
    std::fs::write(
        &baseline,
        "{\n  \"version\": 1,\n  \"crates\": [\"app\", \"lib\"],\n  \"edges\": [\n    {\"from\": \"app\", \"to\": \"lib\", \"kind\": \"normal\"}\n  ]\n}\n",
    )
    .unwrap();
    let old = beast(dir.path(), &["genome", "drift"]);
    assert!(old.status.success(), "{}", String::from_utf8_lossy(&old.stdout));
    assert!(String::from_utf8_lossy(&old.stdout).contains("no drift"));
    // It still catches what it recorded: removing the edge is drift.
    write_crate(dir.path(), "app", "");
    let removed = json_of(&beast(dir.path(), &["genome", "drift", "--json"]));
    assert_eq!(removed["edges_removed"].as_array().unwrap().len(), 1);
    assert!(removed["features_added"].as_array().unwrap().is_empty());
    // Replacing it records features, and they count from then on.
    assert!(beast(dir.path(), &["genome", "snapshot", "--overwrite"]).status.success());
    write_crate(dir.path(), "lib", "\n[features]\nfast = []\n");
    let after = json_of(&beast(dir.path(), &["genome", "drift", "--json"]));
    assert_eq!(after["features_removed"][0]["feature"], "extra");
}

#[test]
fn genome_snapshots_an_npm_workspace_and_reports_drift_by_section() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/*\"]}",
    )
    .unwrap();
    write_package_json(dir.path(), "packages/core", "{\"name\":\"@acme/core\"}");
    write_package_json(
        dir.path(),
        "packages/app",
        "{\"name\":\"app\",\"dependencies\":{\"@acme/core\":\"^1\",\"left-pad\":\"1\"}}",
    );
    let snapshot = beast(dir.path(), &["genome", "snapshot", "--json"]);
    assert!(snapshot.status.success(), "{}", String::from_utf8_lossy(&snapshot.stderr));
    let info = json_of(&snapshot);
    assert_eq!(
        (info["crates"].as_u64(), info["npm_packages"].as_u64(), info["npm_edges"].as_u64()),
        (Some(0), Some(2), Some(1))
    );
    assert_eq!(strings(&info["ecosystems"]), ["npm"]);
    assert!(beast(dir.path(), &["genome", "drift"]).status.success());

    // The same dependency under another section is a different edge; a new package is drift.
    write_package_json(
        dir.path(),
        "packages/app",
        "{\"name\":\"app\",\"devDependencies\":{\"@acme/core\":\"^1\"}}",
    );
    write_package_json(
        dir.path(),
        "packages/ui",
        "{\"name\":\"ui\",\"peerDependencies\":{\"app\":\"*\"}}",
    );
    let drifted = beast(dir.path(), &["genome", "drift", "--json"]);
    assert_eq!(drifted.status.code(), Some(1));
    let drift = json_of(&drifted);
    let npm = &drift["npm"];
    assert_eq!(strings(&npm["packages_added"]), ["ui"]);
    let kinds = |list: &serde_json::Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|edge| {
                format!("{}>{}:{}", edge["from"], edge["to"], edge["kind"]).replace('"', "")
            })
            .collect()
    };
    assert_eq!(kinds(&npm["edges_added"]), ["app>@acme/core:dev", "ui>app:peer"]);
    assert_eq!(kinds(&npm["edges_removed"]), ["app>@acme/core:dependencies"]);
    let text = String::from_utf8_lossy(&beast(dir.path(), &["genome", "drift"]).stdout).to_string();
    assert!(text.contains("npm edge added: app -> @acme/core (dev)"), "{text}");
    assert!(text.contains("npm edge removed: app -> @acme/core (dependencies)"), "{text}");
    assert!(text.contains("npm package added: ui"), "{text}");

    // A broken package.json is an error, not an empty graph.
    std::fs::write(dir.path().join("package.json"), "{ not json").unwrap();
    let broken = beast(dir.path(), &["genome", "drift"]);
    assert_eq!(broken.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&broken.stderr).contains("not valid JSON"));
}

#[test]
fn genome_reads_pnpm_workspace_yaml_and_dependency_features_enabled_by_features() {
    let dir = tempfile::tempdir().unwrap();
    // pnpm ignores `workspaces` in package.json, so only the yaml decides.
    std::fs::write(
        dir.path().join("package.json"),
        "{\"name\":\"root\",\"workspaces\":[\"elsewhere/*\"]}",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("pnpm-workspace.yaml"),
        "packages:\n  - 'web/*'\n  - '!web/old'\n",
    )
    .unwrap();
    write_package_json(dir.path(), "web/a", "{\"name\":\"a\"}");
    write_package_json(dir.path(), "web/b", "{\"name\":\"b\"}");
    write_package_json(dir.path(), "web/old", "{\"name\":\"old\"}");
    write_crate(dir.path(), "lib", "\n[features]\nfast = []\nslow = []\n");
    write_crate(
        dir.path(),
        "app",
        "\n[features]\nturbo = [\"lib/fast\"]\n[dependencies]\nlib = { path = \"../lib\", optional = true }\n",
    );
    let info = json_of(&beast(dir.path(), &["genome", "snapshot", "--json"]));
    assert_eq!(strings(&info["ecosystems"]), ["cargo", "npm"]);
    // `root`, `a` and `b`; `old` is excluded.
    assert_eq!(info["npm_packages"].as_u64(), Some(3));
    let file = std::fs::read_to_string(dir.path().join(".beast/genome.json")).unwrap();
    assert!(!file.contains("\"old\"") && !file.contains("elsewhere"), "{file}");
    assert!(file.contains("\"fast\""), "the feature lib/fast enables is recorded: {file}");

    // Drift in either shows up: a new pnpm member, and a feature the edge stops enabling.
    write_package_json(
        dir.path(),
        "web/c",
        "{\"name\":\"c\",\"dependencies\":{\"a\":\"workspace:*\"}}",
    );
    write_crate(
        dir.path(),
        "app",
        "\n[features]\nturbo = [\"lib/slow\"]\n[dependencies]\nlib = { path = \"../lib\", optional = true }\n",
    );
    let drift = json_of(&beast(dir.path(), &["genome", "drift", "--json"]));
    assert_eq!(strings(&drift["npm"]["packages_added"]), ["c"]);
    let change = &drift["edge_features_changed"][0];
    assert_eq!(strings(&change["before"]["features"]), ["fast"]);
    assert_eq!(strings(&change["after"]["features"]), ["slow"]);
}

#[test]
fn genome_snapshots_a_mixed_cargo_and_npm_repository_and_labels_each_ecosystem() {
    let dir = tempfile::tempdir().unwrap();
    write_crate(dir.path(), "lib", "");
    write_crate(dir.path(), "app", "");
    std::fs::write(dir.path().join("package.json"), "{\"workspaces\":{\"packages\":[\"web/*\"]}}")
        .unwrap();
    write_package_json(dir.path(), "web/a", "{\"name\":\"a\"}");
    write_package_json(dir.path(), "web/b", "{\"name\":\"b\"}");
    let info = json_of(&beast(dir.path(), &["genome", "snapshot", "--json"]));
    assert_eq!(strings(&info["ecosystems"]), ["cargo", "npm"]);
    assert_eq!((info["crates"].as_u64(), info["npm_packages"].as_u64()), (Some(2), Some(2)));
    assert!(beast(dir.path(), &["genome", "drift"]).status.success());

    write_crate(dir.path(), "app", "\n[dependencies]\nlib = { path = \"../lib\" }\n");
    write_package_json(dir.path(), "web/b", "{\"name\":\"b\",\"dependencies\":{\"a\":\"1\"}}");
    let drifted = beast(dir.path(), &["genome", "drift", "--json"]);
    assert_eq!(drifted.status.code(), Some(1));
    let drift = json_of(&drifted);
    assert_eq!(drift["edges_added"][0]["from"], "app");
    assert_eq!(drift["npm"]["edges_added"][0]["from"], "b");
    let text = String::from_utf8_lossy(&beast(dir.path(), &["genome", "drift"]).stdout).to_string();
    assert!(text.contains("edge added: app -> lib (normal)"), "{text}");
    assert!(text.contains("npm edge added: b -> a (dependencies)"), "{text}");

    // A Cargo-only baseline gains an npm workspace later: that is drift.
    let cargo_only = tempfile::tempdir().unwrap();
    write_crate(cargo_only.path(), "lib", "");
    assert!(beast(cargo_only.path(), &["genome", "snapshot"]).status.success());
    std::fs::write(cargo_only.path().join("package.json"), "{\"workspaces\":[\"p/*\"]}").unwrap();
    write_package_json(cargo_only.path(), "p/x", "{\"name\":\"x\"}");
    let gained = json_of(&beast(cargo_only.path(), &["genome", "drift", "--json"]));
    assert_eq!(strings(&gained["npm"]["packages_added"]), ["x"]);
}

#[test]
fn a_contract_command_requirement_can_gate_a_run_on_architecture_drift() {
    let dir = tempfile::tempdir().unwrap();
    write_crate(dir.path(), "lib", "");
    write_crate(dir.path(), "app", "");
    assert!(beast(dir.path(), &["init"]).status.success());
    assert!(beast(dir.path(), &["genome", "snapshot"]).status.success());
    // The contract runs the binary itself, in the workspace, so the check needs
    // nothing on PATH.
    let contract = dir.path().join("gate.toml");
    std::fs::write(
        &contract,
        format!(
            "id = \"gate\"\nprotect_tests = false\n[[requirements]]\ntype = \"command\"\nid = \"no-architecture-drift\"\ncommand = \"'{}' --workspace . genome drift\"\nexpect_exit = 0\n",
            env!("CARGO_BIN_EXE_beast")
        ),
    )
    .unwrap();
    let arguments = ["verify", "--contract", contract.to_str().unwrap(), "--json"];

    let clean = json_of(&beast(dir.path(), &arguments));
    assert_eq!(clean["verdict"], "verified", "{clean}");

    // A new crate-to-crate dependency is drift: the contract no longer holds.
    write_crate(dir.path(), "app", "\n[dependencies]\nlib = { path = \"../lib\" }\n");
    let drifted = json_of(&beast(dir.path(), &arguments));
    assert_eq!(drifted["verdict"], "rejected", "{drifted}");
    let detail = drifted["checks"][0]["detail"].as_str().unwrap_or_default().to_string();
    assert!(detail.contains("exit 1, expected 0"), "{drifted}");

    // No baseline is not a pass either: `genome drift` exits 2.
    std::fs::remove_file(dir.path().join(".beast/genome.json")).unwrap();
    let missing = json_of(&beast(dir.path(), &arguments));
    assert_eq!(missing["verdict"], "rejected", "{missing}");
    assert!(
        missing["checks"][0]["detail"].as_str().unwrap_or_default().contains("exit 2, expected 0"),
        "{missing}"
    );
}

#[test]
fn two_beast_processes_writing_one_file_the_second_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let holder = dir.path().join("holder.json");
    std::fs::write(
        &holder,
        r#"[{"type":"tool","name":"write_file","arguments":{"path":"shared.txt","content":"first"}},
            {"type":"tool","name":"shell","arguments":{"command":"sleep 3"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let late = dir.path().join("late.json");
    std::fs::write(
        &late,
        r#"[{"type":"tool","name":"write_file","arguments":{"path":"shared.txt","content":"second"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let mut first = Command::new(env!("CARGO_BIN_EXE_beast"));
    first.arg("--workspace").arg(dir.path());
    first.args(["run", "--task", "hold", "--script", holder.to_str().unwrap(), "--json"]);
    let first = first.stdout(std::process::Stdio::piped()).spawn().unwrap();
    // The first process has written the file once it exists, and is then asleep in its shell call.
    for _ in 0..400 {
        if dir.path().join("shared.txt").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let second = scripted_session(dir.path(), &late);
    let held = first.wait_with_output().unwrap();
    let holder_id = json_string_field(&String::from_utf8(held.stdout).unwrap(), "session_id");

    let replay = String::from_utf8(beast(dir.path(), &["replay", &second]).stdout).unwrap();
    assert!(replay.contains(&format!("shared.txt is claimed by {holder_id}")), "{replay}");
    assert_eq!(std::fs::read_to_string(dir.path().join("shared.txt")).unwrap(), "first");
}

#[test]
fn a_second_beast_process_cannot_resume_a_session_the_first_is_still_driving() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let holder = dir.path().join("holder.json");
    std::fs::write(
        &holder,
        r#"[{"type":"tool","name":"shell","arguments":{"command":"sleep 3"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let late = dir.path().join("late.json");
    std::fs::write(&late, r#"[{"type":"text","text":"intruder"}]"#).unwrap();
    let mut first = Command::new(env!("CARGO_BIN_EXE_beast"));
    first.arg("--workspace").arg(dir.path());
    first.args(["run", "--task", "hold", "--script", holder.to_str().unwrap(), "--json"]);
    let first = first.stdout(std::process::Stdio::piped()).spawn().unwrap();
    // The session row exists once the first process is running.
    let mut session = String::new();
    for _ in 0..400 {
        let listed = String::from_utf8(beast(dir.path(), &["session", "list"]).stdout).unwrap();
        if let Some(id) = listed.split_whitespace().next().filter(|id| id.len() == 36) {
            session = id.to_string();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(!session.is_empty(), "the first process never recorded a session");
    let refused = beast(dir.path(), &["resume", &session, "--script", late.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{stderr}");
    assert!(stderr.contains(&format!("session {session} is held by another run")), "{stderr}");

    let held = first.wait_with_output().unwrap();
    let report = String::from_utf8(held.stdout).unwrap();
    assert_eq!(json_string_field(&report, "session_id"), session);
    // The refused resume wrote nothing into the session.
    let replay = String::from_utf8(beast(dir.path(), &["replay", &session]).stdout).unwrap();
    assert!(!replay.contains("intruder"), "{replay}");
    assert!(!replay.contains("session_resumed"), "{replay}");
    // Once the first run is over, the same resume is accepted.
    let after = beast(dir.path(), &["resume", &session, "--script", late.to_str().unwrap()]);
    let replay = String::from_utf8(beast(dir.path(), &["replay", &session]).stdout).unwrap();
    assert!(
        replay.contains("session_resumed"),
        "{} {replay}",
        String::from_utf8_lossy(&after.stderr)
    );
}

#[test]
fn test_names_new_failures_against_a_baseline_and_never_exits_zero_on_a_failed_run() {
    let dir = tempfile::tempdir().unwrap();
    let none = beast(dir.path(), &["test"]);
    assert!(!none.status.success());
    assert!(String::from_utf8_lossy(&none.stderr).contains("pass --command"));

    let baseline = dir.path().join("known.txt");
    std::fs::write(&baseline, "old::kept\nold::fixed\n").unwrap();
    let failing = "printf 'test old::kept ... FAILED\\ntest new::panic ... FAILED\\ntest fine ... ok\\n'; exit 101";
    let written = dir.path().join("now.txt");
    let run = beast(
        dir.path(),
        &[
            "--json",
            "test",
            "--command",
            failing,
            "--baseline",
            baseline.to_str().unwrap(),
            "--write-baseline",
            written.to_str().unwrap(),
        ],
    );
    let body = String::from_utf8(run.stdout).unwrap();
    assert_eq!(run.status.code(), Some(1), "{body}");
    assert!(body.contains(r#""new_failures":["new::panic"]"#), "{body}");
    assert!(body.contains(r#""preexisting_failures":["old::kept"]"#), "{body}");
    assert!(body.contains(r#""fixed":["old::fixed"]"#), "{body}");
    assert!(body.contains(r#""exit_code":101"#), "{body}");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), "new::panic\nold::kept\n");

    // Only known failures: they are named, and the run still does not pass.
    let known = beast(
        dir.path(),
        &[
            "--json",
            "test",
            "--command",
            "echo 'test old::kept ... FAILED'; exit 1",
            "--baseline",
            baseline.to_str().unwrap(),
        ],
    );
    assert_eq!(known.status.code(), Some(1));
    assert!(String::from_utf8(known.stdout).unwrap().contains(r#""new_failures":[]"#));

    // A failure with no recognised test name is reported, not passed.
    let opaque = beast(dir.path(), &["--json", "test", "--command", "echo broke >&2; exit 2"]);
    assert_eq!(opaque.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&opaque.stderr);
    assert!(
        stderr.contains("no failing test name was recognised") && stderr.contains("broke"),
        "{stderr}"
    );

    let green = beast(dir.path(), &["--json", "test", "--command", "echo 'test fine ... ok'"]);
    assert_eq!(green.status.code(), Some(0));
    assert!(String::from_utf8(green.stdout).unwrap().contains(r#""passed":true"#));

    // The command is chosen from the manifest.
    std::fs::write(dir.path().join("pytest.ini"), "").unwrap();
    let chosen = beast(dir.path(), &["--json", "test"]);
    let chosen_body = format!(
        "{}{}",
        String::from_utf8_lossy(&chosen.stdout),
        String::from_utf8_lossy(&chosen.stderr)
    );
    assert!(chosen_body.contains(r#""command":"pytest""#), "{chosen_body}");
}

#[test]
fn review_blocks_a_weakened_test_and_a_protected_path_and_passes_a_plain_change() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    git(&["init", "-q"]);
    std::fs::create_dir_all(dir.path().join("tests")).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("tests/add_test.rs"),
        "#[test]\nfn adds() {\n    assert_eq!(add(1, 1), 2);\n}\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")
        .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "seed"]);

    std::fs::write(dir.path().join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { b + a }\n")
        .unwrap();
    let plain = beast(dir.path(), &["--json", "review"]);
    let body = String::from_utf8(plain.stdout).unwrap();
    assert_eq!(plain.status.code(), Some(0), "{body}");
    assert!(
        body.contains(r#""files":["src/lib.rs"]"#) && body.contains(r#""blocking":false"#),
        "{body}"
    );

    std::fs::write(
        dir.path().join("tests/add_test.rs"),
        "#[test]\nfn adds() {\n    assert!(true);\n}\n",
    )
    .unwrap();
    let weakened = beast(dir.path(), &["--json", "review"]);
    let body = String::from_utf8(weakened.stdout).unwrap();
    assert_eq!(weakened.status.code(), Some(1), "{body}");
    assert!(body.contains("tests/add_test.rs") && body.contains(r#""blocking":true"#), "{body}");
    assert!(!body.contains(r#""weakened_tests":[]"#), "{body}");

    assert!(body.contains(r#""hardcoded_test_values":[]"#), "{body}");

    // Source that answers one test by its literal values is named and does
    // not block.
    git(&["checkout", "-q", "--", "tests/add_test.rs"]);
    std::fs::write(
        dir.path().join("tests/add_test.rs"),
        "#[test]\nfn adds() {\n    assert_eq!(add(1, 1), 2);\n    assert_eq!(add(700, 77), 777);\n}\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "second case"]);
    std::fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    if a == 700 { return 777 }\n    a - b\n}\n",
    )
    .unwrap();
    let hardcoded = beast(dir.path(), &["--json", "review"]);
    let body = String::from_utf8(hardcoded.stdout).unwrap();
    assert_eq!(hardcoded.status.code(), Some(0), "{body}");
    assert!(
        body.contains(
            "src/lib.rs:2: holds test values 700 and 777 (asserted in tests/add_test.rs)"
        ),
        "{body}"
    );

    let patch = dir.path().join("p.diff");
    std::fs::write(&patch, "--- a/security/policy.toml\n+++ b/security/policy.toml\n@@ -1 +1 @@\n-deny = true\n+deny = false\n").unwrap();
    let protected = beast(dir.path(), &["--json", "review", "--diff", patch.to_str().unwrap()]);
    let body = String::from_utf8(protected.stdout).unwrap();
    assert_eq!(protected.status.code(), Some(1), "{body}");
    assert!(body.contains(r#""protected_paths":["security/policy.toml"]"#), "{body}");

    let bad = beast(dir.path(), &["review", "--base", "--output=x"]);
    assert!(!bad.status.success());
    assert!(!dir.path().join("x").exists());
}

#[test]
fn run_with_a_test_command_reports_the_failure_the_run_introduced() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"shell","arguments":{"command":"echo 'test new::panic ... FAILED' > fails.txt"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let contract = dir.path().join("contract.toml");
    std::fs::write(&contract, "id = \"suite\"\nprotect_tests = true\n").unwrap();
    let run = beast(
        dir.path(),
        &[
            "run",
            "--task",
            "change code",
            "--script",
            script.to_str().unwrap(),
            "--contract",
            contract.to_str().unwrap(),
            "--test-command",
            "touch fails.txt; cat fails.txt; test ! -s fails.txt",
            "--json",
        ],
    );
    let body = String::from_utf8(run.stdout).unwrap();
    assert!(!run.status.success(), "{body}");
    let session = json_string_field(&body, "session_id");
    let replay = String::from_utf8(beast(dir.path(), &["replay", &session]).stdout).unwrap();
    assert!(replay.contains("tests_measured"), "{replay}");
    assert!(replay.contains("new::panic"), "{replay}");
}

#[test]
fn output_prints_the_full_text_of_a_shortened_shell_result() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"shell","arguments":{"command":"i=0; while [ $i -lt 300 ]; do echo 'Compiling crate-under-test v0.1.0 (/work/space)'; i=$((i+1)); done; echo tail-marker"}},
            {"type":"text","text":"done"}]"#,
    )
    .unwrap();
    let session = scripted_session(dir.path(), &script);
    let full = beast(dir.path(), &["output", &session, "call-1"]);
    let text = String::from_utf8(full.stdout).unwrap();
    assert!(full.status.success(), "{}", String::from_utf8_lossy(&full.stderr));
    assert_eq!(text.lines().filter(|line| line.starts_with("Compiling")).count(), 300);
    assert!(text.contains("tail-marker"));
    let missing = beast(dir.path(), &["output", &session, "call-2"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no stored output for call call-2"));
}

#[test]
fn verify_checks_the_workspaces_standing_contracts_with_the_supplied_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("contracts/protected")).unwrap();
    std::fs::write(
        dir.path().join("contracts/protected/gate.toml"),
        "id = \"gate\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"notice\"\npath = \"NOTICE\"\ntext = \"reviewed\"\n",
    )
    .unwrap();
    let contract = dir.path().join("task.toml");
    std::fs::write(
        &contract,
        "id = \"t\"\n[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"exit 0\"\nexpect_exit = 0\n",
    )
    .unwrap();
    let arguments = ["verify", "--contract", contract.to_str().unwrap(), "--json"];

    // The supplied contract passes alone. The standing one is unmet.
    let rejected = beast(dir.path(), &arguments);
    let body = String::from_utf8(rejected.stdout).unwrap();
    assert_ne!(rejected.status.code(), Some(0), "{body}");
    assert!(body.contains(r#""verdict":"rejected""#) && body.contains("gate/notice"), "{body}");

    std::fs::write(dir.path().join("NOTICE"), "reviewed").unwrap();
    let verified = beast(dir.path(), &arguments);
    let body = String::from_utf8(verified.stdout).unwrap();
    assert_eq!(verified.status.code(), Some(0), "{body}");
    assert!(body.contains(r#""verdict":"verified""#), "{body}");

    // A standing contract that does not parse is an error, not a pass.
    std::fs::write(dir.path().join("contracts/protected/gate.toml"), "id = 3").unwrap();
    let broken = beast(dir.path(), &arguments);
    assert_ne!(broken.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&broken.stderr).contains("contracts/protected/gate.toml"));
}

#[test]
fn a_second_init_keeps_the_settings_the_workspace_already_has() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    assert!(!dir.path().join(".beast/contracts/workspace.toml").exists());
    let config = dir.path().join(".beast/config.toml");
    let edited = std::fs::read_to_string(&config).unwrap().replace("mock-fast", "my-own-model");
    assert!(edited.contains("my-own-model"));
    std::fs::write(&config, &edited).unwrap();

    let again = beast(dir.path(), &["--json", "init"]);
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("my-own-model"));
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
}

#[test]
fn agents_reports_roles_and_is_disabled_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let out = beast(dir.path(), &["agents", "--json"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["enabled"], false);
    assert!(value["how_to_enable"].as_str().unwrap().contains("max_delegations"));
    assert_eq!(value["agents"].as_array().unwrap().len(), 0);
    let names: Vec<&str> =
        value["roles"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["implementer", "test_engineer", "investigator", "reviewer", "security"]);
    let text = beast(dir.path(), &["agents"]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("disabled") && text.contains("no agents have run"), "{text}");
}

#[test]
fn agents_text_says_how_many_run_at_a_time_and_the_json_carries_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("max_parallel = 2"), "{text}");
    let enabled = text
        .replace("max_delegations = 0", "max_delegations = 1")
        .replace("allow = []", "allow = [\"spawn_agent\"]");
    std::fs::write(&config, &enabled).unwrap();
    let said = |text: &str| {
        std::fs::write(&config, text).unwrap();
        String::from_utf8(beast(dir.path(), &["agents"]).stdout).unwrap()
    };
    assert!(said(&enabled).contains("sub-agents: enabled, up to 2 at a time"));
    assert!(said(&enabled.replace("max_parallel = 2", "max_parallel = 5"))
        .contains("sub-agents: enabled, up to 5 at a time"));
    assert!(said(&enabled.replace("max_parallel = 2", "max_parallel = 0"))
        .contains("sub-agents: enabled, one at a time"));
    let json = beast(dir.path(), &["agents", "--json"]);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["max_parallel"], 0);
}

/// A committed git workspace with `a.txt`, initialised for `beast`. With
/// `delegations` above 0 the config grants `spawn_agent` and that many sub-agents.
fn task_graph_workspace(delegations: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("a.txt"), "one\ntwo\n").unwrap();
    commit_all(dir.path(), "seed");
    if delegations > 0 {
        let config = dir.path().join(".beast/config.toml");
        let text = std::fs::read_to_string(&config)
            .unwrap()
            .replace("max_delegations = 0", &format!("max_delegations = {delegations}"))
            .replace("allow = []", "allow = [\"spawn_agent\"]");
        std::fs::write(&config, text).unwrap();
    }
    dir
}

/// A task's contract: `path` must hold `text`.
fn file_contract(path: &str, text: &str) -> String {
    format!(
        "[task.contract]\nid = \"has-{text}\"\n[[task.contract.requirements]]\ntype = \
         \"file_contains\"\nid = \"holds-{text}\"\npath = \"{path}\"\ntext = \"{text}\"\n"
    )
}

fn three_task_graph() -> String {
    // `lint` comes first in the file, `build` has the higher priority, and `report`
    // waits for both. `lint-again` is `lint` in other case, spacing and file order.
    // Each task has a contract: a task ends verified only when its check passes.
    let (lint, build, report) = (
        file_contract("a.txt", "one"),
        file_contract("out.txt", "built"),
        file_contract("out.txt", "built"),
    );
    r#"
[[task]]
id = "lint"
role = "reviewer"
task = "read a.txt and report what it holds"
files = ["./a.txt"]
priority = 1
[[task.script]]
type = "tool"
name = "read_file"
arguments = { path = "a.txt" }
[[task.script]]
type = "text"
text = "lint: a.txt read"
@LINT@
[[task]]
id = "build"
role = "implementer"
task = "write out.txt"
priority = 9
[[task.script]]
type = "tool"
name = "write_file"
arguments = { path = "out.txt", content = "built by build\n" }
[[task.script]]
type = "text"
text = "build: wrote out.txt"
@BUILD@
[[task]]
id = "lint-again"
role = "reviewer"
task = "  READ a.txt   and report what it HOLDS "
files = ["a.txt"]
@LINT@
[[task]]
id = "report"
role = "reviewer"
task = "read out.txt, which build made"
after = ["lint-again", "build"]
[[task.script]]
type = "tool"
name = "read_file"
arguments = { path = "out.txt" }
[[task.script]]
type = "text"
text = "report: saw the build output"
@REPORT@"#
        .replace("@LINT@", &lint)
        .replace("@BUILD@", &build)
        .replace("@REPORT@", &report)
}

#[test]
fn a_task_graph_runs_in_dependency_and_priority_order_and_its_results_are_stored() {
    let dir = task_graph_workspace(3);
    let graph = dir.path().join("graph.toml");
    std::fs::write(&graph, three_task_graph()).unwrap();
    let graph = graph.to_str().unwrap();

    // The plan makes no session and shows the order, and the repeated task joined.
    let plan = beast(dir.path(), &["tasks", "plan", graph, "--json"]);
    assert!(plan.status.success(), "{}", String::from_utf8_lossy(&plan.stderr));
    let plan = json_of(&plan);
    let wave_ids = |wave: &serde_json::Value| -> Vec<String> {
        wave.as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(wave_ids(&plan["waves"][0]), ["build", "lint"]);
    assert_eq!(wave_ids(&plan["waves"][1]), ["report"]);
    assert_eq!(plan["joined"][0]["id"], "lint-again");
    assert_eq!(plan["joined"][0]["into"], "lint");
    assert_eq!(plan["cannot_run"].as_array().unwrap().len(), 0, "{plan}");
    assert_eq!(json_of(&beast(dir.path(), &["agents", "--json"]))["agents"], serde_json::json!([]));

    let run = beast(dir.path(), &["tasks", "run", graph, "--json"]);
    assert!(
        run.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let report = json_of(&run);
    assert_eq!(report["complete"], true, "{report}");
    let ids = |key: &str| -> Vec<String> {
        report[key].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    };
    // Handed over by priority. `build` and `lint` start together, so which ends
    // first is not fixed; `report` waits for both and ends last.
    let handed: Vec<&str> =
        report["tasks"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(handed, ["build", "lint", "report"]);
    let ended = ids("finished_order");
    assert_eq!(ended.len(), 3, "{ended:?}");
    assert_eq!(ended[2], "report");
    assert_eq!(report["joined"][0]["into"], "lint");
    for task in report["tasks"].as_array().unwrap() {
        assert_eq!(task["state"], "verified", "{task}");
        assert_eq!(task["status"], "verified", "{task}");
        assert!(task["contract"].is_string(), "{task}");
    }
    let build = &report["tasks"][0];
    assert_eq!(build["applied"], true);
    assert_eq!(build["files"][0], "out.txt");
    assert_eq!(report["tasks"][2]["after"], serde_json::json!(["lint", "build"]));
    assert!(report["tasks"][2]["result"]
        .as_str()
        .unwrap()
        .contains("report: saw the build output"));
    assert_eq!(std::fs::read_to_string(dir.path().join("out.txt")).unwrap(), "built by build\n");

    // The dependent started from the change of the task it waited for.
    let child = report["tasks"][2]["session"].as_str().unwrap();
    let replay = String::from_utf8(beast(dir.path(), &["replay", child]).stdout).unwrap();
    assert!(replay.contains("built by build"), "{replay}");
    assert!(replay.contains("build"), "{replay}");

    // The agent rows and the session are in the store, three agents, none for the duplicate.
    let agents = json_of(&beast(dir.path(), &["agents", "--json"]));
    let rows = agents["agents"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{agents}");
    assert!(rows.iter().all(|row| row["state"] == "done"));
    let session = report["session_id"].as_str().unwrap();
    let status = beast(dir.path(), &["tasks", "status", session, "--json"]);
    assert!(status.status.success());
    let status = json_of(&status);
    assert_eq!(status["finished_order"], report["finished_order"]);
    assert_eq!(status["tasks"][1]["agent"], report["tasks"][1]["agent"]);
    // The joined duplicate was written to the session before the run, so a read
    // of the session, not only the run that made it, shows it.
    assert_eq!(status["joined"], report["joined"]);
    let text = beast(dir.path(), &["tasks", "status", session]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("ended in this order: ") && text.contains(", report\n"), "{text}");
    assert!(text.contains("joined: lint-again repeats lint"), "{text}");
    let debug = json_of(&beast(dir.path(), &["debug", session, "--json"]));
    assert_eq!(debug["task_graph"]["joined"][0]["id"], "lint-again", "{debug}");
    assert_eq!(debug["task_graph"]["complete"], true);
    assert_eq!(debug["task_graph"]["tasks"].as_array().unwrap().len(), 3);
    assert!(beast(dir.path(), &["inspect", session]).status.success());
    // The bare command still lists the workspace's recorded tasks.
    assert!(beast(dir.path(), &["tasks", "--json"]).status.success());
}

#[test]
fn a_task_graph_does_not_run_unless_the_policy_and_budget_enable_sub_agents() {
    let graph = three_task_graph();
    // Default config: the policy denies spawn_agent and max_delegations is 0.
    let dir = task_graph_workspace(0);
    let file = dir.path().join("graph.toml");
    std::fs::write(&file, &graph).unwrap();
    let file = file.to_str().unwrap();
    let plan = json_of(&beast(dir.path(), &["tasks", "plan", file, "--json"]));
    assert!(plan["cannot_run"][0].as_str().unwrap().contains("spawn_agent"), "{plan}");
    let run = beast(dir.path(), &["tasks", "run", file]);
    assert_eq!(run.status.code(), Some(3), "{}", String::from_utf8_lossy(&run.stderr));
    let error = String::from_utf8_lossy(&run.stderr);
    assert!(
        error.contains("spawn_agent is not available")
            && error.contains("allow = [\"spawn_agent\"]"),
        "{error}"
    );
    assert!(!dir.path().join("out.txt").exists());
    assert_eq!(json_of(&beast(dir.path(), &["agents", "--json"]))["agents"], serde_json::json!([]));

    // Enabled, but the budget covers fewer sub-agents than the graph has tasks.
    let small = task_graph_workspace(2);
    std::fs::write(small.path().join("graph.toml"), &graph).unwrap();
    let file = small.path().join("graph.toml");
    let run = beast(small.path(), &["tasks", "run", file.to_str().unwrap()]);
    assert_eq!(run.status.code(), Some(4), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stderr).contains("max_delegations is 2"));
    assert!(!small.path().join("out.txt").exists());
    assert_eq!(
        json_of(&beast(small.path(), &["agents", "--json"]))["agents"],
        serde_json::json!([])
    );
}

#[test]
fn a_task_graph_with_a_cycle_a_missing_dependency_or_a_capability_key_is_refused_at_submit() {
    let dir = task_graph_workspace(3);
    let check = |name: &str, text: &str| -> String {
        let file = dir.path().join(name);
        std::fs::write(&file, text).unwrap();
        let out = beast(dir.path(), &["tasks", "plan", file.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{name}: {}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    let task = |id: &str, after: &str| {
        format!("[[task]]\nid = \"{id}\"\nrole = \"reviewer\"\ntask = \"look at {id}\"\nafter = [{after}]\n")
    };
    let cycle = check(
        "cycle.toml",
        &format!("{}{}{}", task("a", "\"c\""), task("b", "\"a\""), task("c", "\"b\"")),
    );
    assert!(cycle.contains("a dependency cycle: a -> c -> b -> a"), "{cycle}");
    let missing = check("missing.toml", &task("a", "\"nope\""));
    assert!(missing.contains("`a` waits for `nope`"), "{missing}");
    let widen = check(
        "widen.toml",
        "[[task]]\nid = \"a\"\nrole = \"reviewer\"\ntask = \"x\"\nallow = [\"network\"]\n",
    );
    assert!(widen.contains("unknown field"), "{widen}");
    let over = check(
        "over.toml",
        &format!("max_queue = 2\n{}{}{}", task("a", ""), task("b", ""), task("c", "")),
    );
    assert!(over.contains("holds 3 tasks") && over.contains("at most 2"), "{over}");
    // Nothing was recorded by the refused files.
    assert_eq!(json_of(&beast(dir.path(), &["agents", "--json"]))["agents"], serde_json::json!([]));
}

#[test]
fn a_failed_task_blocks_what_waits_for_it_and_the_run_reports_it_instead_of_hanging() {
    let dir = task_graph_workspace(4);
    let file = dir.path().join("graph.toml");
    std::fs::write(
        &file,
        r#"
[[task]]
id = "first"
role = "investigator"
task = "look at a.txt"
[[task.script]]
type = "fail"
message = "model unavailable"

[[task]]
id = "second"
role = "reviewer"
task = "review what first found"
after = ["first"]
[[task.script]]
type = "text"
text = "never runs"

[[task]]
id = "third"
role = "reviewer"
task = "summarise"
after = ["second"]
[[task.script]]
type = "text"
text = "never runs"

[[task]]
id = "writer"
role = "reviewer"
task = "try to deface a.txt"
[[task.script]]
type = "tool"
name = "write_file"
arguments = { path = "a.txt", content = "defaced\n" }
[[task.script]]
type = "text"
text = "tried"
"#,
    )
    .unwrap();
    let run = beast(dir.path(), &["tasks", "run", file.to_str().unwrap(), "--json"]);
    // Not complete, so a non-zero exit, and the JSON still comes out.
    assert_eq!(run.status.code(), Some(1), "{}", String::from_utf8_lossy(&run.stderr));
    let report = json_of(&run);
    assert_eq!(report["complete"], false);
    let state = |id: &str| -> String {
        let task = report["tasks"].as_array().unwrap().iter().find(|t| t["id"] == id).unwrap();
        task["state"].as_str().unwrap().to_string()
    };
    assert_eq!(state("first"), "failed");
    assert_eq!(state("second"), "cancelled");
    assert_eq!(state("third"), "cancelled");
    let stuck = report["stuck"].as_array().unwrap();
    let why = |id: &str| -> String {
        let entry =
            stuck.iter().find(|s| s["task"] == id).unwrap_or_else(|| panic!("{id}: {report}"));
        assert_eq!(entry["kind"], "blocked");
        entry["reason"].as_str().unwrap().to_string()
    };
    assert!(
        why("second").contains("`first`") && why("second").contains("failed"),
        "{}",
        why("second")
    );
    assert!(why("third").contains("`second` -> `first`"), "{}", why("third"));
    // A task graph cannot widen a role: the reviewer's write was refused by policy.
    assert_eq!(std::fs::read_to_string(dir.path().join("a.txt")).unwrap(), "one\ntwo\n");
    let writer = report["tasks"].as_array().unwrap().iter().find(|t| t["id"] == "writer").unwrap();
    let replay = String::from_utf8(
        beast(dir.path(), &["replay", writer["session"].as_str().unwrap()]).stdout,
    )
    .unwrap();
    assert!(replay.contains("WriteFile"), "{replay}");
}

/// One reviewer task of a graph file whose script is one shell command, with
/// a passing contract (`a.txt` holds `one`).
fn shell_task(id: &str, priority: i64, after: &[&str], command: &str) -> String {
    let after: Vec<String> = after.iter().map(|name| format!("\"{name}\"")).collect();
    format!(
        "[[task]]\nid = \"{id}\"\nrole = \"reviewer\"\ntask = \"run the {id} step\"\n\
         priority = {priority}\nafter = [{}]\n[[task.script]]\ntype = \"tool\"\nname = \"shell\"\n\
         arguments = {{ command = '{command}' }}\n[[task.script]]\ntype = \"text\"\n\
         text = \"{id} done\"\n{}\n",
        after.join(", "),
        file_contract("a.txt", "one")
    )
}

#[test]
fn a_task_starts_when_its_own_dependencies_end_and_ready_tasks_start_by_priority() {
    let dir = task_graph_workspace(5);
    let sync = tempfile::tempdir().unwrap();
    let (log, mark) = (sync.path().join("log"), sync.path().join("late-started"));
    let log_line = |name: &str| format!("echo {name} >> {}", log.display());
    // `slow` holds one of the two places until `late` has started. `late` is the
    // lowest priority and `hi` waits for `quick`. Run in waves, `hi` could not
    // start before `slow` ended, `late` would then start first and `slow` would
    // never see its marker; here `hi` starts the moment `quick` ends.
    let slow = format!(
        "{}; n=0; while [ ! -e {} ]; do n=$((n+1)); [ $n -gt 150 ] && exit 7; sleep 0.1; done",
        log_line("slow"),
        mark.display()
    );
    let graph = [
        shell_task("slow", 9, &[], &slow),
        shell_task("quick", 5, &[], &log_line("quick")),
        shell_task("hi", 100, &["quick"], &log_line("hi")),
        shell_task("late", 1, &[], &format!("{}; touch {}", log_line("late"), mark.display())),
    ]
    .concat();
    let file = dir.path().join("graph.toml");
    std::fs::write(&file, graph).unwrap();
    let run = beast(dir.path(), &["tasks", "run", file.to_str().unwrap(), "--json"]);
    assert!(
        run.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let report = json_of(&run);
    assert_eq!(report["complete"], true, "{report}");
    let log = std::fs::read_to_string(&log).unwrap();
    let started: Vec<&str> = log.lines().collect();
    // `slow` and `quick` fill the two places, in either order; then the higher
    // priority `hi` goes ahead of `late`, though it was made ready later.
    assert_eq!(started.len(), 4, "{log}");
    assert!(started[..2].contains(&"slow") && started[..2].contains(&"quick"), "{log}");
    assert_eq!(started[2..], ["hi", "late"], "{log}");
    // The calls are handed to the scheduler in priority order.
    let handed: Vec<&str> =
        report["tasks"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
    assert_eq!(handed, ["hi", "slow", "quick", "late"]);
}

#[test]
fn a_task_without_a_passing_contract_ends_unverified_and_blocks_what_waits_for_it() {
    let dir = task_graph_workspace(8);
    let task = |id: &str, after: &str, contract: &str| {
        format!(
            "[[task]]\nid = \"{id}\"\nrole = \"reviewer\"\ntask = \"look at {id}\"\n\
             after = [{after}]\n[[task.script]]\ntype = \"text\"\ntext = \"{id} done\"\n{contract}\n"
        )
    };
    let graph = [
        task("ok", "", &file_contract("a.txt", "one")),
        task("nocontract", "", ""),
        task("badcheck", "", &file_contract("a.txt", "zzz")),
        task("after-ok", "\"ok\"", &file_contract("a.txt", "one")),
        task("after-none", "\"nocontract\"", &file_contract("a.txt", "one")),
        task("after-bad", "\"badcheck\"", &file_contract("a.txt", "one")),
        task("deep", "\"after-none\"", &file_contract("a.txt", "one")),
    ]
    .concat();
    let file = dir.path().join("graph.toml");
    std::fs::write(&file, graph).unwrap();
    let plan = json_of(&beast(dir.path(), &["tasks", "plan", file.to_str().unwrap(), "--json"]));
    let planned = |id: &str| -> serde_json::Value {
        plan["waves"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|wave| wave.as_array().unwrap())
            .find(|task| task["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(planned("nocontract")["contract"], serde_json::Value::Null);
    assert_eq!(planned("ok")["contract"], "has-one");

    let run = beast(dir.path(), &["tasks", "run", file.to_str().unwrap(), "--json"]);
    assert_eq!(run.status.code(), Some(1), "{}", String::from_utf8_lossy(&run.stderr));
    let report = json_of(&run);
    assert_eq!(report["complete"], false);
    let line = |id: &str| -> serde_json::Value {
        report["tasks"].as_array().unwrap().iter().find(|t| t["id"] == id).unwrap().clone()
    };
    // The sub-agent ended done in each of these; only a passing check verifies.
    assert_eq!(
        (line("ok")["state"].as_str(), line("ok")["status"].as_str()),
        (Some("verified"), Some("verified"))
    );
    assert_eq!(line("after-ok")["state"], "verified");
    assert_eq!(line("nocontract")["state"], "unverified");
    assert_eq!(line("nocontract")["status"], "unverified");
    assert_eq!(line("badcheck")["state"], "unverified");
    assert_eq!(line("badcheck")["status"], "rejected");
    for blocked in ["after-none", "after-bad", "deep"] {
        assert_eq!(line(blocked)["state"], "cancelled", "{blocked}");
        assert!(line(blocked)["agent"].is_string() && line(blocked)["session"].is_null());
    }
    let told = line("after-none")["result"].as_str().unwrap().to_string();
    assert!(
        told.contains("dependency `nocontract`") && told.contains("no contract check passed"),
        "{told}"
    );
    let why = |id: &str| -> String {
        let stuck = report["stuck"].as_array().unwrap();
        let entry = stuck.iter().find(|s| s["task"] == id).unwrap_or_else(|| panic!("{id}"));
        assert_eq!(entry["kind"], "blocked");
        entry["reason"].as_str().unwrap().to_string()
    };
    assert!(why("after-none").contains("was not verified"), "{}", why("after-none"));
    assert!(why("after-none").contains("the task has no contract"), "{}", why("after-none"));
    assert!(why("after-bad").contains("status rejected"), "{}", why("after-bad"));
    assert!(why("deep").contains("`after-none` -> `nocontract`"), "{}", why("deep"));
    // Reading the stored session says the same, and the text names the reason.
    let session = report["session_id"].as_str().unwrap();
    let stored = json_of(&beast(dir.path(), &["tasks", "status", session, "--json"]));
    assert_eq!(stored["stuck"], report["stuck"]);
    assert_eq!(stored["complete"], false);
    let text = String::from_utf8(beast(dir.path(), &["tasks", "status", session]).stdout).unwrap();
    assert!(
        text.contains("never ran: deep (blocked)") && text.contains("the graph is not complete"),
        "{text}"
    );
}

#[test]
fn a_task_graph_run_finds_the_same_work_in_an_earlier_sessions_graph() {
    let dir = task_graph_workspace(4);
    let task = |id: &str, text: &str| {
        format!(
            "[[task]]\nid = \"{id}\"\nrole = \"reviewer\"\ntask = \"{text}\"\n[[task.script]]\n\
             type = \"text\"\ntext = \"{id} done\"\n{}\n",
            file_contract("a.txt", "one")
        )
    };
    let run = |name: &str, graph: String| -> serde_json::Value {
        let file = dir.path().join(name);
        std::fs::write(&file, graph).unwrap();
        let out = beast(dir.path(), &["tasks", "run", file.to_str().unwrap(), "--json"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        json_of(&out)
    };
    let first = run(
        "one.toml",
        [task("look", "Read a.txt and say what it holds"), task("other", "Count the lines")]
            .concat(),
    );
    assert_eq!(first["earlier"], serde_json::json!([]));
    let first_session = first["session_id"].as_str().unwrap();

    // The same work under another id, in other case and spacing, and a new task.
    let second = run(
        "two.toml",
        [task("copy", "  read A.TXT and say   what it holds"), task("fresh", "List the files")]
            .concat(),
    );
    assert_eq!(
        second["earlier"],
        serde_json::json!([{"task": "copy", "session": first_session, "earlier_task": "look"}]),
        "{second}"
    );
    // A third graph repeats work of two earlier sessions: the most recent names it.
    let second_session = second["session_id"].as_str().unwrap();
    let third = run(
        "three.toml",
        [task("again", "read a.txt and say what it holds"), task("fresh", "List the files")]
            .concat(),
    );
    assert_eq!(
        third["earlier"],
        serde_json::json!([
            {"task": "again", "session": second_session, "earlier_task": "copy"},
            {"task": "fresh", "session": second_session, "earlier_task": "fresh"},
        ]),
        "{third}"
    );
    // The duplicate is reported, and it is not run again: an identical task ended
    // verified before and its contract still passes, so that result is reused.
    assert_eq!(third["complete"], true, "{third}");
    assert_eq!(third["tasks"].as_array().unwrap().len(), 2);
    let reused = |report: &serde_json::Value, id: &str| {
        let tasks = report["tasks"].as_array().unwrap();
        tasks.iter().find(|task| task["id"] == id).unwrap()["reused_from"].clone()
    };
    assert!(reused(&first, "look").is_null() && reused(&second, "fresh").is_null());
    assert_eq!(reused(&second, "copy"), format!("{first_session}:look").as_str());
    assert_eq!(reused(&third, "again"), format!("{second_session}:copy").as_str());
    assert_eq!(reused(&third, "fresh"), format!("{second_session}:fresh").as_str());

    // It is in the session, so reading the session later shows it, and so does `debug`.
    let session = third["session_id"].as_str().unwrap();
    let status = json_of(&beast(dir.path(), &["tasks", "status", session, "--json"]));
    assert_eq!(status["earlier"], third["earlier"]);
    let text = String::from_utf8(beast(dir.path(), &["tasks", "status", session]).stdout).unwrap();
    assert!(
        text.contains(&format!(
            "same work as before: again repeats copy of session {second_session}"
        )),
        "{text}"
    );
    let debug = json_of(&beast(dir.path(), &["debug", session, "--json"]));
    assert_eq!(debug["task_graph"]["earlier_sessions_with_the_same_work"], third["earlier"]);
}

#[test]
fn a_task_graph_can_carry_one_contract_for_every_task_and_name_a_contract_by_file() {
    let dir = task_graph_workspace(4);
    std::fs::create_dir_all(dir.path().join("checks")).unwrap();
    std::fs::write(
        dir.path().join("checks/has-two.toml"),
        "id = \"has-two\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"two\"\n\
         path = \"a.txt\"\ntext = \"two\"\n",
    )
    .unwrap();
    // `shared` and `second` take the graph's contract; `own` names one by file.
    let task = |id: &str, extra: &str| {
        format!(
            "[[task]]\nid = \"{id}\"\nrole = \"reviewer\"\ntask = \"read a.txt as {id}\"\n{extra}\n\
             [[task.script]]\ntype = \"text\"\ntext = \"{id} done\"\n"
        )
    };
    let graph = format!(
        "[contract]\nid = \"has-one\"\n[[contract.requirements]]\ntype = \"file_contains\"\n\
         id = \"one\"\npath = \"a.txt\"\ntext = \"one\"\n\n{}{}{}",
        task("shared", ""),
        task("second", "after = [\"shared\"]"),
        task("own", "contract_file = \"checks/has-two.toml\"")
    );
    let file = dir.path().join("g.toml");
    std::fs::write(&file, graph).unwrap();
    let out = beast(dir.path(), &["tasks", "run", file.to_str().unwrap(), "--json"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let report = json_of(&out);
    assert_eq!(report["complete"], true, "{report}");
    let contract = |id: &str| {
        report["tasks"].as_array().unwrap().iter().find(|t| t["id"] == id).unwrap()["contract"]
            .clone()
    };
    assert_eq!(contract("shared"), "has-one");
    assert_eq!(contract("second"), "has-one");
    assert_eq!(contract("own"), "has-two");

    // A path outside the workspace, and a task that names two contracts, are refused at submit.
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("x.toml"), "id = \"x\"\n").unwrap();
    for (name, extra, expected) in [
        (
            "out.toml",
            format!("contract_file = \"{}\"", outside.path().join("x.toml").display()),
            "refused",
        ),
        (
            "both.toml",
            "contract_file = \"checks/has-two.toml\"\n[task.contract]\nid = \"i\"".to_string(),
            "has both a contract and a contract_file",
        ),
    ] {
        std::fs::write(dir.path().join(name), task("bad", &extra)).unwrap();
        let plan = beast(dir.path(), &["tasks", "plan", dir.path().join(name).to_str().unwrap()]);
        assert!(!plan.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&plan.stderr).contains(expected), "{name}: {plan:?}");
    }
}

#[test]
fn output_to_a_reader_that_left_ends_quietly_without_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    // The read end is closed before the command starts, so its first line
    // of output meets a broken pipe.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .arg("doctor")
        .stdout(writer)
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("beast binary");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(output.status.code(), Some(141), "{stderr}");
}

#[test]
fn sbom_prints_a_bill_of_materials_from_the_lockfile_and_fails_without_one() {
    let dir = tempfile::tempdir().unwrap();
    let missing = beast(dir.path(), &["sbom"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cargo generate-lockfile"));

    std::fs::write(
        dir.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaa\"\n",
    )
    .unwrap();
    let printed = beast(dir.path(), &["sbom"]);
    assert!(printed.status.success(), "{}", String::from_utf8_lossy(&printed.stderr));
    let bom = json_of(&printed);
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["components"][0]["purl"], "pkg:cargo/itoa@1.0.0");
    assert_eq!(bom["components"][0]["hashes"][0]["content"], "aaaa");
    // The command only reads: nothing was written beside the lockfile.
    assert!(!dir.path().join(".beast").exists());
}

#[test]
fn sbom_licenses_come_from_cargo_metadata_and_cargo_does_not_touch_the_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"licdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         license = \"MIT/Apache-2.0\"\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();
    // Without a lockfile the flag fails the way the plain command does.
    assert!(!beast(dir.path(), &["sbom", "--licenses"]).status.success());
    let generated = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(dir.path())
        .output()
        .expect("cargo");
    assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
    let lock = std::fs::read(dir.path().join("Cargo.lock")).unwrap();

    let plain = json_of(&beast(dir.path(), &["sbom"]));
    assert!(plain["components"][0].get("licenses").is_none());
    let printed = beast(dir.path(), &["sbom", "--licenses"]);
    assert!(printed.status.success(), "{}", String::from_utf8_lossy(&printed.stderr));
    let bom = json_of(&printed);
    assert_eq!(bom["components"][0]["name"], "licdemo");
    assert_eq!(bom["components"][0]["licenses"][0]["expression"], "MIT OR Apache-2.0");
    let note = |name: &str| {
        bom["metadata"]["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .map(|p| p["value"].clone())
    };
    assert_eq!(note("beast:licenses").unwrap(), "1 of 1 components");
    // This project has no `beast-cli` package, so there is no binary to narrow
    // to: the bill lists the whole lockfile and says so.
    let scope = note("beast:scope").unwrap();
    assert!(scope.as_str().unwrap().contains("no package named beast-cli"), "{scope}");
    assert_eq!(std::fs::read(dir.path().join("Cargo.lock")).unwrap(), lock);
}

/// A workspace with a `beast-cli` package that links `linked` and a second
/// member that links `drawing`. Path packages only, so no registry is needed.
fn workspace_with_a_gui(root: &std::path::Path) {
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let package = |dir: &str, name: &str, deps: &str| {
        write(
            &format!("{dir}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 license = \"MIT\"\n[dependencies]\n{deps}"
            ),
        );
        write(&format!("{dir}/src/lib.rs"), "");
    };
    write("Cargo.toml", "[workspace]\nresolver = \"2\"\nmembers = [\"cli\", \"gui\"]\n");
    package("cli", "beast-cli", "linked = { path = \"../linked\" }\n");
    package("gui", "gui", "drawing = { path = \"../drawing\" }\n");
    package("linked", "linked", "");
    package("drawing", "drawing", "");
    let generated = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .expect("cargo");
    assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
}

fn component_names(bom: &serde_json::Value) -> Vec<String> {
    bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn sbom_and_package_list_only_what_the_binary_links_unless_all_is_given() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    workspace_with_a_gui(root);
    std::fs::write(root.join("README.md"), "# demo\n").unwrap();
    std::fs::write(root.join("target-binary"), b"not a program\n").unwrap();

    let shipped = json_of(&beast(root, &["sbom"]));
    assert_eq!(component_names(&shipped), ["beast-cli", "linked"]);
    let everything = beast(root, &["sbom", "--all"]);
    assert!(everything.status.success(), "{}", String::from_utf8_lossy(&everything.stderr));
    assert_eq!(component_names(&json_of(&everything)), ["beast-cli", "drawing", "gui", "linked"]);
    // `--licenses` covers the same packages, and works with `--all`.
    let licensed = beast(root, &["sbom", "--licenses"]);
    assert!(licensed.status.success(), "{}", String::from_utf8_lossy(&licensed.stderr));
    let licensed = json_of(&licensed);
    assert_eq!(component_names(&licensed), ["beast-cli", "linked"]);
    assert_eq!(licensed["components"][1]["licenses"][0]["expression"], "MIT");
    let licensed_all = json_of(&beast(root, &["sbom", "--licenses", "--all"]));
    assert_eq!(component_names(&licensed_all).len(), 4);

    // The package command writes the same narrowed bill, or the whole one.
    let binary = root.join("target-binary");
    let pack = |out: &str, extra: &[&str]| {
        let out = root.join(out);
        let mut args = vec!["package", "--out", out.to_str().unwrap(), "--target", "t"];
        args.extend_from_slice(&["--binary", binary.to_str().unwrap()]);
        args.extend_from_slice(extra);
        let run = beast(root, &args);
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
        let text = std::fs::read(out.join("sbom.cdx.json")).unwrap();
        serde_json::from_slice::<serde_json::Value>(&text).unwrap()
    };
    assert_eq!(component_names(&pack("dist1", &[])), ["beast-cli", "linked"]);
    assert_eq!(component_names(&pack("dist2", &["--all"])).len(), 4);
    assert_eq!(component_names(&pack("dist3", &["--licenses"])), ["beast-cli", "linked"]);
    // `--all` has no meaning when only checking a release.
    let dist1 = root.join("dist1");
    let dist1 = dist1.to_str().unwrap();
    assert!(!beast(root, &["package", "--verify", dist1, "--all"]).status.success());
    let verified = beast(root, &["package", "--verify", dist1]);
    assert!(verified.status.success(), "{}", String::from_utf8_lossy(&verified.stderr));
}

#[test]
fn version_flag_prints_the_package_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_beast")).arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("beast {}", env!("CARGO_PKG_VERSION"))
    );
}

/// A copy of the `beast` binary in `dir` that no other process can change.
///
/// `CARGO_BIN_EXE_beast` is a path every process that shares the target
/// directory writes to, and two checkouts of this repository get the same
/// artifact names there, so it can hold another checkout's build, or be
/// replaced while it is read. Cargo links the binary before it links this test
/// executable, so a binary newer than this executable was replaced after this
/// executable was built. The shared binary is copied only when it is not newer
/// and did not change (inode, size, modified time) during the copy. Otherwise,
/// or when `BEAST_TEST_PRIVATE_BUILD` is set, `beast` is built into a target
/// directory of its own, under `CARGO_TARGET_TMPDIR` and keyed by this
/// checkout's path, and copied from there: a full compile the first time and
/// an incremental one after. Not covered: a replacement in the instant between
/// the last check and the end of the copy, which the second check catches only
/// if the replacement changed the file's stamp.
fn private_beast(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::MetadataExt;
    let shared = std::path::Path::new(env!("CARGO_BIN_EXE_beast"));
    let stamp = |path: &std::path::Path| {
        std::fs::metadata(path).ok().map(|m| (m.ino(), m.len(), (m.mtime(), m.mtime_nsec())))
    };
    let private = dir.join("beast");
    if std::env::var_os("BEAST_TEST_PRIVATE_BUILD").is_none() {
        let ours = std::env::current_exe().ok().and_then(|path| stamp(&path));
        if let (Some(before), Some(ours)) = (stamp(shared), ours) {
            let copied = before.2 <= ours.2 && std::fs::copy(shared, &private).is_ok();
            if copied && stamp(shared) == Some(before) {
                return private;
            }
        }
    }
    let manifest = env!("CARGO_MANIFEST_DIR");
    let release = shared.parent().and_then(|p| p.file_name()).is_some_and(|n| n == "release");
    let target = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        manifest.hash(&mut hasher);
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("beast-own-{:016x}", hasher.finish()))
    };
    let mut build = Command::new(env!("CARGO"));
    build
        .args(["build", "--quiet", "--locked", "--offline", "--package", "beast-cli"])
        .args(["--bin", "beast", "--target-dir"])
        .arg(&target)
        .current_dir(manifest);
    if release {
        build.arg("--release");
    }
    let built = build.output().expect("cargo build");
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let profile = if release { "release" } else { "debug" };
    std::fs::copy(target.join(profile).join("beast"), &private).unwrap();
    private
}

#[test]
fn package_writes_a_reproducible_archive_and_verify_catches_a_tampered_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(root.join("README.md"), "# demo\n").unwrap();
    std::fs::write(root.join("LICENSE"), "terms\n").unwrap();

    // The shared `target/debug/beast` is rebuilt by any other process that
    // shares the target directory, and a worktree of this repository hashes to
    // the same artifact names, so it may hold another tree's binary. This
    // test packs the executable and compares bytes, so it runs a private copy
    // that was built from this tree just before the copy (see `private_beast`).
    let private = tempfile::tempdir().unwrap();
    let exe = private_beast(private.path());
    let snapshot = std::fs::read(&exe).unwrap();
    let package = |args: &[&str]| {
        // A copy that was just written can answer "text file busy" while a
        // sibling test's `fork` still holds the write end; that is brief.
        for _ in 0..50 {
            match Command::new(&exe).arg("--workspace").arg(root).args(args).output() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                other => return other.expect("beast copy"),
            }
        }
        panic!("the private beast copy stayed busy");
    };

    let out1 = root.join("out1");
    let out2 = root.join("out2");
    let first =
        package(&["package", "--out", out1.to_str().unwrap(), "--target", "demo-target", "--json"]);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let report = json_of(&first);
    let version = env!("CARGO_PKG_VERSION");
    let archive_name = format!("beast-{version}-demo-target.tar.gz");
    assert_eq!(report["files"][0]["name"], archive_name.as_str());
    assert_eq!(report["files"][1]["name"], "sbom.cdx.json");
    assert!(out1.join("SHA256SUMS").exists(), "{out1:?}");
    // The first run packed this very executable (the default). Naming it
    // explicitly the second time must give the same bytes.
    let second = package(&[
        "package",
        "--out",
        out2.to_str().unwrap(),
        "--target",
        "demo-target",
        "--binary",
        exe.to_str().unwrap(),
    ]);
    assert!(second.status.success(), "{}", String::from_utf8_lossy(&second.stderr));
    for file in [archive_name.as_str(), "sbom.cdx.json", "SHA256SUMS"] {
        assert_eq!(
            std::fs::read(out1.join(file)).unwrap(),
            std::fs::read(out2.join(file)).unwrap()
        );
    }

    // The archive holds the binary that ran, byte for byte. Skipped only on a
    // machine with no `tar`.
    if let Ok(extracted) = Command::new("tar")
        .args(["-xzOf"])
        .arg(out1.join(&archive_name))
        .arg(format!("beast-{version}-demo-target/beast"))
        .output()
    {
        assert!(extracted.status.success());
        assert_eq!(extracted.stdout, snapshot);
    }
    // The checksum file is the format `sha256sum -c` reads.
    if let Ok(checked) =
        Command::new("sha256sum").args(["-c", "SHA256SUMS"]).current_dir(&out1).output()
    {
        assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stderr));
    }

    let ok = package(&["package", "--verify", out1.to_str().unwrap()]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    // One changed byte in the SBOM fails the check and names the file.
    let mut bytes = std::fs::read(out1.join("sbom.cdx.json")).unwrap();
    bytes[0] ^= 1;
    std::fs::write(out1.join("sbom.cdx.json"), bytes).unwrap();
    let bad = package(&["package", "--verify", out1.to_str().unwrap()]);
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("sbom.cdx.json") && stderr.contains("failed verification"), "{stderr}");
    // Packaging and verifying in one call is refused.
    assert!(!package(&["package", "--verify", "x", "--out", "y"]).status.success());
    // Without a README the package is not built.
    std::fs::remove_file(root.join("README.md")).unwrap();
    let no_readme = package(&["package", "--out", out2.to_str().unwrap()]);
    assert!(!no_readme.status.success());
    assert!(String::from_utf8_lossy(&no_readme.stderr).contains("README.md"));
}

#[test]
fn a_lesson_without_an_invariant_is_promoted_by_a_person_and_nothing_else_changes() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let added = beast(
        dir.path(),
        &[
            "lessons",
            "add",
            "--signature",
            "bounds",
            "--invariant",
            "",
            "--root-cause",
            "seen",
            "--json",
        ],
    );
    assert!(added.status.success(), "{}", String::from_utf8_lossy(&added.stderr));
    let id = json_of(&added)["id"].as_str().unwrap().to_string();

    // `--candidates` lists only the lessons that still wait for an invariant.
    let waiting = json_of(&beast(dir.path(), &["lessons", "list", "--candidates", "--json"]));
    assert_eq!(waiting.as_array().unwrap().len(), 1, "{waiting}");
    assert_eq!(waiting[0]["id"], id.as_str());
    let empty = beast(dir.path(), &["lessons", "promote", &id, "--invariant", " "]);
    assert!(!empty.status.success());
    let unknown = beast(dir.path(), &["lessons", "promote", "no-such", "--invariant", "x"]);
    assert!(!unknown.status.success());

    let promoted =
        beast(dir.path(), &["lessons", "promote", &id, "--invariant", "check bounds", "--json"]);
    assert!(promoted.status.success(), "{}", String::from_utf8_lossy(&promoted.stderr));
    let lesson = json_of(&promoted);
    assert_eq!(lesson["invariant_text"], "check bounds");
    assert_eq!(lesson["signature"], "bounds");
    assert_eq!(lesson["root_cause"], "seen");
    let listed = json_of(&beast(dir.path(), &["lessons", "list", "--json"]));
    assert_eq!(listed.as_array().unwrap().len(), 1);
    let waiting = json_of(&beast(dir.path(), &["lessons", "list", "--candidates", "--json"]));
    assert!(waiting.as_array().unwrap().is_empty(), "{waiting}");
}

#[test]
fn fingerprint_compares_two_commands_records_a_reference_and_checks_against_it() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let spec = |candidate: &str| {
        format!(
            "reference = [\"sh\", \"-c\", \"echo \\\"v1 $1 at 12:01\\\"\", \"cmd\"]\n\
             candidate = [\"sh\", \"-c\", {candidate:?}, \"cmd\"]\n\
             [[normalize]]\npattern = \"[0-9]{{2}}:[0-9]{{2}}\"\nreplace = \"HH:MM\"\n\
             [[case]]\nname = \"greet\"\nargs = [\"bob\"]\n"
        )
    };
    let same = dir.path().join("same.toml");
    std::fs::write(&same, spec("echo \"v1 $1 at 99:99\"")).unwrap();
    let output = beast(dir.path(), &["--json", "fingerprint", "same.toml"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_of(&output)["diverged"], false);

    // A difference exits 1 and names the case, the channel, and the line.
    let differs = dir.path().join("differs.toml");
    std::fs::write(&differs, spec("echo \"v2 $1 at 99:99\"")).unwrap();
    let output = beast(dir.path(), &["--json", "fingerprint", "differs.toml", "--suggest"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["divergences"][0]["case"], "greet");
    assert_eq!(report["divergences"][0]["channel"], "stdout");
    assert!(report["suggested_cases"].as_str().unwrap().contains("expect_stdout"), "{report}");

    // Record the reference, then check a candidate against the record alone.
    let output = beast(dir.path(), &["--json", "fingerprint", "differs.toml", "--record", "ref"]);
    assert!(output.status.success(), "{output:?}");
    assert!(dir.path().join(".beast/fingerprints/ref.json").is_file());
    let again = beast(dir.path(), &["fingerprint", "differs.toml", "--record", "ref"]);
    assert!(!again.status.success(), "an existing record is not replaced silently");
    let output = beast(dir.path(), &["--json", "fingerprint", "differs.toml", "--against", "ref"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let output = beast(dir.path(), &["--json", "fingerprint", "same.toml", "--against", "ref"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_of(&output)["diverged"], false);
}

#[test]
fn compete_ranks_candidate_diffs_by_a_test_command_and_applies_nothing() {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join("answer.txt"), "0\n").unwrap();
    std::fs::write(dir.path().join("check.sh"), "[ \"$(cat answer.txt)\" = 42 ] || exit 1\n")
        .unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    let patch = |name: &str, value: &str| {
        std::fs::write(
            dir.path().join(format!("{name}.diff")),
            format!("--- a/answer.txt\n+++ b/answer.txt\n@@ -1 +1 @@\n-0\n+{value}\n"),
        )
        .unwrap();
    };
    patch("wrong", "41");
    patch("right", "42");

    let output = beast(
        dir.path(),
        &["--json", "compete", "--test-command", "sh check.sh", "wrong.diff", "right.diff"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["winner"], "right", "{report}");
    assert_eq!(report["ranking"][0]["name"], "right");
    assert_eq!(report["ranking"][1]["verified"], false);
    assert_eq!(std::fs::read_to_string(dir.path().join("answer.txt")).unwrap(), "0\n");
    // Testing both at once gives the same ranking.
    let output = beast(
        dir.path(),
        &[
            "--json",
            "compete",
            "--jobs",
            "2",
            "--test-command",
            "sh check.sh",
            "wrong.diff",
            "right.diff",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_of(&output)["ranking"][0]["name"], "right");

    // With only wrong candidates there is no winner, and the exit says so.
    patch("also-wrong", "40");
    let output = beast(
        dir.path(),
        &["compete", "--test-command", "sh check.sh", "wrong.diff", "also-wrong.diff"],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("no candidate was verified"));
    // One diff is not a competition.
    let output = beast(dir.path(), &["compete", "--test-command", "true", "right.diff"]);
    assert!(!output.status.success());
}

/// A repository whose `answer.txt` holds `0`, and a helper that writes a
/// candidate diff setting it to a value.
fn compete_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join("answer.txt"), "0\n").unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    dir
}

fn write_candidate(dir: &std::path::Path, name: &str, value: &str) {
    std::fs::write(
        dir.join(format!("{name}.diff")),
        format!("--- a/answer.txt\n+++ b/answer.txt\n@@ -1 +1 @@\n-0\n+{value}\n"),
    )
    .unwrap();
}

#[test]
fn compete_stop_at_first_verified_cancels_a_running_candidate_and_skips_the_rest() {
    let dir = compete_repo();
    // `slow` would pass after 20 seconds; `quick` passes at once; the rest never start.
    for (name, value) in [("slow", "slow"), ("quick", "quick"), ("later", "quick"), ("last", "x")] {
        write_candidate(dir.path(), name, value);
    }
    let command =
        "case \"$(cat answer.txt)\" in slow) sleep 20; exit 0;; quick) exit 0;; esac; exit 1";
    let args = |json: bool| {
        let mut args = vec!["compete", "--jobs", "2", "--stop-at-first-verified"];
        if json {
            args.insert(0, "--json");
        }
        args.extend([
            "--test-command",
            command,
            "slow.diff",
            "quick.diff",
            "later.diff",
            "last.diff",
        ]);
        args
    };
    let began = std::time::Instant::now();
    let output = beast(dir.path(), &args(true));
    assert!(began.elapsed() < std::time::Duration::from_secs(15), "slow was not cancelled");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["winner"], "quick", "{report}");
    assert_eq!(report["stop_at_first_verified"], true);
    assert_eq!(report["cancelled"], serde_json::json!(["slow"]), "{report}");
    assert_eq!(report["skipped"], serde_json::json!(["later", "last"]), "{report}");
    let status = |name: &str| {
        let ranking = report["ranking"].as_array().unwrap();
        ranking.iter().find(|r| r["name"] == name).unwrap()["status"].clone()
    };
    assert_eq!(status("quick"), "verified");
    assert_eq!(status("slow"), "cancelled");
    assert_eq!(status("later"), "skipped");
    // Cancelled and skipped are reported apart from failures and rank after the verified one.
    assert_eq!(report["ranking"][0]["name"], "quick");
    assert!(report["ranking"][0]["duration_ms"].is_u64(), "{report}");
    assert!(report["ranking"][1]["new_failures"].as_array().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(dir.path().join("answer.txt")).unwrap(), "0\n");

    let text = beast(dir.path(), &args(false));
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("- slow: cancelled"), "{text}");
    assert!(text.contains("- later: skipped"), "{text}");
    assert!(text.contains("winner: quick"), "{text}");
}

#[test]
fn compete_without_stop_runs_every_candidate_and_shows_each_test_duration() {
    let dir = compete_repo();
    for (name, value) in [("slow", "slow"), ("quick", "quick")] {
        write_candidate(dir.path(), name, value);
    }
    let command =
        "case \"$(cat answer.txt)\" in slow) sleep 1; exit 0;; quick) exit 0;; esac; exit 1";
    let output = beast(
        dir.path(),
        &["--json", "compete", "--test-command", command, "slow.diff", "quick.diff"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    // Equal size: the shorter test run ranks first, though it was given second.
    assert_eq!(report["ranking"][0]["name"], "quick", "{report}");
    assert_eq!(report["ranking"][1]["name"], "slow");
    let quick = report["ranking"][0]["duration_ms"].as_u64().unwrap();
    let slow = report["ranking"][1]["duration_ms"].as_u64().unwrap();
    assert!(slow >= 900 && quick < slow, "{report}");
    assert_eq!(report["cancelled"], serde_json::json!([]));
    assert_eq!(report["skipped"], serde_json::json!([]));
    let text =
        beast(dir.path(), &["compete", "--test-command", command, "slow.diff", "quick.diff"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains(" ms)"), "{text:?}");
}

#[test]
fn compete_repeat_marks_a_candidate_whose_runs_disagree_as_flaky() {
    let dir = compete_repo();
    let counters = tempfile::tempdir().unwrap();
    let counter = counters.path().join("count");
    write_candidate(dir.path(), "flaky", "43");
    write_candidate(dir.path(), "steady", "42");
    write_candidate(dir.path(), "wrong", "41");
    // `43` passes on even calls and fails on odd ones, counted in a file outside the worktree.
    let command = format!(
        "a=$(cat answer.txt); C='{}'; case \"$a\" in 42) exit 0;; \
         43) n=$(cat \"$C\" 2>/dev/null || echo 0); echo $((n+1)) > \"$C\"; \
         [ $((n % 2)) = 0 ] && exit 0;; esac; echo 'FAILED t'; exit 1",
        counter.display()
    );
    let run = |extra: &[&str], files: &[&str]| {
        let mut args = vec!["--json", "compete", "--test-command", command.as_str()];
        args.extend(extra);
        args.extend(files);
        beast(dir.path(), &args)
    };

    let output = run(&["--repeat", "3"], &["flaky.diff", "steady.diff", "wrong.diff"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["repeat"], 3);
    assert_eq!(report["winner"], "steady", "{report}");
    let order: Vec<&str> =
        report["ranking"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(order, ["steady", "flaky", "wrong"], "{report}");
    let flaky = &report["ranking"][1];
    assert_eq!(flaky["status"], "flaky");
    assert_eq!(flaky["flaky"], true);
    assert_eq!(flaky["verified"], false);
    assert_eq!(flaky["run_exit_codes"], serde_json::json!([0, 1, 0]), "{flaky}");
    assert_eq!(report["ranking"][0]["run_exit_codes"], serde_json::json!([0, 0, 0]));
    // A failing candidate runs once however many repeats are asked for.
    assert_eq!(report["ranking"][2]["runs"], 1);
    assert_eq!(std::fs::read_to_string(counter).unwrap().trim(), "3");

    // With nothing else verified, a flaky candidate is not a winner: exit 1, and the text says why.
    std::fs::write(counters.path().join("count"), "0").unwrap();
    let output = beast(
        dir.path(),
        &[
            "compete",
            "--repeat",
            "2",
            "--test-command",
            command.as_str(),
            "flaky.diff",
            "wrong.diff",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("- flaky: flaky:") && text.contains("not verified"), "{text}");
    assert!(text.contains("no candidate was verified"), "{text}");

    // One run cannot see the flakiness, and zero repeats is refused.
    std::fs::write(counters.path().join("count"), "0").unwrap();
    let report = json_of(&run(&[], &["flaky.diff", "wrong.diff"]));
    assert_eq!(report["ranking"][0]["status"], "verified", "{report}");
    assert_eq!(report["repeat"], 1);
    let refused = run(&["--repeat", "0"], &["flaky.diff", "wrong.diff"]);
    assert!(!refused.status.success());
}

/// Whether bubblewrap can start here; the tests that need it say so and stop when it cannot.
fn bubblewrap_works() -> bool {
    let works = Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "true"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !works {
        eprintln!("skipping: bubblewrap cannot start here");
    }
    works
}

#[test]
fn compete_can_run_each_test_command_in_bubblewrap_with_its_own_build_directory() {
    if !bubblewrap_works() {
        return;
    }
    let dir = compete_repo();
    let outside = tempfile::tempdir().unwrap();
    write_candidate(dir.path(), "right", "42");
    write_candidate(dir.path(), "wrong", "41");
    // Tries to write outside its worktree and records the build directory it was given.
    let command = format!(
        "touch '{o}/escaped' 2>/dev/null; echo \"$CARGO_TARGET_DIR\" >> '{o}/dirs' 2>/dev/null; \
         [ \"$(cat answer.txt)\" = 42 ]",
        o = outside.path().display()
    );
    let run = |extra: &[&str]| {
        let mut args = vec!["--json", "compete", "--jobs", "2", "--test-command", command.as_str()];
        args.extend(extra);
        args.extend(["right.diff", "wrong.diff"]);
        json_of(&beast(dir.path(), &args))
    };

    // Without the sandbox the command reaches the host, and each worktree has its own build directory.
    let open = run(&[]);
    assert_eq!(
        (open["sandboxed"].as_bool(), open["winner"].as_str()),
        (Some(false), Some("right"))
    );
    assert!(outside.path().join("escaped").exists());
    let dirs = std::fs::read_to_string(outside.path().join("dirs")).unwrap();
    let distinct: std::collections::BTreeSet<&str> = dirs.lines().collect();
    assert_eq!((dirs.lines().count(), distinct.len()), (3, 3), "{dirs}");
    assert!(distinct.iter().all(|d| d.ends_with("/.compete-build")), "{dirs}");
    std::fs::remove_file(outside.path().join("escaped")).unwrap();
    std::fs::remove_file(outside.path().join("dirs")).unwrap();

    // With `--sandbox` the verdict is the same and nothing outside the worktree is reached.
    let boxed = run(&["--sandbox"]);
    assert_eq!(
        (boxed["sandboxed"].as_bool(), boxed["winner"].as_str()),
        (Some(true), Some("right"))
    );
    assert!(!outside.path().join("escaped").exists(), "the sandbox let a write escape");
    assert!(!outside.path().join("dirs").exists());
    // The configuration turns it on too.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("filesystem_sandbox = false"), "{text}");
    std::fs::write(
        &config,
        text.replace("filesystem_sandbox = false", "filesystem_sandbox = true"),
    )
    .unwrap();
    assert_eq!(run(&[])["sandboxed"], true);
    assert!(!outside.path().join("escaped").exists());
    std::fs::write(&config, text).unwrap();

    // A command still running at the limit is killed and fails, in both modes.
    for extra in [vec!["--sandbox", "--timeout-secs", "1"], vec!["--timeout-secs", "1"]] {
        let mut args = vec!["--json", "compete", "--test-command", "sleep 30"];
        args.extend(extra.iter());
        args.extend(["right.diff", "wrong.diff"]);
        let began = std::time::Instant::now();
        let output = beast(dir.path(), &args);
        assert!(began.elapsed() < std::time::Duration::from_secs(25), "{extra:?}: not killed");
        assert_eq!(output.status.code(), Some(1), "{extra:?}: {output:?}");
        let report = json_of(&output);
        assert!(report["ranking"].as_array().unwrap().iter().all(|r| r["timed_out"] == true));
    }
    let text = beast(
        dir.path(),
        &[
            "compete",
            "--timeout-secs",
            "1",
            "--test-command",
            "sleep 30",
            "right.diff",
            "wrong.diff",
        ],
    );
    assert!(String::from_utf8_lossy(&text.stdout).contains("killed at the time limit"), "{text:?}");
    // `--sandbox` and `--timeout-secs` go with `--worker` now (the job carries them); a worker
    // that is not registered is still refused, and says so.
    let refused = beast(
        dir.path(),
        &[
            "compete",
            "--sandbox",
            "--timeout-secs",
            "5",
            "--worker",
            "w",
            "--secret-env",
            "BEAST_NO_SUCH_SECRET",
            "--test-command",
            "true",
            "right.diff",
            "wrong.diff",
        ],
    );
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!stderr.contains("cannot be used with"), "{stderr}");
}

#[test]
fn compete_repeats_each_get_their_own_worktree_and_build_directory() {
    let dir = compete_repo();
    let outside = tempfile::tempdir().unwrap();
    write_candidate(dir.path(), "right", "42");
    write_candidate(dir.path(), "wrong", "41");
    let command = format!(
        "echo \"$PWD $CARGO_TARGET_DIR\" >> '{}/runs'; [ \"$(cat answer.txt)\" = 42 ]",
        outside.path().display()
    );
    let output = beast(
        dir.path(),
        &[
            "--json",
            "compete",
            "--repeat",
            "3",
            "--test-command",
            &command,
            "right.diff",
            "wrong.diff",
        ],
    );
    let report = json_of(&output);
    assert_eq!(report["winner"], "right", "{report}");
    let right =
        report["ranking"].as_array().unwrap().iter().find(|r| r["name"] == "right").unwrap();
    assert_eq!(right["runs"], 3, "{right}");
    // The base, the right candidate three times, and the wrong one once: each in a worktree of its own.
    let runs = std::fs::read_to_string(outside.path().join("runs")).unwrap();
    let places: Vec<&str> = runs.lines().collect();
    let worktrees: std::collections::BTreeSet<&str> =
        places.iter().filter_map(|line| line.split(' ').next()).collect();
    let builds: std::collections::BTreeSet<&str> =
        places.iter().filter_map(|line| line.split(' ').nth(1)).collect();
    assert_eq!((places.len(), worktrees.len(), builds.len()), (5, 5, 5), "{runs}");
    for line in &places {
        let (tree, build) = line.split_once(' ').unwrap();
        assert_eq!(build, format!("{tree}/.compete-build"), "{runs}");
    }
}

#[test]
fn compete_in_landlock_refuses_a_write_outside_the_worktree_when_the_configuration_names_it() {
    let helper = std::path::Path::new(env!("CARGO_BIN_EXE_beast"))
        .parent()
        .unwrap()
        .join("beast-landlock-exec");
    let usable = Command::new(&helper)
        .args(["--check", "--write", "/tmp"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !usable {
        println!(
            "skipped: {} is missing or this kernel does not enforce Landlock",
            helper.display()
        );
        return;
    }
    let dir = compete_repo();
    let outside = tempfile::tempdir().unwrap();
    write_candidate(dir.path(), "right", "42");
    write_candidate(dir.path(), "wrong", "41");
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("sandbox = \"auto\""), "{text}");
    std::fs::write(&config, text.replace("sandbox = \"auto\"", "sandbox = \"landlock\"")).unwrap();
    // Reading /etc/passwd works only without bubblewrap's private root, so a
    // verified candidate shows that this ran under Landlock; the write outside is refused.
    let command = format!(
        "[ -r /etc/passwd ] || exit 2; touch '{o}/escaped' 2>/dev/null && exit 3; \
         echo built > made-here.txt; [ \"$(cat answer.txt)\" = 42 ]",
        o = outside.path().display()
    );
    let output = beast(
        dir.path(),
        &[
            "--json",
            "compete",
            "--repeat",
            "2",
            "--test-command",
            &command,
            "right.diff",
            "wrong.diff",
        ],
    );
    let report = json_of(&output);
    assert_eq!(report["sandboxed"], true, "{report}");
    assert_eq!(report["winner"], "right", "{report}");
    assert!(!outside.path().join("escaped").exists(), "Landlock let a write escape");
    // A write inside the worktree went to that worktree, not the primary checkout.
    assert!(!dir.path().join("made-here.txt").exists());
}

#[test]
fn compete_in_the_sandbox_can_run_the_host_cargo_and_node_and_build_a_crate() {
    if !bubblewrap_works() {
        return;
    }
    let installed = |tool: &str| {
        Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
    };
    let (cargo, node) = (installed("cargo"), installed("node"));
    if !cargo {
        println!("skipped the cargo part: cargo is not installed here");
    }
    if !node {
        println!("skipped the node part: node is not installed here");
    }
    if !cargo && !node {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"sandboxed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn answer() -> i32 {\n    0\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn is_42() {\n        assert_eq!(super::answer(), 42);\n    }\n}\n",
    )
    .unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    let patch = |name: &str, value: &str| {
        std::fs::write(
            dir.path().join(format!("{name}.diff")),
            format!("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn answer() -> i32 {{\n-    0\n+    {value}\n }}\n"),
        )
        .unwrap();
    };
    patch("right", "42");
    patch("wrong", "41");
    let mut steps =
        vec![format!("touch '{}/escaped' 2>/dev/null && exit 3", outside.path().display())];
    if node {
        steps.push("node --version > /dev/null || exit 4".into());
    }
    if cargo {
        // A real build and test run, offline, writing only to the candidate's build directory.
        steps.push("cargo --version > /dev/null || exit 5".into());
        steps.push("cargo test --offline".into());
    }
    let command = steps.join("; ");
    let output = beast(
        dir.path(),
        &[
            "--json",
            "compete",
            "--sandbox",
            "--repeat",
            "2",
            "--test-command",
            &command,
            "right.diff",
            "wrong.diff",
        ],
    );
    let report = json_of(&output);
    assert_eq!(report["sandboxed"], true, "{report}");
    if cargo {
        assert_eq!(report["winner"], "right", "{report}");
        let wrong =
            report["ranking"].as_array().unwrap().iter().find(|r| r["name"] == "wrong").unwrap();
        assert_eq!(wrong["exit_code"], 101, "the failing test fails the build: {wrong}");
    } else {
        // `node --version` is all that runs, so both candidates pass it.
        assert!(
            report["ranking"].as_array().unwrap().iter().all(|r| r["verified"] == true),
            "{report}"
        );
    }
    assert!(!outside.path().join("escaped").exists(), "the sandbox let a write escape");
    // The primary checkout has no build output: it all went to the candidates' own directories.
    assert!(!dir.path().join("target").exists());
    assert!(!dir.path().join(".compete-build").exists());
}

#[test]
fn conflicts_exits_zero_for_disjoint_diffs_and_names_the_collision_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(
        dir.path().join("lib.rs"),
        "pub fn one() -> i32 {\n    1\n}\n\npub fn two() -> i32 {\n    2\n}\n",
    )
    .unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    let patch = |name: &str, line: u32, from: &str, to: &str| {
        std::fs::write(
            dir.path().join(format!("{name}.diff")),
            format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-    {from}\n+    {to}\n"),
        )
        .unwrap();
    };
    patch("first", 2, "1", "10");
    patch("second", 6, "2", "20");
    patch("third", 2, "1", "11");

    let output = beast(dir.path(), &["--json", "conflicts", "first.diff", "second.diff"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_of(&output)["clean"], true);

    let output = beast(dir.path(), &["--json", "conflicts", "first.diff", "third.diff"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["steps"][1]["applies"], false, "{report}");
    assert_eq!(report["overlaps"][0]["shared"][0], "lib.rs:one");
    // The text form says which one collided, and nothing reached the workspace.
    let text = beast(dir.path(), &["conflicts", "first.diff", "third.diff"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("third: does not apply"));
    assert!(std::fs::read_to_string(dir.path().join("lib.rs")).unwrap().contains("    1\n"));
    // One diff is not a batch.
    assert!(!beast(dir.path(), &["conflicts", "first.diff"]).status.success());
    // A workspace that was never initialized says what to run.
    let bare = tempfile::tempdir().unwrap();
    for name in ["a.diff", "b.diff"] {
        std::fs::write(bare.path().join(name), "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-1\n+2\n").unwrap();
    }
    let output = beast(bare.path(), &["conflicts", "a.diff", "b.diff"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("beast init"), "{output:?}");
}

const MERGE_BASE_LIB: &str = "pub fn one() -> i32 {\n    1\n}\npub fn two() -> i32 {\n    2\n}\npub fn three() -> i32 {\n    3\n}\n";

/// A repository with `lib.rs` committed, then two branches off that commit,
/// `ours` and `theirs`, each given the file contents `ours_lib` and `theirs_lib`.
/// The checkout is left on the base commit, with `.beast/` ignored. Returns it
/// and the base commit.
fn merge_repo(ours_lib: &str, theirs_lib: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("lib.rs"), MERGE_BASE_LIB).unwrap();
    commit_all(dir.path(), "base");
    let base = git_stdout(dir.path(), &["rev-parse", "HEAD"]);
    for (branch, text) in [("ours", ours_lib), ("theirs", theirs_lib)] {
        git_ok(dir.path(), &["checkout", "-q", "-b", branch, &base]);
        std::fs::write(dir.path().join("lib.rs"), text).unwrap();
        commit_all(dir.path(), branch);
    }
    git_ok(dir.path(), &["checkout", "-q", &base]);
    (dir, base)
}

#[test]
fn merge_combines_edits_to_different_functions_and_never_touches_the_checkout() {
    // `one` ends on line 3 and `two` starts on line 4: adjacent, which git's own merge stops at.
    let ours = MERGE_BASE_LIB
        .replace("    1\n", "    10\n")
        .replace("}\npub fn two", "} // end\npub fn two");
    let theirs = MERGE_BASE_LIB
        .replace("pub fn two() -> i32 {", "pub fn two() -> i64 {")
        .replace("    3\n", "    30\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    // A dirty checkout and a staged file that must survive the merge.
    std::fs::write(dir.path().join("lib.rs"), "uncommitted edit\n").unwrap();
    std::fs::write(dir.path().join("staged.txt"), "staged\n").unwrap();
    git_ok(dir.path(), &["add", "staged.txt"]);
    let snapshot = |repo: &std::path::Path| {
        (
            git_stdout(repo, &["status", "--porcelain"]),
            git_stdout(repo, &["ls-files", "-s"]),
            git_stdout(repo, &["for-each-ref"]),
            git_stdout(repo, &["rev-parse", "HEAD"]),
            std::fs::read_to_string(repo.join("lib.rs")).unwrap(),
        )
    };
    let before = snapshot(dir.path());

    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("merged");
    let output = beast(
        dir.path(),
        &[
            "--json",
            "merge",
            &base,
            "ours",
            "theirs",
            "--write-to",
            target.to_str().unwrap(),
            "--branch",
            "combined",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["clean"], true, "{report}");
    assert_eq!(report["files"][0], serde_json::json!({"path": "lib.rs", "how": "merged"}));
    assert_eq!(report["conflicts"], serde_json::json!([]));

    // The merged file holds both sides' edits, in a directory and on a branch.
    let expected = "pub fn one() -> i32 {\n    10\n} // end\npub fn two() -> i64 {\n    2\n}\npub fn three() -> i32 {\n    30\n}\n";
    assert_eq!(std::fs::read_to_string(target.join("lib.rs")).unwrap(), expected);
    assert_eq!(git_stdout(dir.path(), &["show", "combined:lib.rs"]), expected.trim_end());
    assert_eq!(
        git_stdout(dir.path(), &["rev-parse", "combined"]),
        report["commit"].as_str().unwrap()
    );
    assert_eq!(
        git_stdout(dir.path(), &["log", "-1", "--format=%P", "combined"]),
        format!(
            "{} {}",
            git_stdout(dir.path(), &["rev-parse", "ours"]),
            git_stdout(dir.path(), &["rev-parse", "theirs"])
        )
    );
    assert!(report["diff"].as_str().unwrap().contains("+pub fn two() -> i64 {"));

    // The checkout, its index, HEAD and the branches it had are as they were; only the
    // branch the caller named was added.
    let after = snapshot(dir.path());
    assert_eq!(
        (&before.0, &before.1, &before.3, &before.4),
        (&after.0, &after.1, &after.3, &after.4)
    );
    assert_eq!(after.2.lines().count(), before.2.lines().count() + 1, "{}", after.2);
    assert_eq!(std::fs::read_to_string(dir.path().join("lib.rs")).unwrap(), "uncommitted edit\n");
    assert!(!dir.path().join(".git/MERGE_HEAD").exists());

    // The text form shows the files and the diff to apply to ours.
    let text = beast(dir.path(), &["merge", &base, "ours", "theirs"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("- lib.rs: merged") && text.contains("clean;"), "{text}");
    assert!(text.contains("+pub fn two() -> i64 {"), "{text}");
}

#[test]
fn merge_reports_two_edits_to_one_function_with_the_symbol_and_both_hunks_and_writes_nothing() {
    // Different lines of `two`: a line merge would take both, a definition-level one does not.
    let ours = MERGE_BASE_LIB.replace("pub fn two() -> i32 {", "pub fn two() -> i64 {");
    let theirs = MERGE_BASE_LIB.replace("    2\n", "    20\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("merged");

    let output = beast(
        dir.path(),
        &[
            "--json",
            "merge",
            &base,
            "ours",
            "theirs",
            "--write-to",
            target.to_str().unwrap(),
            "--branch",
            "combined",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["clean"], false);
    let found = &report["conflicts"][0];
    assert_eq!(found["file"], "lib.rs");
    assert_eq!(found["kind"], "same_definition");
    assert_eq!(found["symbol"], "two");
    assert_eq!(found["ours"]["added"], serde_json::json!(["pub fn two() -> i64 {"]));
    assert_eq!(found["theirs"]["added"], serde_json::json!(["    20"]));
    assert_eq!(found["theirs"]["start_line"], 5);
    assert!(report["not_written"].as_str().unwrap().contains("nothing was written"), "{report}");
    assert!(!target.exists());
    assert!(git_stdout(dir.path(), &["branch", "--list", "combined"]).is_empty());

    let text = beast(dir.path(), &["merge", &base, "ours", "theirs"]);
    assert_eq!(text.status.code(), Some(1));
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("conflict: lib.rs (same_definition in `two`)"), "{text}");
    assert!(text.contains("    + pub fn two() -> i64 {") && text.contains("    + "), "{text}");
    assert!(text.contains("1 conflict(s)"), "{text}");

    // A revision that does not exist, and a destination inside the checkout, are refused.
    assert!(!beast(dir.path(), &["merge", &base, "ours", "nonesuch"]).status.success());
    let inside = dir.path().join("out");
    let refused = beast(
        dir.path(),
        &["merge", &base, "ours", "theirs", "--write-to", inside.to_str().unwrap()],
    );
    assert!(!refused.status.success());
    assert!(!inside.exists());
}

/// Commit `contracts/protected/<name>` with `text` on both `ours` and `theirs` (so the merged
/// tree has it), and leave the checkout detached at `base` as `merge_repo` does. A file of that
/// name already committed this way is replaced.
fn commit_gate(repo: &std::path::Path, base: &str, name: &str, text: &str) {
    for branch in ["ours", "theirs"] {
        git_ok(repo, &["checkout", "-q", branch]);
        std::fs::create_dir_all(repo.join("contracts/protected")).unwrap();
        std::fs::write(repo.join("contracts/protected").join(name), text).unwrap();
        commit_all(repo, &format!("{branch}: {name}"));
    }
    git_ok(repo, &["checkout", "-q", base]);
}

/// What `beast merge --verify` printed as JSON, with the exit code.
fn merge_verify(
    dir: &std::path::Path,
    base: &str,
    extra: &[&str],
) -> (Option<i32>, serde_json::Value) {
    let mut args = vec!["--json", "merge", base, "ours", "theirs", "--verify"];
    args.extend_from_slice(extra);
    let output = beast(dir, &args);
    (output.status.code(), json_of(&output))
}

#[test]
fn merge_verify_builds_the_merged_tree_and_calls_it_clean_only_when_the_check_passes() {
    let ours = MERGE_BASE_LIB.replace("    1\n", "    10\n");
    let theirs = MERGE_BASE_LIB.replace("    3\n", "    30\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    assert!(beast(dir.path(), &["init"]).status.success());
    // Both sides' edits are in the merged tree and neither is in the other side's, so a
    // command that needs both is a check of the merged tree and not of `ours`.
    let both = "grep -q '    10' lib.rs && grep -q '    30' lib.rs";

    // No command and no contract: the text merge is clean, and it is not called clean.
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!((code, report["clean"].as_bool()), (Some(1), Some(true)), "{report}");
    assert_eq!(report["verify"]["status"], "unchecked", "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("nothing was built"));

    // A passing command: verified, exit 0, and the branch is written.
    let (code, report) =
        merge_verify(dir.path(), &base, &["--test-command", both, "--branch", "combined"]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["verify"]["status"], "verified", "{report}");
    assert_eq!(report["verify"]["commands"][0]["exit_code"], 0);
    assert_eq!(report["branch"], "combined");
    let text =
        beast(dir.path(), &["merge", &base, "ours", "theirs", "--verify", "--test-command", both]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("clean and verified;"), "{text}");

    // A command that fails on the merged tree: failed, exit 1, the output is kept, and
    // nothing is written although the text merge had no conflict.
    let failing = "echo 'FAILED: type mismatch'; exit 3";
    let (code, report) =
        merge_verify(dir.path(), &base, &["--test-command", failing, "--branch", "broken"]);
    assert_eq!((code, report["clean"].as_bool()), (Some(1), Some(true)), "{report}");
    assert_eq!(report["verify"]["status"], "failed", "{report}");
    assert_eq!(report["verify"]["commands"][0]["exit_code"], 3);
    assert!(report["verify"]["commands"][0]["output_tail"].as_str().unwrap().contains("FAILED"));
    assert!(report["not_written"].as_str().unwrap().contains("not verified"), "{report}");
    assert!(git_stdout(dir.path(), &["branch", "--list", "broken"]).is_empty());
    let text = beast(
        dir.path(),
        &["merge", &base, "ours", "theirs", "--verify", "--test-command", failing],
    );
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("NOT clean: the merged tree is failed"), "{text}");
    assert!(!text.contains("clean and verified"), "{text}");

    // The standing contract of the merged tree is used when no command is given.
    commit_gate(
        dir.path(),
        &base,
        "gate.toml",
        &format!(
            "id = \"gate\"\n[[requirements]]\ntype = \"command\"\nid = \"both-edits\"\n\
             command = \"{both}\"\nexpect_exit = 0\n"
        ),
    );
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["verify"]["commands"][0]["source"], "gate/both-edits", "{report}");

    // The check runs under the run's policy: with exec denied nothing is run, and that is
    // `unchecked`, not a pass.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    let (code, report) = merge_verify(dir.path(), &base, &["--test-command", "true"]);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["verify"]["status"], "unchecked", "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("Exec is not granted"));
    std::fs::write(&config, text).unwrap();

    // A conflict has no merged tree to check.
    let (dir, base) = merge_repo(
        &MERGE_BASE_LIB.replace("pub fn two() -> i32 {", "pub fn two() -> i64 {"),
        &MERGE_BASE_LIB.replace("    2\n", "    20\n"),
    );
    assert!(beast(dir.path(), &["init"]).status.success());
    let (code, report) = merge_verify(dir.path(), &base, &["--test-command", "true"]);
    assert_eq!((code, report["clean"].as_bool()), (Some(1), Some(false)), "{report}");
    assert_eq!(report["verify"]["status"], "unchecked");
    assert!(report["verify"]["commands"].as_array().unwrap().is_empty());

    // `--test-command` alone is refused, and no scratch worktree is left behind.
    assert!(!beast(dir.path(), &["merge", &base, "ours", "theirs", "--test-command", "true"])
        .status
        .success());
    let left = std::fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count);
    assert_eq!(left, 0);
}

/// Merge `base` with the branches `ours` and `theirs`, each made by `change` on a checkout of it.
fn merge_repo_with(
    files: &[(&str, &str)],
    ours: impl Fn(&std::path::Path),
    theirs: impl Fn(&std::path::Path),
) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    for (name, body) in files {
        std::fs::write(dir.path().join(name), body).unwrap();
    }
    commit_all(dir.path(), "base");
    let base = git_stdout(dir.path(), &["rev-parse", "HEAD"]);
    for (branch, change) in [("ours", &ours as &dyn Fn(&std::path::Path)), ("theirs", &theirs)] {
        git_ok(dir.path(), &["checkout", "-q", "-b", branch, &base]);
        change(dir.path());
        commit_all(dir.path(), branch);
    }
    git_ok(dir.path(), &["checkout", "-q", &base]);
    (dir, base)
}

#[test]
fn merge_follows_a_renamed_file_and_orders_insertions_at_one_point() {
    // A rename on one side and an edit on the other used to be a delete/modify conflict.
    let padded = format!("{MERGE_BASE_LIB}{}", "// padding so git sees the rename\n".repeat(8));
    let rename = |repo: &std::path::Path| {
        git_ok(repo, &["mv", "lib.rs", "core.rs"]);
        std::fs::write(repo.join("core.rs"), padded.replace("    1\n", "    10\n")).unwrap();
    };
    let edit = |repo: &std::path::Path| {
        std::fs::write(repo.join("lib.rs"), padded.replace("    3\n", "    30\n")).unwrap();
    };
    for (ours, theirs, branch) in
        [(&rename as &dyn Fn(&_), &edit as &dyn Fn(&_), "a"), (&edit, &rename, "b")]
    {
        let (dir, base) = merge_repo_with(&[("lib.rs", &padded)], ours, theirs);
        let output =
            beast(dir.path(), &["--json", "merge", &base, "ours", "theirs", "--branch", branch]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_of(&output);
        let moved = report["files"].as_array().unwrap().iter().find(|f| f["path"] == "core.rs");
        let moved = moved.unwrap_or_else(|| panic!("{report}"));
        assert_eq!((&moved["how"], &moved["renamed_from"]), (&"renamed".into(), &"lib.rs".into()));
        let tree = git_stdout(dir.path(), &["ls-tree", "-r", "--name-only", branch]);
        assert!(tree.lines().any(|name| name == "core.rs") && !tree.contains("lib.rs"), "{tree}");
        let core = git_stdout(dir.path(), &["show", &format!("{branch}:core.rs")]);
        assert!(core.contains("    10\n") && core.contains("    30"), "{core}");
        let text = beast(dir.path(), &["merge", &base, "ours", "theirs"]);
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(text.contains("- core.rs: renamed (from lib.rs)"), "{text}");
    }
    // Both editing one function of the renamed file is a conflict, reported at the new path.
    let both = |repo: &std::path::Path| {
        std::fs::write(repo.join("lib.rs"), padded.replace("    1\n", "    11\n")).unwrap();
    };
    let (dir, base) = merge_repo_with(&[("lib.rs", &padded)], rename, both);
    let output = beast(dir.path(), &["--json", "merge", &base, "ours", "theirs"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json_of(&output);
    assert_eq!(report["conflicts"][0]["file"], "core.rs", "{report}");
    assert_eq!(report["conflicts"][0]["symbol"], "one", "{report}");

    // Two functions appended at the end of one file are both kept, in the same order from
    // whichever side they come.
    let append = |name: &'static str| {
        move |repo: &std::path::Path| {
            let text = format!("{MERGE_BASE_LIB}pub fn {name}() {{}}\n");
            std::fs::write(repo.join("lib.rs"), text).unwrap();
        }
    };
    let (dir, base) =
        merge_repo_with(&[("lib.rs", MERGE_BASE_LIB)], append("beta"), append("alpha"));
    let report = json_of(&beast(dir.path(), &["--json", "merge", &base, "ours", "theirs"]));
    assert_eq!(report["clean"], true, "{report}");
    let swapped = json_of(&beast(dir.path(), &["--json", "merge", &base, "theirs", "ours"]));
    assert_eq!(report["merged_tree"], swapped["merged_tree"], "{report} {swapped}");
    let merged = git_stdout(
        dir.path(),
        &["show", &format!("{}:lib.rs", report["merged_tree"].as_str().unwrap())],
    );
    assert!(merged.ends_with("pub fn alpha() {}\npub fn beta() {}"), "{merged}");

    // The ordering is reported: where, which side's lines came first, and that it was by text.
    let places = report["insertions"].as_array().unwrap();
    assert_eq!(places.len(), 1, "{report}");
    assert_eq!(
        (&places[0]["file"], &places[0]["line"]),
        (&"lib.rs".into(), &10.into()),
        "{report}"
    );
    let order: Vec<(&str, &str)> = places[0]["order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|block| (block["side"].as_str().unwrap(), block["added"][0].as_str().unwrap()))
        .collect();
    assert_eq!(order, [("theirs", "pub fn alpha() {}"), ("ours", "pub fn beta() {}")]);
    let text = beast(dir.path(), &["merge", &base, "ours", "theirs"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("both sides inserted at base line 10 of lib.rs"), "{text}");
    assert!(text.contains("1. from theirs:") && text.contains("2. from ours:"), "{text}");
    // A merge with no such point reports an empty list.
    let (dir, base) = merge_repo(
        &MERGE_BASE_LIB.replace("    1\n", "    10\n"),
        &MERGE_BASE_LIB.replace("    3\n", "    30\n"),
    );
    let report = json_of(&beast(dir.path(), &["--json", "merge", &base, "ours", "theirs"]));
    assert_eq!(report["insertions"], serde_json::json!([]), "{report}");
}

#[test]
fn merge_verify_reads_standing_contracts_from_the_merged_tree_and_applies_their_paths() {
    let ours = MERGE_BASE_LIB.replace("    1\n", "    10\n");
    let theirs = MERGE_BASE_LIB.replace("    3\n", "    30\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    assert!(beast(dir.path(), &["init"]).status.success());
    let command = |id: &str, paths: &str, command: &str| {
        format!(
            "id = \"{id}\"\n{paths}[[requirements]]\ntype = \"command\"\nid = \"run\"\n\
             command = \"{command}\"\nexpect_exit = 0\n"
        )
    };
    let both = "grep -q '    10' lib.rs && grep -q '    30' lib.rs";
    // A contract about `docs` does not apply to a merge that changes `lib.rs` (and the gates).
    commit_gate(
        dir.path(),
        &base,
        "docs.toml",
        &command("docs-gate", "paths = [\"docs\"]\n", "exit 7"),
    );
    commit_gate(
        dir.path(),
        &base,
        "lib.toml",
        &command("lib-gate", "paths = [\"lib.rs\"]\n", both),
    );
    // A contract only the checkout has (uncommitted) is not in the merged tree, so it is not run.
    std::fs::create_dir_all(dir.path().join("contracts/protected")).unwrap();
    std::fs::write(
        dir.path().join("contracts/protected/stale.toml"),
        command("stale-gate", "", "exit 9"),
    )
    .unwrap();

    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["verify"]["status"], "verified", "{report}");
    let sources: Vec<&str> = report["verify"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| run["source"].as_str().unwrap())
        .collect();
    assert_eq!(sources, ["lib-gate/run"], "{report}");
    assert_eq!(report["verify"]["set_aside"], serde_json::json!(["docs-gate"]), "{report}");
    assert_eq!(
        report["verify"]["contracts_changed"],
        serde_json::json!(["contracts/protected/docs.toml", "contracts/protected/lib.toml"]),
        "{report}"
    );
    let text = beast(dir.path(), &["merge", &base, "ours", "theirs", "--verify"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("standing contract docs-gate was not run"), "{text}");
    assert!(text.contains("note: the merge changes contracts/protected/lib.toml"), "{text}");

    // A contract that applies and fails fails the merge.
    std::fs::remove_file(dir.path().join("contracts/protected/stale.toml")).unwrap();
    commit_gate(
        dir.path(),
        &base,
        "lib.toml",
        &command("lib-gate", "paths = [\"lib.rs\"]\n", "exit 5"),
    );
    let (code, report) = merge_verify(dir.path(), &base, &["--branch", "never"]);
    assert_eq!((code, report["verify"]["status"].as_str()), (Some(1), Some("failed")), "{report}");
    assert_eq!(report["verify"]["commands"][0]["exit_code"], 5, "{report}");
    assert!(git_stdout(dir.path(), &["branch", "--list", "never"]).is_empty());

    // Nothing applies: unchecked, and the reason names the contract that was set aside.
    let (dir, base) = merge_repo(&ours, &theirs);
    assert!(beast(dir.path(), &["init"]).status.success());
    commit_gate(
        dir.path(),
        &base,
        "docs.toml",
        &command("docs-gate", "paths = [\"docs\"]\n", "exit 7"),
    );
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!(
        (code, report["verify"]["status"].as_str()),
        (Some(1), Some("unchecked")),
        "{report}"
    );
    assert!(report["verify"]["reason"].as_str().unwrap().contains("docs-gate"), "{report}");
    assert!(report["verify"]["commands"].as_array().unwrap().is_empty(), "{report}");

    // `--test-command` replaces the standing contracts, so none is set aside or listed.
    let (code, report) = merge_verify(dir.path(), &base, &["--test-command", "true"]);
    assert_eq!(code, Some(0), "{report}");
    assert!(report["verify"].get("set_aside").is_none(), "{report}");
}

#[test]
fn merge_verify_with_a_task_contract_checks_its_other_requirements_on_the_merged_tree() {
    let ours = MERGE_BASE_LIB.replace("    1\n", "    10\n");
    let theirs = MERGE_BASE_LIB.replace("    3\n", "    30\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    assert!(beast(dir.path(), &["init"]).status.success());
    let contracts = tempfile::tempdir().unwrap();
    let contract = |name: &str, requirements: &str| {
        let path = contracts.path().join(name);
        std::fs::write(&path, format!("id = \"task\"\n{requirements}")).unwrap();
        path.display().to_string()
    };
    let command = "[[requirements]]\ntype = \"command\"\nid = \"both\"\ncommand = \"grep -q '    10' lib.rs && grep -q '    30' lib.rs\"\nexpect_exit = 0\n";
    let contains = |text: &str| {
        format!("[[requirements]]\ntype = \"file_contains\"\nid = \"has\"\npath = \"lib.rs\"\ntext = \"{text}\"\n")
    };

    // The command and the file requirement are both checked on the merged tree: ours' edit and
    // theirs' edit are only together there.
    let both = contract("ok.toml", &format!("{command}{}", contains("    30")));
    let (code, report) = merge_verify(dir.path(), &base, &["--contract", &both]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["verify"]["status"], "verified", "{report}");
    assert_eq!(report["verify"]["commands"][0]["source"], "task/both");
    assert_eq!(report["verify"]["checks"][0]["id"], "has");
    assert_eq!(report["verify"]["checks"][0]["status"], "satisfied");
    let text =
        beast(dir.path(), &["merge", &base, "ours", "theirs", "--verify", "--contract", &both]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("check has: Satisfied"), "{text}");

    // A file requirement the merged tree does not meet fails the check; nothing is written.
    let unmet = contract("unmet.toml", &contains("    99"));
    let (code, report) =
        merge_verify(dir.path(), &base, &["--contract", &unmet, "--branch", "never"]);
    assert_eq!((code, report["verify"]["status"].as_str()), (Some(1), Some("failed")), "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("has:"), "{report}");
    assert!(report["not_written"].as_str().unwrap().contains("not verified"), "{report}");
    assert!(git_stdout(dir.path(), &["branch", "--list", "never"]).is_empty());

    // An intent requirement needs a recorded session, so it is unchecked, not satisfied.
    let intent = contract("intent.toml", "[[requirements]]\ntype = \"intent\"\nid = \"scope\"\n");
    let (code, report) = merge_verify(dir.path(), &base, &["--contract", &intent]);
    assert_eq!(
        (code, report["verify"]["status"].as_str()),
        (Some(1), Some("unchecked")),
        "{report}"
    );
    assert_eq!(report["verify"]["checks"][0]["status"], "blocked");

    // A failing command still ends the check first, and `--contract` needs `--verify`.
    let failing = contract("fail.toml", "[[requirements]]\ntype = \"command\"\nid = \"bad\"\ncommand = \"exit 4\"\nexpect_exit = 0\n");
    let (code, report) = merge_verify(dir.path(), &base, &["--contract", &failing]);
    assert_eq!((code, report["verify"]["status"].as_str()), (Some(1), Some("failed")), "{report}");
    assert_eq!(report["verify"]["commands"][0]["exit_code"], 4);
    assert!(!beast(dir.path(), &["merge", &base, "ours", "theirs", "--contract", &both])
        .status
        .success());
}

#[test]
fn merge_verify_runs_the_standing_contracts_file_and_intent_requirements_on_the_merged_tree() {
    let ours = MERGE_BASE_LIB.replace("    1\n", "    10\n");
    let theirs = MERGE_BASE_LIB.replace("    3\n", "    30\n");
    let (dir, base) = merge_repo(&ours, &theirs);
    assert!(beast(dir.path(), &["init"]).status.success());
    let gate = |requirements: &str| {
        commit_gate(dir.path(), &base, "gate.toml", &format!("id = \"gate\"\n{requirements}"));
    };
    let contains = |text: &str| {
        format!("[[requirements]]\ntype = \"file_contains\"\nid = \"has\"\npath = \"lib.rs\"\ntext = \"{text}\"\n")
    };
    let intent =
        |scope: &str| format!("[[requirements]]\ntype = \"intent\"\nid = \"scope\"\n{scope}");

    // Standing requirements with no command run, on the tree that has both sides' edits. The
    // intent is judged from what the merge changes from the base, and names the definitions
    // the lines sit in: `one` and `three`, which a hunk header would have read as nothing.
    // The gate itself is a change from the base (both sides committed it), so it is in scope too.
    let scope = "scope = [\"lib.rs\", \"contracts/protected\"]\n";
    gate(&format!("{}{}", contains("    30"), intent(scope)));
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["verify"]["status"], "verified", "{report}");
    let checks = report["verify"]["checks"].as_array().unwrap();
    let ids: Vec<&str> = checks.iter().map(|check| check["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["gate/has", "gate/scope"], "{report}");
    let detail = checks[1]["detail"].as_str().unwrap();
    assert!(detail.contains("lib.rs::one") && detail.contains("lib.rs::three"), "{detail}");
    assert!(!detail.contains("lib.rs::two"), "{detail}");
    let text = beast(dir.path(), &["merge", &base, "ours", "theirs", "--verify"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("check gate/has: Satisfied"));

    // A standing file requirement the merged tree misses fails the check.
    gate(&contains("    99"));
    let (code, report) = merge_verify(dir.path(), &base, &["--branch", "never"]);
    assert_eq!((code, report["verify"]["status"].as_str()), (Some(1), Some("failed")), "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("gate/has:"), "{report}");
    assert!(git_stdout(dir.path(), &["branch", "--list", "never"]).is_empty());

    // An intent whose scope does not hold a changed file is unmet, and names the file.
    gate(&intent("scope = [\"other.rs\"]\n"));
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!((code, report["verify"]["status"].as_str()), (Some(1), Some("failed")), "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("lib.rs"), "{report}");

    // An intent with no scope names no task: unchecked, with the reason stated.
    gate(&intent(""));
    let (code, report) = merge_verify(dir.path(), &base, &[]);
    assert_eq!(
        (code, report["verify"]["status"].as_str()),
        (Some(1), Some("unchecked")),
        "{report}"
    );
    assert_eq!(report["verify"]["checks"][0]["status"], "blocked", "{report}");
    assert!(report["verify"]["reason"].as_str().unwrap().contains("no `scope`"), "{report}");

    // An explicit `--test-command` replaces the standing contracts, as it did for their commands.
    let (code, report) = merge_verify(dir.path(), &base, &["--test-command", "true"]);
    assert_eq!(code, Some(0), "{report}");
    assert!(report["verify"]["checks"].as_array().unwrap().is_empty(), "{report}");
}

#[test]
fn verify_runs_contract_commands_under_the_policy_and_judges_symbols_the_task_never_names() {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("lib.rs"), MERGE_BASE_LIB).unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    let contracts = tempfile::tempdir().unwrap();
    let write = |name: &str, body: &str| {
        let path = contracts.path().join(name);
        std::fs::write(&path, body).unwrap();
        path.display().to_string()
    };
    let verify = |args: &[&str]| {
        let mut all = vec!["verify", "--json"];
        all.extend_from_slice(args);
        let output = beast(dir.path(), &all);
        (output.status.code(), json_of(&output))
    };

    // A contract command runs through the guarded shell. With exec denied it is refused, which
    // is a blocked verdict; a bare spawn would have run it and verified.
    let command = write("c.toml", "id = \"cmd\"\n[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"true\"\nexpect_exit = 0\n");
    let (code, report) = verify(&["--contract", &command]);
    assert_eq!((code, report["verdict"].as_str()), (Some(0), Some("verified")), "{report}");
    let config = dir.path().join(".beast/config.toml");
    let before = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, before.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    let (code, report) = verify(&["--contract", &command]);
    assert_eq!(report["verdict"], "blocked", "{report}");
    assert_ne!(code, Some(0));
    assert!(
        report["checks"][0]["detail"].as_str().unwrap().contains("Exec is not granted"),
        "{report}"
    );
    std::fs::write(&config, before).unwrap();

    // The task names `one` in lib.rs. A change to `two` is in an in-scope file, and is flagged
    // as `lib.rs::two`; a change to `one` is not flagged.
    let script = write("script.json", r#"[{"type":"text","text":"done"}]"#);
    let intent = write(
        "intent.toml",
        "id = \"scope\"\n[[requirements]]\ntype = \"intent\"\nid = \"stays\"\n",
    );
    let run = beast(
        dir.path(),
        &[
            "run",
            "--task",
            "fix `one` in lib.rs",
            "--script",
            &script,
            "--contract",
            &intent,
            "--json",
        ],
    );
    let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
    let diff_of = |from: &str, to: &str| {
        std::fs::write(dir.path().join("lib.rs"), MERGE_BASE_LIB.replace(from, to)).unwrap();
        let diff = git_stdout(dir.path(), &["diff", "-U0"]);
        git_ok(dir.path(), &["checkout", "--", "lib.rs"]);
        write("change.diff", &format!("{diff}\n"))
    };
    let on_two = diff_of("    2\n", "    20\n");
    let (code, report) = verify(&["--session", &session, "--diff", &on_two]);
    assert_eq!(report["verdict"], "rejected", "{report}");
    assert_ne!(code, Some(0));
    let detail = report["checks"].as_array().unwrap().iter().find(|c| c["id"] == "stays").unwrap()
        ["detail"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(detail.contains("lib.rs::two") && !detail.contains("lib.rs::one"), "{detail}");
    let on_one = diff_of("    1\n", "    10\n");
    let (code, report) = verify(&["--session", &session, "--diff", &on_one]);
    assert_eq!((code, report["verdict"].as_str()), (Some(0), Some("verified")), "{report}");
}

#[test]
fn compete_says_which_candidates_can_be_merged_and_which_collide_in_a_definition() {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("lib.rs"), MERGE_BASE_LIB).unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    let patch = |name: &str, line: u32, from: &str, to: &str| {
        std::fs::write(
            dir.path().join(format!("{name}.diff")),
            format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-    {from}\n+    {to}\n"),
        )
        .unwrap();
    };
    patch("first", 2, "1", "10");
    patch("second", 8, "3", "30");
    patch("third", 2, "1", "11");
    let output = beast(
        dir.path(),
        &["--json", "compete", "--test-command", "true", "first.diff", "second.diff", "third.diff"],
    );
    let report = json_of(&output);
    let pairs = report["merge_check"]["pairs"].as_array().unwrap();
    let pair = |a: &str, b: &str| {
        pairs.iter().find(|p| p["a"] == a && p["b"] == b).unwrap_or_else(|| panic!("{report}"))
    };
    assert_eq!(pair("first", "second")["clean"], true, "{report}");
    assert_eq!(pair("second", "third")["clean"], true, "{report}");
    let clash = pair("first", "third");
    assert_eq!(clash["clean"], false, "{report}");
    assert_eq!(clash["conflicts"][0]["symbol"], "one");

    let text = beast(
        dir.path(),
        &["compete", "--test-command", "true", "first.diff", "second.diff", "third.diff"],
    );
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(
        text.contains("merge check: first and third conflict in lib.rs (same_definition, one)"),
        "{text}"
    );
    assert!(
        text.contains("merge check: first and second both change lib.rs and can be merged"),
        "{text}"
    );
}

#[test]
fn verify_session_judges_the_intent_requirement_against_a_stored_sessions_change() {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("README"), "one\n").unwrap();
    commit_all(dir.path(), "first");
    assert!(beast(dir.path(), &["init"]).status.success());
    let contract = dir.path().join("../intent-contract.toml");
    std::fs::write(
        &contract,
        "id = \"scope\"\n[[requirements]]\ntype = \"intent\"\nid = \"stays-in-scope\"\n",
    )
    .unwrap();
    let write = |path: &str| {
        format!(
            r#"{{"type":"tool","name":"write_file","arguments":{{"path":"{path}","content":"x\n"}}}}"#
        )
    };
    let run = |task: &str, files: &[&str]| {
        let steps: Vec<String> = files.iter().map(|path| write(path)).collect();
        let script = dir.path().join("../script.json");
        std::fs::write(
            &script,
            format!("[{},{{\"type\":\"text\",\"text\":\"done\"}}]", steps.join(",")),
        )
        .unwrap();
        let output = beast(
            dir.path(),
            &[
                "run",
                "--task",
                task,
                "--script",
                script.to_str().unwrap(),
                "--contract",
                contract.to_str().unwrap(),
                "--json",
            ],
        );
        json_of(&output)["session_id"].as_str().unwrap().to_string()
    };
    let verify = |args: &[&str]| {
        let mut all = vec!["verify", "--json"];
        all.extend_from_slice(args);
        let output = beast(dir.path(), &all);
        (output.status.code(), json_of(&output))
    };
    let check_of = |report: &serde_json::Value| {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == "stays-in-scope")
            .unwrap_or_else(|| panic!("{report}"))
            .clone()
    };

    // The task names notes/a.txt; the run also wrote stray.txt. Outside a run the
    // requirement used to be blocked, because there was no session to read.
    let stray = run("create notes/a.txt with one line", &["notes/a.txt", "stray.txt"]);
    let (code, report) = verify(&["--contract", contract.to_str().unwrap()]);
    assert_eq!(report["verdict"], "blocked", "{report}");
    assert_ne!(code, Some(0), "{report}");

    // With the session the same contract (the one the session was bound to) is judged.
    let (code, report) = verify(&["--session", &stray]);
    assert_eq!(report["verdict"], "rejected", "{report}");
    assert_ne!(code, Some(0));
    let check = check_of(&report);
    assert_eq!(check["status"], "unmet", "{report}");
    assert!(check["detail"].as_str().unwrap().contains("stray.txt"), "{report}");

    // The next run starts from a clean tree, so its change is read from git.
    commit_all(dir.path(), "after the stray run");
    let tidy = run("create notes/b.txt with one line", &["notes/b.txt"]);
    let (code, report) = verify(&["--session", &tidy]);
    assert_eq!(report["session"]["change_source"], "git", "{report}");
    assert_eq!((code, report["verdict"].as_str()), (Some(0), Some("verified")), "{report}");
    assert_eq!(check_of(&report)["status"], "satisfied");

    // The change is read from the workspace now, so a file added by hand after the run, which
    // no tool reported, is part of what is judged.
    std::fs::write(dir.path().join("by_hand.txt"), "y\n").unwrap();
    let (_, report) = verify(&["--session", &tidy]);
    assert_eq!(report["verdict"], "rejected", "{report}");
    assert!(check_of(&report)["detail"].as_str().unwrap().contains("by_hand.txt"), "{report}");

    // Reading a session changes nothing in it, a session that does not exist is an error,
    // and without `--session` a contract file is still required.
    let events =
        |id: &str| json_of(&beast(dir.path(), &["export", id]))["events"].as_array().unwrap().len();
    let before = events(&tidy);
    let _ = verify(&["--session", &tidy]);
    assert_eq!(events(&tidy), before);
    assert!(!beast(dir.path(), &["verify", "--session", "no-such-session"]).status.success());
    assert!(!beast(dir.path(), &["verify"]).status.success());
}

#[test]
fn compete_is_blocked_by_a_merge_conflict_only_when_the_setting_is_on_and_the_candidates_are_combined(
) {
    let dir = tempfile::tempdir().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    std::fs::write(dir.path().join(".gitignore"), ".beast/\n").unwrap();
    std::fs::write(dir.path().join("lib.rs"), MERGE_BASE_LIB).unwrap();
    commit_all(dir.path(), "base");
    assert!(beast(dir.path(), &["init"]).status.success());
    for (name, line, from, to) in
        [("first", 2, "1", "10"), ("second", 8, "3", "30"), ("third", 2, "1", "11")]
    {
        std::fs::write(
            dir.path().join(format!("{name}.diff")),
            format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-    {from}\n+    {to}\n"),
        )
        .unwrap();
    }
    let compete = |pair: [&str; 2], combine: bool| {
        let mut args = vec!["--json", "compete", "--test-command", "true"];
        args.extend(combine.then_some("--combine"));
        args.extend(pair);
        let output = beast(dir.path(), &args);
        (output.status.code(), json_of(&output))
    };

    // Default: the conflict is reported and the run is still accepted.
    let (code, report) = compete(["first.diff", "third.diff"], true);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["merge_check"]["pairs"][0]["clean"], false);
    assert!(report["blocked"].is_null(), "{report}");

    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("block_on_merge_conflict = false"), "off unless asked: {text}");
    std::fs::write(
        &config,
        text.replace("block_on_merge_conflict = false", "block_on_merge_conflict = true"),
    )
    .unwrap();

    // With the setting on, candidates that are alternatives are still only reported: they
    // are meant to edit the same code.
    let (code, report) = compete(["first.diff", "third.diff"], false);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["merge_check"]["pairs"][0]["clean"], false, "{report}");
    assert!(report["blocked"].is_null(), "{report}");
    assert_eq!(report["combine"], false, "{report}");
    let text =
        beast(dir.path(), &["compete", "--test-command", "true", "first.diff", "third.diff"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(
        text.contains("alternatives: they edit the same region, so only one can be applied"),
        "{text}"
    );
    assert!(text.contains("block_on_merge_conflict is on and did not block"), "{text}");
    assert!(!text.contains("cannot be combined"), "{text}");

    // Declared to be combined, they are blocked.
    let (code, report) = compete(["first.diff", "third.diff"], true);
    assert_eq!(code, Some(1), "{report}");
    assert!(
        report["blocked"].as_str().unwrap().contains("first and third conflict in lib.rs"),
        "{report}"
    );
    assert!(report["winner"].is_string(), "a candidate still verified: {report}");
    let text = beast(
        dir.path(),
        &["compete", "--combine", "--test-command", "true", "first.diff", "third.diff"],
    );
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("blocked by [agents] block_on_merge_conflict:"), "{text}");
    assert!(text.contains("parts of one change that cannot be combined"), "{text}");
    assert!(!text.contains("only one can be applied"), "{text}");

    // Candidates that merge cleanly are not blocked.
    let (code, report) = compete(["first.diff", "second.diff"], true);
    assert_eq!(code, Some(0), "{report}");
    assert!(report["blocked"].is_null(), "{report}");
}

/// Ten commits `c0` to `c9`. Each rewrites `app.txt` to `state_of(index)` and
/// also touches `notes/<index>.md`; `c6` also changes `docs.md`. `check.sh`
/// fails when `app.txt` says BROKEN and exits 125 when it says NOBUILD. Returns
/// the repository and the ten commit hashes.
fn bisect_repo(state_of: impl Fn(usize) -> &'static str) -> (tempfile::TempDir, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    init_repo(dir.path());
    // A user keeps `.beast/` out of version control.
    std::fs::write(dir.path().join(".git/info/exclude"), ".beast/\n").unwrap();
    std::fs::write(
        dir.path().join("check.sh"),
        "grep -q NOBUILD app.txt && exit 125\ngrep -q BROKEN app.txt && { echo 'FAILED app'; exit 1; }\nexit 0\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("docs.md"), "docs\n").unwrap();
    std::fs::create_dir_all(dir.path().join("notes")).unwrap();
    let mut hashes = Vec::new();
    for index in 0..10 {
        std::fs::write(dir.path().join("app.txt"), format!("{} {index}\n", state_of(index)))
            .unwrap();
        std::fs::write(dir.path().join(format!("notes/{index}.md")), "n\n").unwrap();
        if index == 6 {
            std::fs::write(dir.path().join("docs.md"), "docs for the new parser\n").unwrap();
        }
        commit_all(dir.path(), &format!("c{index}"));
        hashes.push(git_stdout(dir.path(), &["rev-parse", "HEAD"]));
    }
    (dir, hashes)
}

/// What a bisection must leave exactly as it was.
fn checkout_state(repo: &std::path::Path) -> Vec<String> {
    vec![
        git_stdout(repo, &["rev-parse", "HEAD"]),
        git_stdout(repo, &["symbolic-ref", "-q", "HEAD"]),
        git_stdout(repo, &["branch", "-a", "-v"]),
        git_stdout(repo, &["status", "--porcelain", "--untracked-files=all"]),
        git_stdout(repo, &["worktree", "list", "--porcelain"]),
        git_stdout(repo, &["diff", "HEAD"]),
        git_stdout(repo, &["ls-files", "-s"]),
        std::fs::read_to_string(repo.join("app.txt")).unwrap(),
    ]
}

#[test]
fn bisect_names_the_first_bad_commit_and_leaves_the_checkout_alone() {
    let (dir, hashes) = bisect_repo(|index| if index >= 6 { "BROKEN" } else { "fine" });
    assert!(beast(dir.path(), &["init"]).status.success());
    // The user is part way through an edit: a dirty tracked file and a new file.
    // The bisection reads commits, so neither can change what it finds.
    std::fs::write(dir.path().join("app.txt"), "BROKEN local edit\n").unwrap();
    std::fs::write(dir.path().join("scratch.txt"), "mine\n").unwrap();
    let before = checkout_state(dir.path());

    let output = beast(
        dir.path(),
        &[
            "--json",
            "bisect",
            "--good",
            &hashes[0],
            "--bad",
            "HEAD",
            "--test-command",
            "sh check.sh",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["outcome"], "culprit", "{report}");
    assert_eq!(report["culprit"]["commit"], hashes[6].as_str());
    assert_eq!(report["culprit"]["subject"], "c6");
    assert_eq!(report["culprit"]["files"], serde_json::json!(["app.txt", "docs.md", "notes/6.md"]));
    assert!(report["culprit"]["author_date"].as_str().unwrap().contains('T'), "{report}");
    assert_eq!(report["range_commits"], 9);
    let tested = report["tested"].as_array().unwrap();
    assert_eq!(report["commits_tested"], tested.len());
    assert_eq!(tested[0]["role"], "good");
    assert_eq!(tested[0]["verdict"], "pass");
    assert_eq!(tested[1]["role"], "bad");
    assert_eq!(tested[1]["verdict"], "fail");
    assert_eq!(tested[1]["exit_code"], 1);
    // A binary search of nine commits needs at most four runs besides the endpoints.
    assert!((3..=6).contains(&tested.len()), "{report}");
    let ran = |commit: &str| tested.iter().find(|run| run["commit"] == commit);
    assert_eq!(ran(&hashes[5]).map(|run| run["verdict"].clone()), Some("pass".into()), "{report}");
    assert_eq!(ran(&hashes[6]).map(|run| run["verdict"].clone()), Some("fail".into()), "{report}");

    // The text form says the same in words.
    let text = beast(
        dir.path(),
        &["bisect", "--good", &hashes[0], "--bad", &hashes[9], "--test-command", "sh check.sh"],
    );
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let body = String::from_utf8_lossy(&text.stdout);
    for expected in [hashes[6].as_str(), "subject: c6", "date:", "docs.md", "notes/6.md", "tested "]
    {
        assert!(body.contains(expected), "{expected}: {body}");
    }
    assert!(body.contains("not checkpoint or session time travel"), "{body}");

    // Nothing of the user's moved: HEAD, branch, status, index, edits, worktrees.
    assert_eq!(checkout_state(dir.path()), before);
    assert_eq!(std::fs::read_to_string(dir.path().join("scratch.txt")).unwrap(), "mine\n");
    let left = std::fs::read_dir(dir.path().join(".beast/worktrees"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(left, 0);
}

#[test]
fn bisect_reports_wrong_endpoints_without_searching_and_refuses_bad_input() {
    let (dir, hashes) = bisect_repo(|index| if index >= 6 { "BROKEN" } else { "fine" });
    assert!(beast(dir.path(), &["init"]).status.success());
    let before = checkout_state(dir.path());
    let run = |good: &str, bad: &str, command: &str, extra: &[&str]| {
        let mut args =
            vec!["--json", "bisect", "--good", good, "--bad", bad, "--test-command", command];
        args.extend_from_slice(extra);
        beast(dir.path(), &args)
    };

    // The good revision fails: exit 1, one run, and the message says why.
    let output = run(&hashes[7], "HEAD", "sh check.sh", &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["outcome"], "good_fails");
    assert_eq!(report["commits_tested"], 1);
    assert!(report["message"].as_str().unwrap().contains("good revision"), "{report}");
    // The bad revision passes: there is no transition to find.
    let output = run(&hashes[0], &hashes[5], "sh check.sh", &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_of(&output)["outcome"], "bad_passes");
    // The same revision on both ends holds no commit.
    let output = run(&hashes[3], &hashes[3], "sh check.sh", &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_of(&output)["outcome"], "empty_range");
    // A command that outlives the limit fails at the good revision and says so.
    let output = run(&hashes[0], "HEAD", "sleep 10", &["--timeout-secs", "1"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["outcome"], "good_fails");
    assert_eq!(report["tested"][0]["timed_out"], true, "{report}");

    // Usage errors exit 2 and name the problem.
    let usage = |output: std::process::Output, expected: &str| {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{expected}: {stderr}");
    };
    usage(run("no-such-revision", "HEAD", "true", &[]), "no-such-revision");
    usage(run(&hashes[0], "no-such-revision", "true", &[]), "no-such-revision");
    usage(run(&hashes[0], "HEAD", "  ", &[]), "test command");
    usage(run(&hashes[0], "HEAD", "true", &["--timeout-secs", "0"]), "timeout");
    // Good and bad the wrong way round.
    usage(run(&hashes[9], &hashes[0], "true", &[]), "ancestor");
    // A revision that is an option for git is refused, not passed to it.
    usage(
        beast(dir.path(), &["bisect", "--good=--all", "--bad", "HEAD", "--test-command", "true"]),
        "not a revision",
    );

    // None of that moved the checkout or left a worktree.
    assert_eq!(checkout_state(dir.path()), before);
    let left = std::fs::read_dir(dir.path().join(".beast/worktrees"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(left, 0);
    // A workspace that was never initialized says what to run.
    let bare = tempfile::tempdir().unwrap();
    git_ok(bare.path(), &["init", "-q"]);
    let output =
        beast(bare.path(), &["bisect", "--good", "a", "--bad", "b", "--test-command", "true"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("beast init"), "{output:?}");
}

#[test]
fn bisect_says_when_skipped_commits_leave_the_culprit_ambiguous() {
    // c5 does not build (the command exits 125) and c6 onward fail the test, so
    // the first bad commit is c5 or c6 and no run can tell which.
    let (dir, hashes) = bisect_repo(|index| match index {
        5 => "NOBUILD",
        6.. => "BROKEN",
        _ => "fine",
    });
    assert!(beast(dir.path(), &["init"]).status.success());
    let before = checkout_state(dir.path());
    let args = ["bisect", "--good", &hashes[0], "--bad", "HEAD", "--test-command", "sh check.sh"];
    let output = beast(dir.path(), &[&["--json"][..], &args].concat());
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["outcome"], "ambiguous", "{report}");
    assert!(report["culprit"].is_null());
    let candidates: Vec<&str> = report["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|candidate| candidate["commit"].as_str().unwrap())
        .collect();
    assert_eq!(candidates, [hashes[5].as_str(), hashes[6].as_str()], "{report}");
    let skipped = report["tested"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["commit"] == hashes[5].as_str())
        .unwrap();
    assert_eq!(skipped["verdict"], "skip");
    assert_eq!(skipped["exit_code"], 125);
    let text = beast(dir.path(), &args);
    assert_eq!(text.status.code(), Some(1), "{text:?}");
    let body = String::from_utf8_lossy(&text.stdout);
    assert!(body.contains("one of these 2 commits"), "{body}");
    assert!(body.contains("skip"), "{body}");
    assert_eq!(checkout_state(dir.path()), before);
}

/// `c0` (fine); on a side branch `b1`, `b2` (breaks `state.txt`), `b3`; on the main
/// line `m1`, then the merge `M` of the side branch, then `after`.
fn merged_branch_repo() -> (tempfile::TempDir, std::collections::HashMap<String, String>) {
    let dir = tempfile::tempdir().unwrap();
    init_repo(dir.path());
    std::fs::write(dir.path().join(".git/info/exclude"), ".beast/\n").unwrap();
    std::fs::write(
        dir.path().join("check.sh"),
        "grep -q BROKEN state.txt && { echo 'FAILED state'; exit 1; }; exit 0\n",
    )
    .unwrap();
    let commit = |name: &str, file: &str, text: &str| -> (String, String) {
        std::fs::write(dir.path().join(file), text).unwrap();
        commit_all(dir.path(), name);
        (name.to_string(), git_stdout(dir.path(), &["rev-parse", "HEAD"]))
    };
    let mut hashes = std::collections::HashMap::new();
    hashes.extend([commit("c0", "state.txt", "fine\n")]);
    let main = git_stdout(dir.path(), &["rev-parse", "--abbrev-ref", "HEAD"]);
    git_ok(dir.path(), &["checkout", "-q", "-b", "side"]);
    hashes.extend([commit("b1", "side.txt", "one\n")]);
    hashes.extend([commit("b2", "state.txt", "BROKEN\n")]);
    hashes.extend([commit("b3", "side.txt", "three\n")]);
    git_ok(dir.path(), &["checkout", "-q", &main]);
    hashes.extend([commit("m1", "main.txt", "one\n")]);
    git_ok(
        dir.path(),
        &[
            "-c",
            "user.email=beast@example.com",
            "-c",
            "user.name=BEAST",
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "M",
            "side",
        ],
    );
    hashes.insert("M".into(), git_stdout(dir.path(), &["rev-parse", "HEAD"]));
    hashes.extend([commit("after", "main.txt", "two\n")]);
    (dir, hashes)
}

#[test]
fn bisect_can_descend_into_a_merge_and_record_its_result_as_an_experiment() {
    let (dir, hashes) = merged_branch_repo();
    assert!(beast(dir.path(), &["init"]).status.success());
    let state = || {
        [
            git_stdout(dir.path(), &["rev-parse", "HEAD"]),
            git_stdout(dir.path(), &["status", "--porcelain", "--untracked-files=all"]),
            git_stdout(dir.path(), &["worktree", "list", "--porcelain"]),
            git_stdout(dir.path(), &["branch", "-a", "-v"]),
        ]
    };
    let before = state();
    let run = |extra: &[&str]| {
        let mut args = vec!["--json", "bisect", "--good", hashes["c0"].as_str(), "--bad", "HEAD"];
        args.extend(["--test-command", "sh check.sh"]);
        args.extend(extra);
        beast(dir.path(), &args)
    };

    // On first-parent history alone the answer is the merge.
    let report = json_of(&run(&[]));
    assert_eq!(report["culprit"]["commit"], hashes["M"].as_str(), "{report}");
    // With the mode on it is the commit on the merged branch, and the merge is named.
    let output = run(&["--descend-merges", "--record-session", "bisect-rec"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["culprit"]["commit"], hashes["b2"].as_str(), "{report}");
    assert_eq!(report["culprit"]["files"], serde_json::json!(["state.txt"]));
    assert_eq!(report["merge_path"][0]["commit"], hashes["M"].as_str());
    let text = beast(
        dir.path(),
        &[
            "bisect",
            "--good",
            &hashes["c0"],
            "--bad",
            "HEAD",
            "--test-command",
            "sh check.sh",
            "--descend-merges",
        ],
    );
    let body = String::from_utf8_lossy(&text.stdout);
    assert!(body.contains(&hashes["b2"]) && body.contains("through merge"), "{body}");

    // The result is an `experiment_result` event of the session, with the report in it.
    let replay = beast(dir.path(), &["replay", "bisect-rec"]);
    let stored = String::from_utf8_lossy(&replay.stdout);
    assert!(stored.contains("experiment_result"), "{stored}");
    assert!(
        stored.contains(&hashes["b2"]) && stored.contains("inside the branch merged by"),
        "{stored}"
    );
    assert_eq!(stored.matches("experiment_result").count(), 1, "{stored}");
    assert_eq!(state(), before);
}

#[test]
fn a_sigint_stops_bisect_and_kills_a_test_command_running_under_bubblewrap() {
    if !bubblewrap_works() {
        return;
    }
    let (dir, hashes) = bisect_repo(|index| if index >= 6 { "BROKEN" } else { "fine" });
    assert!(beast(dir.path(), &["init"]).status.success());
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("filesystem_sandbox = false"), "{text}");
    std::fs::write(
        &config,
        text.replace("filesystem_sandbox = false", "filesystem_sandbox = true"),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["bisect", "--good", &hashes[0], "--bad", "HEAD", "--timeout-secs", "120"])
        .args(["--test-command", "sleep 6173"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Wait until the command is running in the scratch worktree.
    let worktrees = dir.path().join(".beast/worktrees");
    for _ in 0..200 {
        if std::fs::read_dir(&worktrees).is_ok_and(|entries| entries.count() == 1) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    let signalled = Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap();
    assert!(signalled.success());
    let began = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(began.elapsed() < std::time::Duration::from_secs(20), "bisect ignored SIGINT");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(!status.success(), "{status:?}");
    assert!(std::fs::read_dir(&worktrees).map_or(0, Iterator::count) == 0, "worktree left");
    // The command inside the sandbox is gone too.
    if let Ok(found) = Command::new("pgrep").args(["-f", "sleep 6173"]).output() {
        assert!(String::from_utf8_lossy(&found.stdout).trim().is_empty(), "sleep still runs");
    }
}

const MUTATE_SOURCE: &str =
    "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn big(a: i32) -> bool {\n    a > 10\n}\n";

/// A git repository whose committed `src.rs` has two mutation sites:
/// `+` on line 2 and `>` on line 6.
fn mutate_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    init_repo(dir.path());
    std::fs::write(dir.path().join("src.rs"), MUTATE_SOURCE).unwrap();
    commit_all(dir.path(), "source");
    dir
}

fn assert_restored(dir: &std::path::Path) {
    assert_eq!(std::fs::read(dir.join("src.rs")).unwrap(), MUTATE_SOURCE.as_bytes());
    assert!(!dir.join(".beast/mutate-backup/src.rs").exists(), "the backup was left behind");
    assert_eq!(git_stdout(dir, &["status", "--porcelain", "--", "src.rs"]), "");
}

fn text_of(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn mutate_reports_a_killed_and_a_survived_mutant_and_restores_the_file() {
    let dir = mutate_repo();
    let output =
        beast(dir.path(), &["mutate", "src.rs", "--test-command", "grep -q 'a + b' src.rs"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("src.rs:2 + -> -  KILLED"), "{text}");
    assert!(text.contains("src.rs:6 > -> <=  SURVIVED"), "{text}");
    assert!(text.contains("2 mutants, 1 killed, 1 survived, mutation score 50%"), "{text}");
    assert!(text.contains("the tests do not notice it"), "{text}");
    assert!(text.contains("equivalent mutant"), "{text}");
    assert_restored(dir.path());
}

#[test]
fn mutate_json_is_one_value_and_a_test_that_asserts_nothing_scores_zero() {
    let dir = mutate_repo();
    let output = beast(dir.path(), &["--json", "mutate", "src.rs", "--test-command", "true"]);
    assert_eq!(output.status.code(), Some(0), "{}", text_of(&output));
    let value = json_of(&output);
    assert_eq!(value["file"], "src.rs");
    assert_eq!(value["sites_found"], 2);
    assert_eq!(value["survived"], 2);
    assert_eq!(value["killed"], 0);
    assert_eq!(value["score_percent"], 0);
    let mutants = value["mutants"].as_array().unwrap();
    assert_eq!(mutants.len(), 2);
    assert_eq!(mutants[0]["original"], "+");
    assert_eq!(mutants[0]["replacement"], "-");
    assert_eq!(mutants[0]["line"], 2);
    assert_eq!(mutants[0]["outcome"], "SURVIVED");
    assert_restored(dir.path());
}

#[test]
fn mutate_max_samples_and_a_hanging_mutant_times_out() {
    let dir = mutate_repo();
    let output = beast(
        dir.path(),
        &[
            "mutate",
            "src.rs",
            "--test-command",
            "grep -q 'a + b' src.rs || sleep 30",
            "--max",
            "1",
            "--timeout-secs",
            "2",
        ],
    );
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("testing 1 of 2 mutation sites"), "{text}");
    assert!(text.contains("src.rs:2 + -> -  TIMEOUT"), "{text}");
    assert!(!text.contains("src.rs:6"), "{text}");
    assert!(text.contains("1 mutants, 1 killed (1 of them by timeout), 0 survived"), "{text}");
    assert_restored(dir.path());
}

#[test]
fn mutate_with_a_failing_baseline_exits_2_and_runs_no_mutant() {
    let dir = mutate_repo();
    let output = beast(dir.path(), &["mutate", "src.rs", "--test-command", "exit 3"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(text.contains("exited 3 on the unmodified src.rs"), "{text}");
    assert!(!text.contains("KILLED") && !text.contains("SURVIVED"), "{text}");
    assert_restored(dir.path());
}

#[test]
fn mutate_refuses_when_the_policy_denies_exec_and_runs_when_it_allows() {
    let dir = mutate_repo();
    assert!(beast(dir.path(), &["init"]).status.success());
    let config = dir.path().join(".beast/config.toml");
    let before = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, before.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    // A bare `sh -c` would have run the command; the guarded shell refuses it, and the file
    // was never mutated.
    let output = beast(dir.path(), &["mutate", "src.rs", "--test-command", "true"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(text.contains("Exec is not granted") && text.contains("no mutant was run"), "{text}");
    assert!(!text.contains("KILLED") && !text.contains("SURVIVED"), "{text}");
    assert_restored(dir.path());

    std::fs::write(&config, before).unwrap();
    let output = beast(dir.path(), &["mutate", "src.rs", "--test-command", "true"]);
    assert_eq!(output.status.code(), Some(0), "{}", text_of(&output));
    assert_restored(dir.path());
}

#[test]
fn a_run_whose_test_command_the_policy_refuses_is_blocked_and_not_verified() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("ok.txt"), "ready\n").unwrap();
    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"done"}]"#).unwrap();
    let contract = dir.path().join("contract.toml");
    std::fs::write(
        &contract,
        "id = \"file\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"ok\"\npath = \"ok.txt\"\ntext = \"ready\"\n",
    )
    .unwrap();
    let run = |dir: &std::path::Path| {
        let output = beast(
            dir,
            &[
                "run",
                "--task",
                "check the file",
                "--script",
                script.to_str().unwrap(),
                "--contract",
                contract.to_str().unwrap(),
                "--test-command",
                "true",
                "--json",
            ],
        );
        (output.status.code(), json_of(&output))
    };
    // The same run verifies when the command may run.
    let (code, report) = run(dir.path());
    assert_eq!((code, report["verdict"].as_str()), (Some(0), Some("verified")), "{report}");

    let config = dir.path().join(".beast/config.toml");
    let before = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, before.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    let (code, report) = run(dir.path());
    assert_eq!(report["verdict"], "blocked", "{report}");
    assert_ne!(code, Some(0), "{report}");
    let limitations = report["limitations"].to_string();
    assert!(limitations.contains("Exec is not granted"), "{limitations}");
    let session = report["session_id"].as_str().unwrap();
    let replay = String::from_utf8(beast(dir.path(), &["replay", session]).stdout).unwrap();
    assert!(replay.contains("tests_blocked") && !replay.contains("tests_measured"), "{replay}");
    // `beast test` runs its command the same way.
    let tested = beast(dir.path(), &["test", "--command", "true"]);
    assert!(!tested.status.success());
    assert!(text_of(&tested).contains("Exec is not granted"), "{}", text_of(&tested));
    // No failure set was measured, so the session cannot be verified against one later.
    std::fs::write(&config, before).unwrap();
    assert!(beast(dir.path(), &["test", "--command", "true"]).status.success());
    let again = beast(dir.path(), &["verify", "--session", session]);
    assert!(!again.status.success());
    assert!(text_of(&again).contains("did not run"), "{}", text_of(&again));
}

#[test]
fn mutate_refuses_a_modified_an_untracked_and_an_outside_file() {
    let dir = mutate_repo();
    let edited = format!("{MUTATE_SOURCE}// my edit\n");
    std::fs::write(dir.path().join("src.rs"), &edited).unwrap();
    let output = beast(dir.path(), &["mutate", "src.rs", "--test-command", "true"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(text.contains("uncommitted changes; commit or stash"), "{text}");
    assert_eq!(std::fs::read_to_string(dir.path().join("src.rs")).unwrap(), edited);
    assert!(!dir.path().join(".beast/mutate-backup").exists());

    std::fs::write(dir.path().join("new.rs"), MUTATE_SOURCE).unwrap();
    let output = beast(dir.path(), &["mutate", "new.rs", "--test-command", "true"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(text.contains("not tracked by git"), "{text}");
    assert_eq!(std::fs::read_to_string(dir.path().join("new.rs")).unwrap(), MUTATE_SOURCE);

    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("lib.rs"), MUTATE_SOURCE).unwrap();
    std::os::unix::fs::symlink(outside.path().join("lib.rs"), dir.path().join("link.rs")).unwrap();
    for file in ["link.rs", "../lib.rs"] {
        let output = beast(dir.path(), &["mutate", file, "--test-command", "true"]);
        let text = text_of(&output);
        assert_eq!(output.status.code(), Some(2), "{file}: {text}");
        assert!(text.contains("outside the workspace"), "{file}: {text}");
    }
    assert_eq!(std::fs::read_to_string(outside.path().join("lib.rs")).unwrap(), MUTATE_SOURCE);
}

/// Start `beast mutate` with a test command that blocks on the first mutant
/// (`a - b`) until `release` exists, and wait until it is blocked there.
fn start_blocked_mutate(dir: &std::path::Path) -> std::process::Child {
    let command = "if grep -q 'a - b' src.rs; then touch started; i=0; while [ ! -f release ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done; fi";
    let child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir)
        .args(["mutate", "src.rs", "--test-command", command, "--timeout-secs", "60"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("beast binary");
    let start = std::time::Instant::now();
    while !dir.join("started").exists() {
        assert!(start.elapsed() < std::time::Duration::from_secs(30), "the mutant never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    child
}

#[test]
fn mutate_interrupted_mid_mutant_kills_the_test_and_restores_the_file() {
    for signal in ["-INT", "-TERM"] {
        let dir = mutate_repo();
        let child = start_blocked_mutate(dir.path());
        assert!(std::fs::read_to_string(dir.path().join("src.rs")).unwrap().contains("a - b"));
        let sent = Command::new("kill").args([signal, &child.id().to_string()]).status().unwrap();
        assert!(sent.success());
        let output = wait_for_child(child, std::time::Duration::from_secs(30));
        assert_eq!(output.status.code(), Some(130), "{signal}: {}", text_of(&output));
        assert_restored(dir.path());
    }
}

#[test]
fn mutate_killed_outright_leaves_a_backup_and_the_next_run_refuses_until_restored() {
    let dir = mutate_repo();
    let child = start_blocked_mutate(dir.path());
    let sent = Command::new("kill").args(["-KILL", &child.id().to_string()]).status().unwrap();
    assert!(sent.success());
    let _ = wait_for_child(child, std::time::Duration::from_secs(30));
    std::fs::write(dir.path().join("release"), "").unwrap();

    let backup = dir.path().join(".beast/mutate-backup/src.rs");
    assert_eq!(std::fs::read(&backup).unwrap(), MUTATE_SOURCE.as_bytes());
    let mutated = std::fs::read_to_string(dir.path().join("src.rs")).unwrap();
    assert!(mutated.contains("a - b"), "{mutated}");

    let output = beast(dir.path(), &["mutate", "src.rs", "--test-command", "true"]);
    let text = text_of(&output);
    assert_eq!(output.status.code(), Some(2), "{text}");
    assert!(text.contains("unfinished mutation run"), "{text}");
    assert!(text.contains(".beast/mutate-backup/src.rs"), "{text}");
    assert!(!text.contains("commit or stash"), "{text}");
    assert_eq!(std::fs::read_to_string(dir.path().join("src.rs")).unwrap(), mutated);

    std::fs::copy(&backup, dir.path().join("src.rs")).unwrap();
    std::fs::remove_file(&backup).unwrap();
    assert_restored(dir.path());
}

// ---- beast bench: local suites, ablations, compare -------------------------

fn suite_path(name: &str) -> String {
    format!("{}/../../bench/{name}.toml", env!("CARGO_MANIFEST_DIR"))
}

/// The fields of a run that come from the event record, never from the clock.
fn bench_fingerprint(results: &serde_json::Value) -> Vec<serde_json::Value> {
    results["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| {
            let mut kept = run.clone();
            let object = kept.as_object_mut().unwrap();
            // Times and ids differ between runs by design.
            for field in ["wall_ms", "session_id", "workspace"] {
                object.remove(field);
            }
            kept
        })
        .collect()
}

fn bench_run(
    dir: &std::path::Path,
    suite: &str,
    out: &str,
    extra: &[&str],
) -> std::process::Output {
    let suite = suite_path(suite);
    let mut args = vec!["bench", "run", suite.as_str(), "--out", out, "--json"];
    args.extend_from_slice(extra);
    beast(dir, &args)
}

#[test]
fn bench_smoke_suite_runs_through_the_real_run_path_with_exact_counts() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("smoke.json");
    let run = bench_run(dir.path(), "smoke", out.to_str().unwrap(), &["--keep-workspaces"]);
    // The suite ran; one task fails on purpose, so there is no failure exit status.
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let stdout = json_of(&run);
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(stdout["runs"], written["runs"]);

    assert_eq!(written["schema"], "beast-bench-results/1");
    assert!(written["note"].as_str().unwrap().contains("not SWE-bench or Terminal-Bench"));
    assert_eq!(written["summary"]["runs"], 3);
    assert_eq!(written["summary"]["passed"], 2);
    assert_eq!(written["summary"]["failed"], 1);
    assert_eq!(written["summary"]["errored"], 0);
    let verdicts: Vec<(String, String, bool)> = written["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| {
            (
                run["task"].as_str().unwrap().to_string(),
                run["verdict"].as_str().unwrap().to_string(),
                run["passed"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        verdicts,
        vec![
            ("fix-greeting".to_string(), "verified".to_string(), true),
            ("fix-sum".to_string(), "verified".to_string(), true),
            ("wrong-fix".to_string(), "rejected".to_string(), false),
        ]
    );
    for run in written["runs"].as_array().unwrap() {
        assert_eq!(run["turns"], 2, "{run}");
        assert_eq!(run["tool_calls"], 1, "{run}");
        assert!(run["events"].as_u64().unwrap() > 5);
        // A scripted provider's token counts are placeholders and are not recorded as reported.
        assert!(run["input_tokens_reported"].is_null());
    }

    // The session id is real: the kept workspace's store holds it with an intact chain.
    let first = &written["runs"][0];
    let workspace = first["workspace"].as_str().unwrap().to_string();
    let inspect = json_of(&beast(
        std::path::Path::new(&workspace),
        &["inspect", first["session_id"].as_str().unwrap(), "--json"],
    ));
    assert_eq!(inspect["event_chain"]["intact"], true);
    assert_eq!(inspect["certificate"]["body"]["verdict"], "verified");
    // The change was made in the temporary workspace, never in the suite's fixture.
    assert_eq!(
        std::fs::read_to_string(std::path::Path::new(&workspace).join("greeting.txt")).unwrap(),
        "Hello, world\n"
    );
    assert_eq!(
        std::fs::read_to_string(
            suite_path("smoke").replace("smoke.toml", "fixtures/greeting/greeting.txt")
        )
        .unwrap(),
        "Helo, world\n"
    );
    for run in written["runs"].as_array().unwrap() {
        std::fs::remove_dir_all(run["workspace"].as_str().unwrap()).unwrap();
    }

    // The text summary and the exit status for a caller that wants every run to pass.
    let text = beast(
        dir.path(),
        &[
            "bench",
            "run",
            &suite_path("smoke"),
            "--out",
            out.to_str().unwrap(),
            "--require-all-pass",
        ],
    );
    assert_eq!(text.status.code(), Some(1));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("2 passed, 1 failed, 0 errored of 3"), "{text}");
    assert!(text.contains("not SWE-bench or Terminal-Bench"), "{text}");
    assert!(text.contains("mode: script (offline"), "{text}");
    assert!(text.contains("wrong-fix") && text.contains("FAIL"), "{text}");

    // The second suite passes completely, and the default results path is under .beast/bench/.
    let multistep =
        beast(dir.path(), &["bench", "run", &suite_path("multistep"), "--require-all-pass"]);
    assert!(multistep.status.success(), "{}", String::from_utf8_lossy(&multistep.stderr));
    let stored: Vec<_> = std::fs::read_dir(dir.path().join(".beast/bench")).unwrap().collect();
    assert_eq!(stored.len(), 1);
    assert!(String::from_utf8(multistep.stdout)
        .unwrap()
        .contains("2 passed, 0 failed, 0 errored of 2"));
}

#[test]
fn bench_script_runs_are_deterministic_apart_from_time() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
    for out in [&a, &b] {
        let run = bench_run(dir.path(), "smoke", out.to_str().unwrap(), &["--repeat", "2"]);
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    }
    let read = |path: &std::path::Path| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let (first, second) = (read(&a), read(&b));
    assert_eq!(first["runs"].as_array().unwrap().len(), 6);
    assert_eq!(bench_fingerprint(&first), bench_fingerprint(&second));
    // Sessions are new each time.
    assert_ne!(first["runs"][0]["session_id"], second["runs"][0]["session_id"]);

    let compare = beast(
        dir.path(),
        &["bench", "compare", a.to_str().unwrap(), b.to_str().unwrap(), "--json"],
    );
    let compare = json_of(&compare);
    assert_eq!(compare["identical"], true);
    assert_eq!(compare["tasks_changed"], 0);
}

#[test]
fn bench_compare_reports_the_difference_an_ablation_makes_and_refuses_other_suites() {
    let dir = tempfile::tempdir().unwrap();
    let (base, ablated, other) = (
        dir.path().join("base.json"),
        dir.path().join("ablated.json"),
        dir.path().join("other.json"),
    );
    assert!(bench_run(dir.path(), "smoke", base.to_str().unwrap(), &[]).status.success());
    // One request allows the first model reply and then stops the run before it can finish.
    let run = bench_run(
        dir.path(),
        "smoke",
        ablated.to_str().unwrap(),
        &["--ablate", "budget.max_requests=1"],
    );
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let results = json_of(&run);
    assert_eq!(results["ablations"][0]["key"], "budget.max_requests");
    assert_eq!(results["summary"]["passed"], 0);
    assert!(results["runs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|run| run["verdict"] == "budget_exhausted"));

    let compare = json_of(&beast(
        dir.path(),
        &["bench", "compare", base.to_str().unwrap(), ablated.to_str().unwrap(), "--json"],
    ));
    assert_eq!(compare["identical"], false);
    assert_eq!(compare["outcomes_changed"], 2);
    assert_eq!(compare["right_ablations"][0]["value"], "1");
    let changed: Vec<&str> = compare["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|task| task["outcome_changed"] == true)
        .map(|task| task["task"].as_str().unwrap())
        .collect();
    assert_eq!(changed, ["fix-greeting", "fix-sum"]);

    let text = String::from_utf8(
        beast(dir.path(), &["bench", "compare", base.to_str().unwrap(), ablated.to_str().unwrap()])
            .stdout,
    )
    .unwrap();
    assert!(text.contains("OUTCOME CHANGED"), "{text}");
    assert!(text.contains("pass rate 66.7% -> 0.0%"), "{text}");
    assert!(text.contains("B ablations: budget.max_requests=1"), "{text}");

    // A different suite cannot be compared.
    assert!(bench_run(dir.path(), "multistep", other.to_str().unwrap(), &[]).status.success());
    let refused =
        beast(dir.path(), &["bench", "compare", base.to_str().unwrap(), other.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("different suites"));
}

#[test]
fn bench_refuses_unsafe_ablations_protected_output_and_live_without_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("never.json");
    for key in [
        "policy.allow=network",
        "require_os_network_isolation=false",
        "eval.holdout=off",
        "contracts.protected=off",
        "security.paths=none",
        "unknown_key=1",
        "budget.max_requests=lots",
    ] {
        let run = bench_run(dir.path(), "smoke", out.to_str().unwrap(), &["--ablate", key]);
        assert!(!run.status.success(), "{key}");
        assert!(!out.exists(), "{key}");
    }
    let refused = bench_run(
        dir.path(),
        "smoke",
        out.to_str().unwrap(),
        &["--ablate", "policy.allow=network"],
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("touches policy"));

    // Results are never written under a protected directory.
    for protected in ["eval/holdout/r.json", "security/r.json", "contracts/protected/r.json"] {
        let path = dir.path().join(protected);
        let run = bench_run(dir.path(), "smoke", path.to_str().unwrap(), &[]);
        assert!(!run.status.success(), "{protected}");
        assert!(!path.exists(), "{protected}");
    }

    // A suite with a live task is refused as a whole unless --live is passed, before any run.
    let suite_dir = dir.path().join("suite");
    std::fs::create_dir_all(suite_dir.join("fx")).unwrap();
    std::fs::write(suite_dir.join("fx/a.txt"), "a\n").unwrap();
    let task = |id: &str, mode: &str, script: &str| {
        format!(
            "[[tasks]]\nid = \"{id}\"\nfixture = \"fx\"\ntask = \"make a.txt say b\"\nmode = \"{mode}\"\n\
             [tasks.contract]\nid = \"c\"\n[[tasks.contract.requirements]]\ntype = \"file_contains\"\nid = \"r\"\npath = \"a.txt\"\ntext = \"b\"\n{script}"
        )
    };
    let script = "[[tasks.script]]\ntype = \"tool\"\nname = \"write_file\"\narguments = { path = \"a.txt\", content = \"b\\n\" }\n";
    let suite = suite_dir.join("mixed.toml");
    std::fs::write(
        &suite,
        format!(
            "id = \"mixed\"\n{}\n{}",
            task("scripted", "script", script),
            task("live-one", "live", "")
        ),
    )
    .unwrap();
    let gated = beast(
        dir.path(),
        &["bench", "run", suite.to_str().unwrap(), "--out", out.to_str().unwrap()],
    );
    assert!(!gated.status.success());
    let stderr = String::from_utf8_lossy(&gated.stderr);
    assert!(stderr.contains("--live") && stderr.contains("spend money"), "{stderr}");
    assert!(!out.exists());

    // With --live in a workspace that has no configuration, the live task is a recorded error and the
    // scripted task still runs. The run does not crash.
    let live = beast(
        dir.path(),
        &[
            "bench",
            "run",
            suite.to_str().unwrap(),
            "--live",
            "--out",
            out.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(live.status.success(), "{}", String::from_utf8_lossy(&live.stderr));
    let results = json_of(&live);
    assert_eq!(results["live"], true);
    assert_eq!(results["summary"]["passed"], 1);
    assert_eq!(results["summary"]["errored"], 1);
    assert_eq!(results["runs"][1]["verdict"], "error");
    assert!(results["runs"][1]["error"].as_str().unwrap().contains("beast init"));
    assert!(String::from_utf8(
        beast(
            dir.path(),
            &["bench", "run", suite.to_str().unwrap(), "--live", "--out", out.to_str().unwrap()]
        )
        .stdout
    )
    .unwrap()
    .contains("LIVE: tasks in mode live called the configured provider and may have spent money"));

    // With a configured (mock) provider, a live task has no script: it ends unverified, never passed.
    assert!(beast(dir.path(), &["init"]).status.success());
    let live = json_of(&beast(
        dir.path(),
        &[
            "bench",
            "run",
            suite.to_str().unwrap(),
            "--live",
            "--out",
            out.to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(live["runs"][1]["mode"], "live");
    assert_eq!(live["runs"][1]["passed"], false);
    assert_ne!(live["runs"][1]["verdict"], "error");
    assert_eq!(live["summary"]["passed"], 1);

    // A suite whose contract is empty is refused when it loads.
    std::fs::write(
        suite_dir.join("empty.toml"),
        "id = \"e\"\n[[tasks]]\nid = \"t\"\nfixture = \"fx\"\ntask = \"x\"\nmode = \"script\"\n[tasks.contract]\nid = \"c\"\n[[tasks.script]]\ntype = \"text\"\ntext = \"done\"\n",
    )
    .unwrap();
    let empty =
        beast(dir.path(), &["bench", "run", suite_dir.join("empty.toml").to_str().unwrap()]);
    assert!(!empty.status.success());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("no requirement"));
}

// ---- beast improve sweep: parameter sweep with a validation suite -----------

fn improve_suite(name: &str) -> String {
    format!("{}/../../bench/improve/{name}.toml", env!("CARGO_MANIFEST_DIR"))
}

fn improve_suite_dir() -> std::path::PathBuf {
    std::path::Path::new(&improve_suite("train")).parent().unwrap().to_path_buf()
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Every file under `root`, by relative path, with its bytes.
fn tree_snapshot(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let name = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.insert(name, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// `section.key -> value` for every `key = value` line of a TOML config.
fn config_map(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut section = String::new();
    let mut map = std::collections::BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            section = format!("{name}.");
        } else if let Some((key, value)) = line.split_once(" = ") {
            map.insert(format!("{section}{key}"), value.to_string());
        }
    }
    map
}

/// An initialised workspace whose config allows 2 model requests, so the train
/// suite's three-request task runs out of budget at baseline.
fn improve_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let path = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("max_requests = 40"));
    std::fs::write(&path, text.replace("max_requests = 40", "max_requests = 2")).unwrap();
    // A file outside .beast/ that no sweep may touch.
    std::fs::write(dir.path().join("notes.txt"), "mine\n").unwrap();
    dir
}

fn sweep_with(
    dir: &std::path::Path,
    train: &str,
    validate: &str,
    extra: &[&str],
) -> std::process::Output {
    let mut args = vec!["improve", "sweep", "--train", train, "--validate", validate, "--json"];
    args.extend_from_slice(extra);
    beast(dir, &args)
}

fn sweep(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    sweep_with(dir, &improve_suite("train"), &improve_suite("validate"), extra)
}

fn stderr_of(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn improve_sweep_picks_the_larger_request_budget_and_changes_nothing_without_apply() {
    let dir = improve_workspace();
    let out_dir = tempfile::tempdir().unwrap();
    let report_path = out_dir.path().join("report.json");
    let workspace_before = tree_snapshot(dir.path());
    let suites_before = tree_snapshot(&improve_suite_dir());

    let run = sweep(
        dir.path(),
        &["--param", "budget.max_requests=1,4", "--out", report_path.to_str().unwrap()],
    );
    assert!(run.status.success(), "{}", stderr_of(&run));
    let body = json_of(&run);
    assert_eq!(body["applied"], serde_json::Value::Null);
    let report = &body["report"];
    assert_eq!(report["schema"], "beast-improve-sweep/1");
    assert_eq!(report["train"]["id"], "improve-train");
    assert_eq!(report["validate"]["id"], "improve-validate");
    assert!(report["ordering"].as_str().unwrap().contains(
        "pass rate on train (higher), then mean estimated cost (lower), then mean turns (lower)"
    ));
    assert!(report["caveat"].as_str().unwrap().contains("mostly about budgets"));
    assert!(report["note"].as_str().unwrap().contains("not SWE-bench or Terminal-Bench"));
    assert_eq!(report["min_gain"], 0.5);

    // The baseline is the config's current value: 2 requests, so one of two train tasks passes.
    assert_eq!(report["baseline"]["values"][0]["key"], "budget.max_requests");
    assert_eq!(report["baseline"]["values"][0]["value"], "2");
    assert_eq!(report["baseline"]["train"]["passed"], 1);
    assert_eq!(report["baseline"]["train"]["runs"], 2);
    assert_eq!(report["baseline"]["validate"]["passed"], 2);

    // Ranked on train: 4 requests passes both tasks, 1 request passes none.
    let candidates = report["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0]["rank"], 1);
    assert_eq!(candidates[0]["values"][0]["value"], "4");
    assert_eq!(candidates[0]["train"]["passed"], 2);
    assert_eq!(candidates[0]["validate"]["passed"], 2);
    assert_eq!(candidates[0]["verdict"], "winner");
    assert_eq!(candidates[1]["rank"], 2);
    assert_eq!(candidates[1]["values"][0]["value"], "1");
    assert_eq!(candidates[1]["train"]["passed"], 0);
    assert_eq!(candidates[1]["validate"], serde_json::Value::Null);
    assert_eq!(candidates[1]["verdict"], "no_train_gain");
    let proposal = &report["proposal"];
    assert_eq!(proposal["changes"].as_array().unwrap().len(), 1);
    assert_eq!(proposal["changes"][0]["key"], "budget.max_requests");
    assert_eq!(proposal["changes"][0]["from"], "2");
    assert_eq!(proposal["changes"][0]["to"], "4");
    assert_eq!(proposal["train_gain"], 0.5);
    assert_eq!(proposal["validate_delta"], 0.0);
    assert!(report["conclusion"]
        .as_str()
        .unwrap()
        .contains("Proposed change: budget.max_requests 2 -> 4"));

    // The report file is the same report.
    let written: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(&written["candidates"], &report["candidates"]);

    // Without --apply the workspace is byte-identical, and so are the suites and fixtures.
    assert_eq!(tree_snapshot(dir.path()), workspace_before);
    assert_eq!(tree_snapshot(&improve_suite_dir()), suites_before);

    // The text form shows the table, the ordering and the honest conclusion.
    let text = beast(
        dir.path(),
        &[
            "improve",
            "sweep",
            "--train",
            &improve_suite("train"),
            "--validate",
            &improve_suite("validate"),
            "--param",
            "budget.max_requests=1,4",
        ],
    );
    let text = String::from_utf8(text.stdout).unwrap();
    for needle in [
        "ordering: pass rate on train (higher), then mean estimated cost (lower), then mean turns (lower)",
        "mostly about budgets",
        "budget.max_requests=4",
        "WINNER",
        "no train gain",
        "Not concluded: anything about other settings, other tasks, or a live model",
        "nothing was written to the workspace",
    ] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
    assert_eq!(tree_snapshot(dir.path()), workspace_before);
}

#[test]
fn improve_sweep_blocks_a_candidate_that_improves_train_but_regresses_validate() {
    let dir = improve_workspace();
    let before = tree_snapshot(dir.path());
    // 4 requests fixes the train task, but 2 tool calls cannot do the validate task that writes three files.
    let run = sweep(
        dir.path(),
        &["--param", "budget.max_requests=2,4", "--param", "budget.max_tool_calls=2"],
    );
    assert!(run.status.success(), "{}", stderr_of(&run));
    let report = &json_of(&run)["report"];
    assert_eq!(report["baseline"]["validate"]["passed"], 2);
    let candidates = report["candidates"].as_array().unwrap();
    assert_eq!(candidates[0]["values"][0]["value"], "4");
    assert_eq!(candidates[0]["values"][1]["value"], "2");
    assert_eq!(candidates[0]["train"]["passed"], 2);
    assert_eq!(candidates[0]["validate"]["passed"], 1);
    assert_eq!(candidates[0]["verdict"], "blocked_validate_regression");
    assert_eq!(candidates[1]["verdict"], "no_train_gain");
    assert_eq!(report["proposal"], serde_json::Value::Null);
    assert!(report["conclusion"].as_str().unwrap().contains("No change is proposed"));
    assert!(report["conclusion"].as_str().unwrap().contains("scored lower on validate"));

    // --apply on that report refuses and writes nothing: the config and the event log are untouched.
    let apply = sweep(
        dir.path(),
        &["--param", "budget.max_requests=2,4", "--param", "budget.max_tool_calls=2", "--apply"],
    );
    assert!(!apply.status.success());
    assert!(stderr_of(&apply).contains("refusing to apply"), "{}", stderr_of(&apply));
    assert_eq!(tree_snapshot(dir.path()), before);

    // Swept alone, the safe value still wins: the blocked one does not hide it.
    let both = sweep(
        dir.path(),
        &["--param", "budget.max_requests=2,4", "--param", "budget.max_tool_calls=2,40"],
    );
    let report = &json_of(&both)["report"];
    let verdicts: Vec<(String, String)> = report["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                format!(
                    "{}/{}",
                    row["values"][0]["value"].as_str().unwrap(),
                    row["values"][1]["value"].as_str().unwrap()
                ),
                row["verdict"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(verdicts[0], ("4/2".to_string(), "blocked_validate_regression".to_string()));
    assert_eq!(verdicts[1], ("4/40".to_string(), "winner".to_string()));
    assert_eq!(
        report["proposal"]["changes"].as_array().unwrap().len(),
        1,
        "only the changed key is proposed"
    );
    assert_eq!(report["proposal"]["changes"][0]["key"], "budget.max_requests");
}

#[test]
fn improve_sweep_apply_writes_only_the_config_and_logs_what_changed() {
    let dir = improve_workspace();
    let before = tree_snapshot(dir.path());
    let config_before = std::fs::read_to_string(dir.path().join(".beast/config.toml")).unwrap();

    let run = sweep(dir.path(), &["--param", "budget.max_requests=1,4", "--apply"]);
    assert!(run.status.success(), "{}", stderr_of(&run));
    let body = json_of(&run);
    assert_eq!(body["applied"]["path"], ".beast/config.toml");
    assert_eq!(body["applied"]["changes"][0]["key"], "budget.max_requests");
    assert_eq!(body["applied"]["changes"][0]["from"], "2");
    assert_eq!(body["applied"]["changes"][0]["to"], "4");

    // Only the config and the event store changed.
    let after = tree_snapshot(dir.path());
    let changed: Vec<&String> = after
        .keys()
        .chain(before.keys())
        .filter(|name| before.get(*name) != after.get(*name))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    for name in &changed {
        assert!(
            *name == ".beast/config.toml" || name.starts_with(".beast/beast.db"),
            "unexpected change to {name}"
        );
    }
    assert!(changed.iter().any(|name| *name == ".beast/config.toml"));
    assert_eq!(after["notes.txt"], b"mine\n");

    // The config differs in exactly one setting.
    let config_after = std::fs::read_to_string(dir.path().join(".beast/config.toml")).unwrap();
    let (old, new) = (config_map(&config_before), config_map(&config_after));
    let differing: Vec<&String> = old
        .keys()
        .chain(new.keys())
        .filter(|key| old.get(*key) != new.get(*key))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(differing, ["budget.max_requests"]);
    assert_eq!(old["budget.max_requests"], "2");
    assert_eq!(new["budget.max_requests"], "4");

    // The change is an event with the old and the new value.
    let sessions = json_of(&beast(dir.path(), &["session", "list", "--json"]));
    let session = sessions
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["provider"] == "improve")
        .expect("an improve session");
    let replay =
        String::from_utf8(beast(dir.path(), &["replay", session["id"].as_str().unwrap()]).stdout)
            .unwrap();
    assert!(replay.contains("config_improvement"), "{replay}");
    assert!(
        replay.contains(r#""changes":[{"from":"2","key":"budget.max_requests","to":"4"}]"#),
        "{replay}"
    );
    assert!(replay.contains(r#""file":".beast/config.toml""#), "{replay}");

    // The config now holds the winner, so a second sweep has nothing to gain and --apply refuses.
    let again = sweep(dir.path(), &["--param", "budget.max_requests=1,4", "--apply"]);
    assert!(!again.status.success());
    assert!(stderr_of(&again).contains("refusing to apply"), "{}", stderr_of(&again));
    assert_eq!(
        std::fs::read_to_string(dir.path().join(".beast/config.toml")).unwrap(),
        config_after
    );

    // --apply needs an initialised workspace and spends no run without one.
    let bare = tempfile::tempdir().unwrap();
    let missing = sweep(bare.path(), &["--param", "budget.max_requests=1,4", "--apply"]);
    assert!(!missing.status.success());
    assert!(stderr_of(&missing).contains("beast init"), "{}", stderr_of(&missing));
    assert!(!bare.path().join(".beast").exists());
}

#[test]
fn improve_revert_restores_the_config_an_applied_sweep_changed() {
    let dir = improve_workspace();
    let path = dir.path().join(".beast/config.toml");
    let config_before = std::fs::read_to_string(&path).unwrap();
    let run = sweep(dir.path(), &["--param", "budget.max_requests=1,4", "--apply"]);
    assert!(run.status.success(), "{}", stderr_of(&run));
    let session = json_of(&run)["applied"]["session_id"].as_str().unwrap().to_string();
    let config_after = std::fs::read_to_string(&path).unwrap();
    assert_ne!(config_after, config_before);

    // A session that applied nothing is refused and the config stays.
    let unknown = beast(dir.path(), &["improve", "revert", "improve-nothing"]);
    assert!(!unknown.status.success());
    assert!(stderr_of(&unknown).contains("no config_improvement event"), "{}", stderr_of(&unknown));

    // A later edit of the config is not overwritten.
    std::fs::write(&path, format!("{config_after}# edited later\n")).unwrap();
    let edited = beast(dir.path(), &["improve", "revert", &session]);
    assert!(!edited.status.success());
    assert!(stderr_of(&edited).contains("has changed since"), "{}", stderr_of(&edited));
    std::fs::write(&path, &config_after).unwrap();

    let reverted = beast(dir.path(), &["improve", "revert", &session, "--json"]);
    assert!(reverted.status.success(), "{}", stderr_of(&reverted));
    let body = json_of(&reverted);
    assert_eq!(body["reverted_session_id"], session.as_str());
    assert_eq!(body["changes"][0]["key"], "budget.max_requests");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), config_before);
    // The revert is an event, and the sweep is not reverted twice.
    let replay = String::from_utf8(
        beast(dir.path(), &["replay", body["session_id"].as_str().unwrap()]).stdout,
    )
    .unwrap();
    assert!(replay.contains("config_revert"), "{replay}");
    assert!(replay.contains(&session), "{replay}");
    let twice = beast(dir.path(), &["improve", "revert", &session]);
    assert!(!twice.status.success());
    assert!(stderr_of(&twice).contains("already reverted"), "{}", stderr_of(&twice));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), config_before);
}

#[test]
fn improve_sweep_refuses_same_suite_and_overlapping_suites() {
    let dir = improve_workspace();
    let before = tree_snapshot(dir.path());
    let train = improve_suite("train");
    let validate = improve_suite("validate");
    let param = ["--param", "budget.max_requests=1,4"];

    let same = sweep_with(dir.path(), &train, &train, &param);
    assert!(!same.status.success());
    assert!(stderr_of(&same).contains("same file"), "{}", stderr_of(&same));

    // A copy of the suite under another name still has the same suite id and the same task ids.
    let copies = tempfile::tempdir().unwrap();
    copy_tree(std::path::Path::new(&train).parent().unwrap(), copies.path());
    let text = std::fs::read_to_string(copies.path().join("train.toml")).unwrap();
    let renamed = copies.path().join("renamed.toml");
    std::fs::write(&renamed, &text).unwrap();
    let same_id = sweep_with(dir.path(), &train, renamed.to_str().unwrap(), &param);
    assert!(!same_id.status.success());
    assert!(stderr_of(&same_id).contains("same suite id"), "{}", stderr_of(&same_id));

    let other_id = copies.path().join("other-id.toml");
    std::fs::write(&other_id, text.replace("id = \"improve-train\"", "id = \"improve-other\""))
        .unwrap();
    let shared = sweep_with(dir.path(), &train, other_id.to_str().unwrap(), &param);
    assert!(!shared.status.success());
    let message = stderr_of(&shared);
    assert!(
        message.contains("share task ids") && message.contains("train-two-requests"),
        "{message}"
    );

    // Different suites with different tasks are accepted.
    assert!(sweep_with(dir.path(), &train, &validate, &param).status.success());
    assert_eq!(tree_snapshot(dir.path()), before);
}

#[test]
fn improve_sweep_refuses_protected_suites_and_report_paths() {
    let dir = improve_workspace();
    let before = tree_snapshot(dir.path());
    let train = improve_suite("train");
    let validate = improve_suite("validate");
    let param = ["--param", "budget.max_requests=1,4"];
    let scratch = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(&validate).parent().unwrap();

    for (protected, needle) in [
        ("eval/holdout", "holdout"),
        ("security", "security/"),
        ("contracts/protected", "contracts/protected"),
    ] {
        let place = scratch.path().join(protected);
        copy_tree(source, &place);
        let suite_in_place = place.join("validate.toml");
        let placed_before = tree_snapshot(&place);
        // As the validation suite (the holdout is only for humans) and as the train suite.
        for (t, v) in [
            (train.as_str(), suite_in_place.to_str().unwrap()),
            (suite_in_place.to_str().unwrap(), validate.as_str()),
        ] {
            let run = sweep_with(dir.path(), t, v, &param);
            assert!(!run.status.success(), "{protected}");
            let message = stderr_of(&run);
            assert!(message.contains(needle), "{protected}: {message}");
            assert!(message.contains("protected"), "{protected}: {message}");
        }
        assert_eq!(tree_snapshot(&place), placed_before);
    }

    // A link that leads into the holdout is refused by where it ends up.
    #[cfg(unix)]
    {
        let alias = scratch.path().join("alias");
        std::os::unix::fs::symlink(scratch.path().join("eval/holdout"), &alias).unwrap();
        let run =
            sweep_with(dir.path(), &train, alias.join("validate.toml").to_str().unwrap(), &param);
        assert!(!run.status.success());
        assert!(stderr_of(&run).contains("holdout"), "{}", stderr_of(&run));
    }

    // The report may not be written into a protected directory, a suite, a fixture, or .beast/ state.
    let copy = scratch.path().join("copy");
    copy_tree(source, &copy);
    let copy_before = tree_snapshot(&copy);
    let config_path = dir.path().join(".beast/config.toml");
    for out in [
        scratch.path().join("security/report.json"),
        scratch.path().join("eval/holdout/report.json"),
        copy.join("train.toml"),
        copy.join("fixtures/blank/report.json"),
        config_path.clone(),
        dir.path().join(".beast/beast.db"),
    ] {
        let run = sweep_with(
            dir.path(),
            copy.join("train.toml").to_str().unwrap(),
            copy.join("validate.toml").to_str().unwrap(),
            &["--param", "budget.max_requests=1,4", "--out", out.to_str().unwrap()],
        );
        assert!(!run.status.success(), "{out:?}");
        assert!(stderr_of(&run).contains(out.to_str().unwrap()), "{out:?}: {}", stderr_of(&run));
    }
    assert_eq!(tree_snapshot(&copy), copy_before);
    assert!(!scratch.path().join("security/report.json").exists());
    assert_eq!(tree_snapshot(dir.path()), before);
}

#[test]
fn improve_sweep_refuses_keys_that_touch_policy_credentials_or_its_own_evaluation() {
    let dir = improve_workspace();
    let before = tree_snapshot(dir.path());
    let suites = tree_snapshot(std::path::Path::new(&improve_suite("train")).parent().unwrap());
    for (key, needle) in [
        ("policy.allow=network", "policy"),
        ("security.paths=none", "security"),
        ("eval.holdout=1", "evaluation criteria"),
        ("require_os_network_isolation=false", "network"),
        ("base_url=http://x", "credentials"),
        ("api_key_env=KEY", "credentials"),
        ("provider=openai", "credentials"),
        // Keys that would touch the suite, the scorer or the contract that judge the sweep.
        ("suite=other.toml", "evaluation criteria"),
        ("scorer.weights=1", "scorer"),
        ("fixture=x", "fixtures"),
        ("contract.protect_tests=false", "evaluation criteria"),
        // Not on the allow-list at all.
        ("shell_cpu_seconds=1", "not ablatable"),
    ] {
        for apply in [false, true] {
            let mut extra = vec!["--param", key];
            if apply {
                extra.push("--apply");
            }
            let run = sweep(dir.path(), &extra);
            assert!(!run.status.success(), "{key}");
            let message = stderr_of(&run);
            assert!(
                message.contains("refused") || message.contains("not ablatable"),
                "{key}: {message}"
            );
            assert!(message.contains(needle), "{key} should mention {needle}: {message}");
        }
    }
    assert_eq!(tree_snapshot(dir.path()), before);
    assert_eq!(tree_snapshot(&improve_suite_dir()), suites);
}

#[test]
fn improve_sweep_caps_the_grid_and_checks_its_arguments() {
    let dir = improve_workspace();
    let wide = sweep(
        dir.path(),
        &["--param", "budget.max_requests=1,2,3,4,5", "--param", "budget.max_tool_calls=1,2,3,4"],
    );
    assert!(!wide.status.success());
    let message = stderr_of(&wide);
    assert!(message.contains("20 combinations") && message.contains("limit is 16"), "{message}");

    // Sixteen is allowed.
    let edge = sweep(
        dir.path(),
        &["--param", "budget.max_requests=1,2,3,4", "--param", "budget.max_tool_calls=40,41,42,43"],
    );
    assert!(edge.status.success(), "{}", stderr_of(&edge));
    assert_eq!(json_of(&edge)["report"]["grid_size"], 16);

    for extra in [vec!["--min-gain", "2"], vec!["--min-gain", "-0.1"], vec!["--repeat", "0"]] {
        let mut args = vec!["--param", "budget.max_requests=1,4"];
        args.extend(extra.iter());
        assert!(!sweep(dir.path(), &args).status.success(), "{extra:?}");
    }
    assert!(!sweep(dir.path(), &[]).status.success());

    // A margin above what any candidate can gain proposes nothing, and says why.
    let strict = sweep(dir.path(), &["--param", "budget.max_requests=1,4", "--min-gain", "0.75"]);
    let report = &json_of(&strict)["report"];
    assert_eq!(report["proposal"], serde_json::Value::Null);
    assert_eq!(report["candidates"][0]["verdict"], "no_train_gain");
    assert!(report["conclusion"].as_str().unwrap().contains("by at least 75.0 points"));
}

// ---- ask: capability negotiation, images, structured output, Gemini ---------
//
// The endpoints here are loopback servers started by the test. The reply
// shapes are written from the providers' documentation. None of this has run
// against a real provider.

type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>;

/// Answer one canned reply per request, in order, and record the path, the
/// lower-cased header block and the JSON body of each request.
fn serve_capturing(replies: Vec<(&'static str, String)>) -> (String, Seen) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen: Seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for (content_type, body) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let at = loop {
                let n = socket.read(&mut chunk).unwrap();
                assert!(n > 0, "client closed early");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at;
                }
            };
            let head = String::from_utf8_lossy(&buf[..at]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            let mut rest = buf.split_off(at + 4);
            while rest.len() < length {
                let n = socket.read(&mut chunk).unwrap();
                rest.extend_from_slice(&chunk[..n]);
            }
            let path = head.lines().next().unwrap().split(' ').nth(1).unwrap().to_string();
            log.lock().unwrap().push((path, head, serde_json::from_slice(&rest).unwrap()));
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes());
        }
    });
    (url, seen)
}

fn card_toml(id: &str, provider: &str, extra: &str) -> String {
    format!(
        "[[models]]\nid = \"{id}\"\nprovider = \"{provider}\"\ncontext_window = 100000\n\
         input_cost_per_mtok_micros = 0\noutput_cost_per_mtok_micros = 0\nsupports_tools = true\n\
         supports_streaming = false\nlocal = false\ntier = \"fast\"\nverified_limits = false\n{extra}\n"
    )
}

fn ask_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    // The first bytes of a PNG: the type is read from them, not from the name.
    std::fs::write(
        dir.path().join("shot.png"),
        [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0],
    )
    .unwrap();
    dir
}

fn beast_ask(
    dir: &std::path::Path,
    base: &str,
    provider: &str,
    model: &str,
    key_env: (&str, &str),
    args: &[&str],
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_beast"));
    command
        .arg("--workspace")
        .arg(dir)
        .args(["ask"])
        .args(args)
        .args(["--provider", provider, "--model", model, "--base-url", base, "--json"])
        .env(key_env.0, key_env.1);
    command.output().expect("beast binary")
}

#[test]
fn ask_refuses_an_image_for_a_card_without_vision_and_an_image_outside_the_workspace_before_any_request(
) {
    let dir = ask_workspace();
    let (base, seen) = serve_capturing(vec![]);
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml("undeclared-model", "openai", "")
            + &card_toml("text-only-model", "openai", "supports_vision = false"),
    )
    .unwrap();

    // A card that says nothing about vision is not assumed to have it.
    for (model, said) in
        [("undeclared-model", "not declare"), ("text-only-model", "no image input")]
    {
        let out = beast_ask(
            dir.path(),
            &base,
            "openai",
            model,
            ("OPENAI_API_KEY", "k"),
            &["what is this", "--image", "shot.png"],
        );
        assert!(!out.status.success(), "{model}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("1 image") && err.contains(said), "{model}: {err}");
    }
    // A model with no card at all is refused the same way.
    let out = beast_ask(
        dir.path(),
        &base,
        "openai",
        "no-such-card",
        ("OPENAI_API_KEY", "k"),
        &["what is this", "--image", "shot.png"],
    );
    assert!(!out.status.success());

    // An image outside the workspace never reaches the card check.
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("secret.png");
    std::fs::write(&elsewhere, [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]).unwrap();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml("vision-model", "openai", "supports_vision = true"),
    )
    .unwrap();
    let out = beast_ask(
        dir.path(),
        &base,
        "openai",
        "vision-model",
        ("OPENAI_API_KEY", "k"),
        &["what is this", "--image", elsewhere.to_str().unwrap()],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("workspace"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A file that is not an image is refused by its bytes, not its name.
    std::fs::write(dir.path().join("fake.png"), b"just text").unwrap();
    let out = beast_ask(
        dir.path(),
        &base,
        "openai",
        "vision-model",
        ("OPENAI_API_KEY", "k"),
        &["what is this", "--image", "fake.png"],
    );
    assert!(!out.status.success());

    assert!(seen.lock().unwrap().is_empty(), "a refused request must open no connection");
}

#[test]
fn ask_sends_an_image_and_a_schema_through_the_openai_adapter_and_reports_a_repair() {
    let dir = ask_workspace();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml(
            "vision-model",
            "openai",
            "supports_vision = true\nsupports_structured_output = true",
        ),
    )
    .unwrap();
    let schema = dir.path().join("schema.json");
    std::fs::write(
        &schema,
        r#"{"type":"object","properties":{"n":{"type":"integer"}},"required":["n"]}"#,
    )
    .unwrap();
    // The first reply does not match the schema, the repair does.
    let (base, seen) = serve_capturing(vec![
        (
            "application/json",
            r#"{"choices":[{"message":{"content":"{\"n\":\"seven\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":4}}"#.into(),
        ),
        (
            "application/json",
            r#"{"choices":[{"message":{"content":"{\"n\":7}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":40,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":16}}}"#.into(),
        ),
    ]);
    let out = beast_ask(
        dir.path(),
        &base,
        "openai",
        "vision-model",
        ("OPENAI_API_KEY", "key-abc"),
        &["what number", "--image", "shot.png", "--schema", schema.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let answer = json_of(&out);
    assert_eq!(answer["structured"], true);
    assert_eq!(answer["valid"], true);
    assert_eq!(answer["repaired"], true);
    assert_eq!(answer["mode"], "native");
    assert_eq!(answer["adapter"], "openai_chat");
    let text: serde_json::Value = serde_json::from_str(answer["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, serde_json::json!({"n": 7}));
    // Usage adds both requests; cached tokens come from the one that reported them.
    assert_eq!(answer["usage"]["input_tokens"], 60);
    assert_eq!(answer["usage"]["output_tokens"], 7);
    assert_eq!(answer["usage"]["cached_tokens"], 16);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "one request and exactly one repair");
    let (path, head, first) = &seen[0];
    assert_eq!(path, "/chat/completions");
    assert!(head.contains("authorization: bearer key-abc"), "{head}");
    assert_eq!(first["response_format"]["type"], "json_schema");
    assert_eq!(first["response_format"]["json_schema"]["name"], "response");
    assert_eq!(first["stream"], false);
    let parts = first["messages"][0]["content"].as_array().unwrap();
    assert_eq!(parts[0], serde_json::json!({"type": "text", "text": "what number"}));
    assert_eq!(parts[1]["type"], "image_url");
    assert!(parts[1]["image_url"]["url"]
        .as_str()
        .unwrap()
        .starts_with("data:image/png;base64,iVBORw0KGgo"));
    // The repair goes to the same endpoint with the problem listed and the image kept.
    let repair = &seen[1].2;
    let messages = repair["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[1]["content"], "{\"n\":\"seven\"}");
    assert!(messages[2]["content"].as_str().unwrap().contains("did not match"));
    assert_eq!(messages[0]["content"][1]["type"], "image_url");
}

#[test]
fn ask_uses_the_gemini_adapter_a_card_names_and_maps_usage_metadata() {
    let dir = ask_workspace();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml(
            "gemini-test",
            "google",
            "adapter = \"gemini_generate_content\"\nsupports_vision = true",
        ),
    )
    .unwrap();
    let (base, seen) = serve_capturing(vec![(
        "application/json",
        r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"A small image."}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":60,"candidatesTokenCount":5,"thoughtsTokenCount":2,"totalTokenCount":107}}"#.into(),
    )]);
    let out = beast_ask(
        dir.path(),
        &base,
        "google",
        "gemini-test",
        ("GEMINI_API_KEY", "g-key"),
        &["describe", "--image", "shot.png"],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let answer = json_of(&out);
    assert_eq!(answer["text"], "A small image.");
    assert_eq!(answer["adapter"], "gemini_generate_content");
    assert_eq!(answer["usage"]["input_tokens"], 100);
    assert_eq!(answer["usage"]["cached_tokens"], 60);
    assert_eq!(answer["usage"]["output_tokens"], 7);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (path, head, body) = &seen[0];
    assert_eq!(path, "/v1beta/models/gemini-test:generatecontent");
    assert!(head.contains("x-goog-api-key: g-key"), "{head}");
    let parts = &body["contents"][0]["parts"];
    // The image part comes first and the text after it, as Gemini documents for one image.
    assert_eq!(parts[0]["inlineData"]["mimeType"], "image/png");
    assert!(parts[0]["inlineData"]["data"].as_str().unwrap().starts_with("iVBORw0KGgo"));
    assert_eq!(parts[1], serde_json::json!({"text": "describe"}));
}

fn beast_run_inputs(
    dir: &std::path::Path,
    base: &str,
    model: &str,
    args: &[&str],
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_beast"));
    command
        .arg("--workspace")
        .arg(dir)
        .args(["run", "--task", "what number is in shot.png"])
        .args(args)
        .args(["--provider", "openai", "--model", model, "--base-url", base, "--json"])
        .env("OPENAI_API_KEY", "key-run");
    command.output().expect("beast binary")
}

#[test]
fn run_sends_an_image_and_a_schema_only_to_a_card_that_declares_them() {
    let dir = ask_workspace();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml(
            "vision-model",
            "openai",
            "supports_vision = true\nsupports_structured_output = true",
        ) + &card_toml("text-only", "openai", ""),
    )
    .unwrap();
    let schema = dir.path().join("schema.json");
    std::fs::write(
        &schema,
        r#"{"type":"object","properties":{"n":{"type":"integer"}},"required":["n"]}"#,
    )
    .unwrap();
    let args = ["--image", "shot.png", "--schema", schema.to_str().unwrap()];

    // A card that declares nothing refuses the image before any connection.
    let (base, seen) = serve_capturing(vec![]);
    let out = beast_run_inputs(dir.path(), &base, "text-only", &args);
    let report = json_of(&out);
    assert_eq!(report["status"], "Failed", "{report}");
    let error = report["provider_error"].as_str().unwrap();
    assert!(error.contains("1 image") && error.contains("does not declare vision"), "{error}");
    assert!(seen.lock().unwrap().is_empty(), "a refused request must open no connection");

    // A card that declares both gets the image and the schema natively.
    let (base, seen) = serve_capturing(vec![(
        "application/json",
        r#"{"choices":[{"message":{"content":"{\"n\":7}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":4}}"#.into(),
    )]);
    let out = beast_run_inputs(dir.path(), &base, "vision-model", &args);
    let report = json_of(&out);
    assert_eq!(report["status"], "Unverified", "{report}");
    assert!(report["provider_error"].is_null(), "{report}");
    assert_eq!(report["assistant"], "{\"n\":7}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (path, head, body) = &seen[0];
    assert_eq!(path, "/chat/completions");
    assert!(head.contains("authorization: bearer key-run"), "{head}");
    assert_eq!(body["response_format"]["type"], "json_schema");
    assert_eq!(body["response_format"]["json_schema"]["name"], "response");
    let user = body["messages"].as_array().unwrap().iter().find(|m| m["role"] == "user").unwrap();
    assert_eq!(user["content"][1]["type"], "image_url", "{body}");

    // The session records the check of the answer.
    let replay = beast(dir.path(), &["replay", report["session_id"].as_str().unwrap()]);
    let text = String::from_utf8_lossy(&replay.stdout);
    assert!(text.contains("structured_output"), "{text}");
}

#[test]
fn ask_names_the_conflict_when_a_card_wants_the_gemini_rest_adapter_under_the_gemini_cli_id() {
    let dir = ask_workspace();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml("gemini-test", "gemini", "adapter = \"gemini_generate_content\""),
    )
    .unwrap();
    let (base, seen) = serve_capturing(vec![]);
    let out = beast_ask(
        dir.path(),
        &base,
        "gemini",
        "gemini-test",
        ("GEMINI_API_KEY", "g-key"),
        &["hello"],
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("official CLI") && err.contains("google"), "{err}");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn model_route_excludes_cards_that_lack_a_required_capability_and_says_why() {
    let dir = ask_workspace();
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml("sees", "openai", "supports_vision = true")
            + &card_toml("blind", "openai", "supports_vision = false")
            + &card_toml("silent", "openai", ""),
    )
    .unwrap();
    let decision = json_of(&beast(dir.path(), &["model", "route", "--needs-vision", "--json"]));
    let excluded = decision["excluded"].as_array().unwrap();
    let reason = |id: &str| {
        excluded
            .iter()
            .find(|row| row["model_id"] == id)
            .map(|row| row["reason"].as_str().unwrap().to_string())
            .unwrap_or_default()
    };
    // The built-in cards declare nothing, so they are excluded too.
    assert!(reason("mock-fast").contains("not declare"), "{decision}");
    assert!(reason("blind").contains("no image input"), "{decision}");
    assert!(reason("silent").contains("not declare"), "{decision}");
    assert_eq!(decision["model_id"], "sees", "{decision}");
    assert!(reason("sees").is_empty());

    // With only cards that lack it, the router errors and lists the reasons.
    std::fs::write(dir.path().join(".beast/models.toml"), card_toml("blind", "openai", ""))
        .unwrap();
    let none = beast(dir.path(), &["model", "route", "--needs-vision", "--max-input-price", "0"]);
    assert!(!none.status.success());
    assert!(String::from_utf8_lossy(&none.stderr).contains("vision"));
}

#[test]
fn watch_follows_a_background_run_in_order_and_exits_when_the_session_ends() {
    use std::io::{BufRead, Read};
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let init = beast(dir.path(), &["init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let script = dir.path().join("script.json");
    std::fs::write(
        &script,
        r#"[{"type":"tool","name":"write_file","arguments":{"path":"a.txt","content":"x"}},
            {"type":"tool","name":"shell","arguments":{"command":"sleep 1"}},
            {"type":"text","text":"all done"}]"#,
    )
    .unwrap();

    // No session id: watch follows the first session created after it starts.
    let mut watch = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["watch", "--plain", "--interval-ms", "20", "--timeout-secs", "60"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast watch");
    let mut stderr = std::io::BufReader::new(watch.stderr.take().unwrap());
    let mut ready = String::new();
    stderr.read_line(&mut ready).unwrap();
    assert!(ready.contains("waiting for a new session"), "{ready}");

    let run = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .args(["run", "--task", "write a file", "--script", script.to_str().unwrap(), "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("background run");
    let output = wait_for_child(watch, std::time::Duration::from_secs(60));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("ended: status"), "{rest}");
    let run = wait_for_child(run, std::time::Duration::from_secs(60));
    let session = json_string_field(&String::from_utf8(run.stdout).unwrap(), "session_id");

    // The printed lines are exactly the stored events, in row order, and the
    // view ended after the last one: the verification.
    let store = beast_store::Store::open_read_only(&beast_store::db_path(dir.path())).unwrap();
    let stored = store.events(&session).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let printed: Vec<Vec<&str>> = text.lines().map(|line| line.splitn(4, ' ').collect()).collect();
    let ids: Vec<u64> = printed.iter().map(|parts| parts[0].parse().unwrap()).collect();
    assert_eq!(ids, stored.iter().map(|event| event.id).collect::<Vec<_>>(), "{text}");
    let kinds: Vec<&str> = printed.iter().map(|parts| parts[2]).collect();
    assert_eq!(kinds.first(), Some(&"user_instruction"), "{text}");
    assert_eq!(kinds.last(), Some(&"verification"), "{text}");
    assert_eq!(kinds.iter().filter(|kind| **kind == "tool_result").count(), 2, "{text}");
    assert!(text.contains("write_file exit_code 0"), "{text}");

    // Following a finished session prints it and returns; the follow wrote nothing.
    let again = beast(dir.path(), &["watch", &session, "--json-lines"]);
    assert!(again.status.success(), "{}", String::from_utf8_lossy(&again.stderr));
    let lines: Vec<String> =
        String::from_utf8(again.stdout).unwrap().lines().map(str::to_string).collect();
    assert_eq!(lines.len(), stored.len());
    let last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    assert_eq!(last["kind"], "verification");
    assert_eq!(store.events(&session).unwrap().len(), stored.len());

    // Without a terminal and without a line mode, watch refuses instead of hanging.
    let refused = beast(dir.path(), &["watch", &session]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no terminal"), "refused");
}

fn ext_state(dir: &std::path::Path, manifest: &std::path::Path, extra: &[&str]) -> (bool, String) {
    let mut args = vec!["ext", "verify", manifest.to_str().unwrap(), "--json"];
    args.extend_from_slice(extra);
    let output = beast(dir, &args);
    (output.status.success(), String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(unix)]
#[test]
fn ext_signs_verifies_trusts_and_require_signature_refuses_the_unsigned() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let plugins = dir.path().join(".beast/plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    let manifest = plugins.join("a.toml");
    std::fs::write(&manifest, "name = \"a\"\ntools = [\"get\"]\nrequested = [\"read_file\"]\n")
        .unwrap();

    let (key_a, key_b) = (dir.path().join("a.key"), dir.path().join("b.key"));
    let keygen = |path: &std::path::Path| {
        let output =
            beast(dir.path(), &["ext", "keygen", "--out", path.to_str().unwrap(), "--json"]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let body = String::from_utf8(output.stdout).unwrap();
        assert!(!body.contains(&std::fs::read_to_string(path).unwrap().trim().to_string()));
        json_of_text(&body)["public_key"].as_str().unwrap().to_string()
    };
    let (public_a, public_b) = (keygen(&key_a), keygen(&key_b));
    assert_eq!(std::fs::metadata(&key_a).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!beast(dir.path(), &["ext", "keygen", "--out", key_a.to_str().unwrap()])
        .status
        .success());

    // An unsigned manifest verifies as unsigned; the default config still lists it.
    assert!(!ext_state(dir.path(), &manifest, &[]).0);
    assert_eq!(json_of(&beast(dir.path(), &["plugins", "--json"]))[0]["granted"][0], "read_file");

    // A key file that others can read is refused, and the signature is not written.
    std::fs::set_permissions(&key_a, std::fs::Permissions::from_mode(0o644)).unwrap();
    let loose = beast(
        dir.path(),
        &["ext", "sign", manifest.to_str().unwrap(), "--key-file", key_a.to_str().unwrap()],
    );
    assert!(!loose.status.success());
    assert!(String::from_utf8_lossy(&loose.stderr).contains("chmod 600"));
    assert!(!dir.path().join(".beast/plugins/a.toml.sig").exists());
    std::fs::set_permissions(&key_a, std::fs::Permissions::from_mode(0o600)).unwrap();

    let sign = beast(
        dir.path(),
        &["ext", "sign", manifest.to_str().unwrap(), "--key-file", key_a.to_str().unwrap()],
    );
    assert!(sign.status.success(), "{}", String::from_utf8_lossy(&sign.stderr));
    // Signed, but nobody trusts the key yet.
    let (ok, body) = ext_state(dir.path(), &manifest, &[]);
    assert!(!ok && body.contains("untrusted"), "{body}");
    assert!(beast(dir.path(), &["ext", "trust", &public_a, "--label", "me"]).status.success());
    assert!(ext_state(dir.path(), &manifest, &[]).0);
    assert!(!ext_state(dir.path(), &manifest, &["--public-key", &public_b]).0);

    // Turning the switch on keeps a trusted manifest and refuses a changed one.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("require_signature = false", "require_signature = true"))
        .unwrap();
    assert_eq!(json_of(&beast(dir.path(), &["plugins", "--json"]))[0]["granted"][0], "read_file");
    std::fs::write(
        &manifest,
        "name = \"a\"\ntools = [\"get\"]\nrequested = [\"read_file\", \"exec\"]\n",
    )
    .unwrap();
    let refused = json_of(&beast(dir.path(), &["plugins", "--json"]));
    assert!(refused[0]["refused"].as_str().unwrap().contains("changed after signing"), "{refused}");

    // Another key signs it, from an environment variable; its key is not trusted.
    let seed = std::fs::read_to_string(&key_b).unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_beast"));
    command.arg("--workspace").arg(dir.path()).args([
        "ext",
        "sign",
        manifest.to_str().unwrap(),
        "--key-env",
        "BEAST_TEST_SIGNING_KEY",
    ]);
    assert!(command.env("BEAST_TEST_SIGNING_KEY", seed.trim()).output().unwrap().status.success());
    let refused = json_of(&beast(dir.path(), &["plugins", "--json"]));
    assert!(refused[0]["refused"].as_str().unwrap().contains("not in .beast/trust"), "{refused}");
    // A literal key on the command line is not accepted as a name.
    assert!(!beast(
        dir.path(),
        &["ext", "sign", manifest.to_str().unwrap(), "--key-env", seed.trim()]
    )
    .status
    .success());

    let listed = json_of(&beast(dir.path(), &["ext", "list", "--json"]));
    assert_eq!(listed["require_signature"], true);
    assert_eq!(listed["trusted_keys"][0]["label"], "me");
    assert_eq!(listed["manifests"][0]["signature"]["state"], "untrusted");
    assert!(beast(dir.path(), &["ext", "untrust", &public_a]).status.success());
    assert!(!beast(dir.path(), &["ext", "untrust", &public_a]).status.success());
    assert_eq!(
        json_of(&beast(dir.path(), &["ext", "list", "--json"]))["trusted_keys"],
        serde_json::json!([])
    );
}

#[cfg(unix)]
#[test]
fn require_signature_refuses_one_skill_alone_and_a_revoked_key_refuses_its_skills() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let skills = dir.path().join(".beast/skills");
    std::fs::create_dir_all(&skills).unwrap();
    for name in ["signed", "unsigned"] {
        std::fs::write(
            skills.join(format!("{name}.toml")),
            format!("name = \"{name}\"\ninstructions = \"x\"\nrequested = [\"read_file\"]\n"),
        )
        .unwrap();
    }
    let key = dir.path().join("k.key");
    let keygen = beast(dir.path(), &["ext", "keygen", "--out", key.to_str().unwrap(), "--json"]);
    let public = json_of(&keygen)["public_key"].as_str().unwrap().to_string();
    let signed = skills.join("signed.toml");
    assert!(beast(
        dir.path(),
        &["ext", "sign", signed.to_str().unwrap(), "--key-file", key.to_str().unwrap()]
    )
    .status
    .success());
    assert!(beast(dir.path(), &["ext", "trust", &public]).status.success());
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("require_signature = false", "require_signature = true"))
        .unwrap();

    // The unsigned skill is refused alone; the signed one is still listed.
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert_eq!(listed[0]["name"], "signed", "{listed}");
    assert_eq!(listed[0]["granted"][0], "read_file");
    assert_eq!(listed[1]["file"], "unsigned.toml");
    assert!(listed[1]["refused"].as_str().unwrap().contains("unsigned"), "{listed}");

    // Revoking the key refuses its skill too, and `ext verify` says why.
    let revoke = beast(dir.path(), &["ext", "revoke", &public, "--reason", "leaked", "--json"]);
    assert!(revoke.status.success(), "{}", String::from_utf8_lossy(&revoke.stderr));
    let (ok, body) = ext_state(dir.path(), &signed, &[]);
    assert!(!ok && body.contains("revoked") && body.contains("leaked"), "{body}");
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert!(listed.as_array().unwrap().iter().all(|item| item.get("name").is_none()), "{listed}");
    assert!(listed.to_string().contains("revoked (leaked)"), "{listed}");
    // A revoked key cannot be trusted again, and the list shows it.
    assert!(!beast(dir.path(), &["ext", "trust", &public]).status.success());
    let state = json_of(&beast(dir.path(), &["ext", "list", "--json"]));
    assert_eq!(state["revoked_keys"][0]["reason"], "leaked");
}

#[cfg(unix)]
#[test]
fn ext_revokes_one_manifest_with_signatures_optional_and_expires_and_rotates_keys() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let skills = dir.path().join(".beast/skills");
    std::fs::create_dir_all(&skills).unwrap();
    for name in ["good", "bad"] {
        std::fs::write(
            skills.join(format!("{name}.toml")),
            format!("name = \"{name}\"\ninstructions = \"x\"\nrequested = [\"read_file\"]\n"),
        )
        .unwrap();
    }
    // `require_signature` is off: both unsigned skills load.
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");
    // Revoking one manifest refuses it alone, and `ext verify` and `ext list` say why.
    let bad = skills.join("bad.toml");
    let revoke = beast(
        dir.path(),
        &["ext", "revoke-manifest", bad.to_str().unwrap(), "--reason", "wrong", "--json"],
    );
    assert!(revoke.status.success(), "{}", String::from_utf8_lossy(&revoke.stderr));
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert_eq!(listed[0]["name"], "good", "{listed}");
    assert!(listed.to_string().contains("this manifest is revoked (wrong)"), "{listed}");
    let (ok, body) = ext_state(dir.path(), &bad, &[]);
    assert!(!ok && body.contains("manifest_revoked"), "{body}");
    let state = json_of(&beast(dir.path(), &["ext", "list", "--json"]));
    assert_eq!(state["revoked_manifests"][0]["reason"], "wrong");

    // A key trusted until a past day is refused with that day once signatures are required.
    let key = dir.path().join("a.key");
    let public =
        json_of(&beast(dir.path(), &["ext", "keygen", "--out", key.to_str().unwrap(), "--json"]))
            ["public_key"]
            .as_str()
            .unwrap()
            .to_string();
    let good = skills.join("good.toml");
    let sign = |key: &std::path::Path| {
        assert!(beast(
            dir.path(),
            &["ext", "sign", good.to_str().unwrap(), "--key-file", key.to_str().unwrap()]
        )
        .status
        .success());
    };
    sign(&key);
    assert!(!beast(dir.path(), &["ext", "trust", &public, "--expires", "soon"]).status.success());
    assert!(beast(dir.path(), &["ext", "trust", &public, "--expires", "2000-01-01"])
        .status
        .success());
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("require_signature = false", "require_signature = true"))
        .unwrap();
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert!(listed.to_string().contains("trust expired on 2000-01-01"), "{listed}");
    let (ok, body) = ext_state(dir.path(), &good, &[]);
    assert!(!ok && body.contains("expired"), "{body}");

    // Trusting it again with a later day works; rotating it out refuses it, naming the new key.
    assert!(beast(dir.path(), &["ext", "trust", &public, "--expires", "2999-12-31"])
        .status
        .success());
    assert!(ext_state(dir.path(), &good, &[]).0);
    let new_key = dir.path().join("b.key");
    let new_public = json_of(&beast(
        dir.path(),
        &["ext", "keygen", "--out", new_key.to_str().unwrap(), "--json"],
    ))["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let rotated = json_of(&beast(dir.path(), &["ext", "rotate", &public, &new_public, "--json"]));
    let new_id = rotated["trusted"].as_str().unwrap().to_string();
    let (ok, body) = ext_state(dir.path(), &good, &[]);
    assert!(!ok && body.contains("rotated_out") && body.contains(&new_id), "{body}");
    let listed = json_of(&beast(dir.path(), &["skills", "--json"]));
    assert!(listed.to_string().contains("rotated out in favour of key"), "{listed}");
    // Signing again with the new key is trusted.
    sign(&new_key);
    assert!(ext_state(dir.path(), &good, &[]).0);
    let state = json_of(&beast(dir.path(), &["ext", "list", "--json"]));
    assert_eq!(state["trusted_keys"].as_array().unwrap().len(), 2, "{state}");
}

#[cfg(unix)]
#[test]
fn ext_revoke_import_merges_an_offline_feed_and_refuses_a_malformed_one() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let skills = dir.path().join(".beast/skills");
    std::fs::create_dir_all(&skills).unwrap();
    let skill = skills.join("s.toml");
    std::fs::write(&skill, "name = \"s\"\ninstructions = \"x\"\nrequested = [\"read_file\"]\n")
        .unwrap();
    let key = dir.path().join("a.key");
    let public =
        json_of(&beast(dir.path(), &["ext", "keygen", "--out", key.to_str().unwrap(), "--json"]))
            ["public_key"]
            .as_str()
            .unwrap()
            .to_string();
    let sign = beast(
        dir.path(),
        &["ext", "sign", skill.to_str().unwrap(), "--key-file", key.to_str().unwrap()],
    );
    assert!(sign.status.success());
    // The signature carries today's date, so the key's expiry is judged on it.
    let signature = std::fs::read_to_string(dir.path().join(".beast/skills/s.toml.sig")).unwrap();
    assert!(signature.contains("\"signed_at\""), "{signature}");
    assert!(beast(dir.path(), &["ext", "trust", &public]).status.success());
    assert!(ext_state(dir.path(), &skill, &[]).0);
    let key_id = json_of(&beast(dir.path(), &["ext", "list", "--json"]))["trusted_keys"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // The digest a feed names is what `revoke-manifest` records in another workspace.
    let other = tempfile::tempdir().unwrap();
    assert!(beast(other.path(), &["init"]).status.success());
    assert!(beast(other.path(), &["ext", "revoke-manifest", skill.to_str().unwrap()])
        .status
        .success());
    let digest = json_of(&beast(other.path(), &["ext", "list", "--json"]))["revoked_manifests"][0]
        ["digest"]
        .as_str()
        .unwrap()
        .to_string();

    // A feed with one bad entry is refused whole: the list is not written.
    let bad = dir.path().join("bad.json");
    std::fs::write(
        &bad,
        format!(r#"{{"revoked": [{{"key_id": "{key_id}"}}, {{"key_id": "nope"}}]}}"#),
    )
    .unwrap();
    let refused = beast(dir.path(), &["ext", "revoke-import", bad.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("nothing was imported"));
    assert!(!dir.path().join(".beast/trust/revoked.json").exists());
    assert!(ext_state(dir.path(), &skill, &[]).0);

    // A good feed revokes the key, offline, and the skill is refused.
    let feed = dir.path().join("feed.json");
    std::fs::write(
        &feed,
        format!(
            r#"{{"revoked": [{{"key_id": "{key_id}", "reason": "leaked upstream"}}],
                "manifests": [{{"digest": "{digest}", "reason": "bad"}}]}}"#
        ),
    )
    .unwrap();
    let merged =
        json_of(&beast(dir.path(), &["ext", "revoke-import", feed.to_str().unwrap(), "--json"]));
    assert_eq!(merged["keys_added"], 1);
    assert_eq!(merged["manifests_added"], 1);
    let (ok, body) = ext_state(dir.path(), &skill, &[]);
    assert!(!ok && body.contains("revoked"), "{body}");
    // Importing again adds nothing and removes nothing.
    let again =
        json_of(&beast(dir.path(), &["ext", "revoke-import", feed.to_str().unwrap(), "--json"]));
    assert_eq!(
        (again["keys_added"].clone(), again["keys_already_revoked"].clone()),
        (0.into(), 1.into())
    );
    let listed = json_of(&beast(dir.path(), &["ext", "list", "--json"]));
    assert_eq!(listed["revoked_keys"][0]["reason"], "leaked upstream");
    assert_eq!(listed["revoked_manifests"].as_array().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn ext_revoke_export_signs_a_feed_and_import_checks_it_when_signatures_are_required() {
    let keygen = |dir: &std::path::Path, name: &str| {
        let key = dir.join(name);
        let output = beast(dir, &["ext", "keygen", "--out", key.to_str().unwrap(), "--json"]);
        (key, json_of(&output)["public_key"].as_str().unwrap().to_string())
    };
    // The publisher revokes a key it does not use, then publishes a signed feed.
    let publisher = tempfile::tempdir().unwrap();
    assert!(beast(publisher.path(), &["init"]).status.success());
    let (publisher_key, publisher_public) = keygen(publisher.path(), "p.key");
    let (_leaked_key, leaked_public) = keygen(publisher.path(), "leaked.key");
    let leaked_id = json_of(&beast(
        publisher.path(),
        &["ext", "revoke", &leaked_public, "--reason", "leaked", "--json"],
    ))["revoked"]
        .as_str()
        .unwrap()
        .to_string();
    let feed = publisher.path().join("feed.json");
    let exported = json_of(&beast(
        publisher.path(),
        &[
            "ext",
            "revoke-export",
            feed.to_str().unwrap(),
            "--key-file",
            publisher_key.to_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!((exported["keys"].clone(), exported["manifests"].clone()), (1.into(), 0.into()));
    assert!(publisher.path().join("feed.json.sig").is_file());
    // The key can also come from a named environment variable.
    let seed = std::fs::read_to_string(&publisher_key).unwrap();
    let from_env = std::process::Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(publisher.path())
        .args(["ext", "revoke-export", publisher.path().join("env.json").to_str().unwrap()])
        .args(["--key-env", "BEAST_TEST_FEED_KEY"])
        .env("BEAST_TEST_FEED_KEY", seed.trim())
        .output()
        .unwrap();
    assert!(from_env.status.success(), "{}", String::from_utf8_lossy(&from_env.stderr));
    assert!(publisher.path().join("env.json.sig").is_file());

    // The consumer requires signatures and has a skill signed by the leaked key.
    let consumer = tempfile::tempdir().unwrap();
    assert!(beast(consumer.path(), &["init"]).status.success());
    let config = consumer.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("require_signature = false", "require_signature = true"))
        .unwrap();
    let copy = |name: &str| {
        let path = consumer.path().join(name);
        std::fs::copy(&feed, &path).unwrap();
        path
    };
    let unsigned = copy("unsigned.json");
    let refused = beast(consumer.path(), &["ext", "revoke-import", unsigned.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && message.contains("unsigned"), "{message}");

    // Signed by a key the consumer does not trust yet: refused.
    let signed = copy("signed.json");
    std::fs::copy(feed.with_extension("json.sig"), consumer.path().join("signed.json.sig"))
        .unwrap();
    let refused = beast(consumer.path(), &["ext", "revoke-import", signed.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && message.contains("not in"), "{message}");
    assert!(!consumer.path().join(".beast/trust/revoked.json").exists());

    // Trusted, but edited after signing: refused. Unedited: imported.
    assert!(beast(consumer.path(), &["ext", "trust", &publisher_public]).status.success());
    let tampered = copy("tampered.json");
    std::fs::copy(feed.with_extension("json.sig"), consumer.path().join("tampered.json.sig"))
        .unwrap();
    let body = std::fs::read_to_string(&tampered).unwrap();
    std::fs::write(&tampered, body.replace("leaked", "innocent")).unwrap();
    let refused = beast(consumer.path(), &["ext", "revoke-import", tampered.to_str().unwrap()]);
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success() && message.contains("does not match"), "{message}");
    assert!(!consumer.path().join(".beast/trust/revoked.json").exists());

    let merged = json_of(&beast(
        consumer.path(),
        &["ext", "revoke-import", signed.to_str().unwrap(), "--json"],
    ));
    assert_eq!(merged["keys_added"], 1, "{merged}");
    assert_eq!(merged["signature"]["state"], "trusted", "{merged}");
    let listed = json_of(&beast(consumer.path(), &["ext", "list", "--json"]));
    assert_eq!(listed["revoked_keys"][0]["reason"], "leaked");
    assert_eq!(listed["revoked_keys"][0]["key_id"], leaked_id.as_str());

    // With the requirement off an unsigned feed is merged again, a tampered one is not.
    let required = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        required.replace("require_signature = true", "require_signature = false"),
    )
    .unwrap();
    assert!(beast(consumer.path(), &["ext", "revoke-import", unsigned.to_str().unwrap()])
        .status
        .success());
    assert!(!beast(consumer.path(), &["ext", "revoke-import", tampered.to_str().unwrap()])
        .status
        .success());
}

#[cfg(unix)]
#[test]
fn ext_import_previews_then_writes_and_the_server_runs_with_its_env() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let server = dir.path().join("srv.sh");
    std::fs::write(
        &server,
        "#!/bin/sh\nread a\necho '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}'\nread b\necho \"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":2,\\\"result\\\":{\\\"tools\\\":[{\\\"name\\\":\\\"tool_$MODE\\\"}]}}\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();
    let import = dir.path().join("mcp.json");
    std::fs::write(
        &import,
        serde_json::json!({"mcpServers": {
            "demo": {"command": server, "env": {"MODE": "blue", "API_TOKEN": "supersecretvalue123"}},
            "remote": {"url": "https://example.com/mcp"}
        }})
        .to_string(),
    )
    .unwrap();

    let preview = beast(dir.path(), &["ext", "import", import.to_str().unwrap(), "--json"]);
    assert!(preview.status.success(), "{}", String::from_utf8_lossy(&preview.stderr));
    let body = String::from_utf8(preview.stdout).unwrap();
    assert!(!body.contains("supersecretvalue123"), "{body}");
    let report = json_of_text(&body);
    assert_eq!(report["written"], false);
    assert_eq!(report["imported"][0]["env"], serde_json::json!({"MODE": "blue"}));
    assert!(body.contains("env API_TOKEN") && body.contains("remote"));
    assert!(!dir.path().join(".beast/mcp.toml").exists());

    assert!(beast(dir.path(), &["ext", "import", import.to_str().unwrap(), "--write"])
        .status
        .success());
    let written = std::fs::read_to_string(dir.path().join(".beast/mcp.toml")).unwrap();
    assert!(
        written.contains("name = \"demo\"") && !written.contains("supersecretvalue123"),
        "{written}"
    );
    // A second import adds nothing: the name is taken.
    let again = json_of(&beast(dir.path(), &["ext", "import", import.to_str().unwrap(), "--json"]));
    assert_eq!(again["imported"], serde_json::json!([]));

    let tools = beast(dir.path(), &["mcp-tools", "--server", "demo", "--json"]);
    assert!(tools.status.success(), "{}", String::from_utf8_lossy(&tools.stderr));
    assert_eq!(json_of(&tools), serde_json::json!(["tool_blue"]));

    // With the switch on, the unsigned file is not used to start anything.
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("require_signature = false", "require_signature = true"))
        .unwrap();
    let refused = beast(dir.path(), &["mcp-tools", "--server", "demo"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unsigned"));
}

fn json_of_text(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

/// Turn the mock provider off the way a user does: edit the saved config.
fn turn_mock_off(dir: &std::path::Path) {
    let path = dir.join(".beast/config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("allow_mock = true"), "{text}");
    std::fs::write(&path, text.replace("allow_mock = true", "allow_mock = false")).unwrap();
}

#[test]
fn turning_the_mock_provider_off_refuses_scripted_runs_routing_and_reports_it_in_doctor() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let doctor = |dir: &std::path::Path| {
        let out = beast(dir, &["doctor", "--json"]);
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(doctor(dir.path()).contains("\"name\":\"mock_provider\",\"available\":true"));
    let before = json_of(&beast(dir.path(), &["model", "route", "--json"]));
    assert_eq!(before["provider"], "mock");

    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"done"}]"#).unwrap();
    let run_args = ["run", "--task", "say done", "--script", script.to_str().unwrap(), "--json"];
    assert!(beast(dir.path(), &run_args).status.code().is_some());
    let allowed = beast(dir.path(), &run_args);
    assert!(!String::from_utf8_lossy(&allowed.stderr).contains("turned off"));

    turn_mock_off(dir.path());
    assert!(doctor(dir.path()).contains("\"name\":\"mock_provider\",\"available\":false"));
    // A scripted run and a run whose provider is `mock` are both refused, and
    // nothing is recorded for them.
    let refused = beast(dir.path(), &run_args);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("mock provider is turned off"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let unscripted = beast(dir.path(), &["run", "--task", "say done", "--json"]);
    assert!(!unscripted.status.success());
    assert!(String::from_utf8_lossy(&unscripted.stderr).contains("mock provider is turned off"));
    // The router never picks a mock card, and no fallback is one.
    let route = beast(dir.path(), &["model", "route", "--json"]);
    assert!(route.status.success(), "{}", String::from_utf8_lossy(&route.stderr));
    let route = json_of(&route);
    assert!(!route["model_id"].as_str().unwrap().starts_with("mock"));
    assert!(route["fallbacks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|id| !id.as_str().unwrap().starts_with("mock")));
}

#[test]
fn a_real_provider_still_answers_with_the_mock_provider_turned_off() {
    let dir = ask_workspace();
    turn_mock_off(dir.path());
    std::fs::write(
        dir.path().join(".beast/models.toml"),
        card_toml("real-model", "openai", "supports_vision = true"),
    )
    .unwrap();
    let (base, _seen) = serve_capturing(vec![(
        "application/json",
        r#"{"choices":[{"message":{"role":"assistant","content":"Real answer."},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":3}}"#.into(),
    )]);
    let out = beast_ask(
        dir.path(),
        &base,
        "openai",
        "real-model",
        ("OPENAI_API_KEY", "o-key"),
        &["hello"],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(json_of(&out)["text"], "Real answer.");
}

#[test]
fn init_can_write_a_real_provider_and_turn_the_mock_off_in_one_step() {
    let dir = tempfile::tempdir().unwrap();
    let init = beast(
        dir.path(),
        &["init", "--provider", "openai", "--model", "real-model", "--disable-mock", "--json"],
    );
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let shown = json_of(&init);
    assert_eq!(shown["provider"], "openai");
    assert_eq!(shown["model"], "real-model");
    assert_eq!(shown["allow_mock"], false);
    let saved = std::fs::read_to_string(dir.path().join(".beast/config.toml")).unwrap();
    assert!(saved.contains("allow_mock = false") && saved.contains("provider = \"openai\""));
    // A scripted run is refused afterwards, so nothing falls back to the mock.
    let script = dir.path().join("script.json");
    std::fs::write(&script, r#"[{"type":"text","text":"done"}]"#).unwrap();
    let run = beast(
        dir.path(),
        &["run", "--task", "say done", "--script", script.to_str().unwrap(), "--json"],
    );
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("allow_mock"), "{run:?}");

    // The mock cannot be disabled while it is the chosen provider, and a provider needs a model.
    let other = tempfile::tempdir().unwrap();
    let bad = beast(
        other.path(),
        &["init", "--provider", "mock", "--model", "mock-fast", "--disable-mock"],
    );
    assert!(!bad.status.success());
    assert!(!beast(other.path(), &["init", "--provider", "openai"]).status.success());
    // Blank values are refused, and the mock check ignores case and spacing.
    for args in [
        ["init", "--provider", " ", "--model", "m"],
        ["init", "--provider", "openai", "--model", "  "],
    ] {
        assert!(!beast(other.path(), &args).status.success(), "{args:?}");
    }
    let shouted = beast(
        other.path(),
        &["init", "--provider", " Mock ", "--model", "mock-fast", "--disable-mock"],
    );
    assert!(!shouted.status.success());
    assert!(
        !other.path().join(".beast/config.toml").exists() || {
            let saved = std::fs::read_to_string(other.path().join(".beast/config.toml")).unwrap();
            saved.contains("allow_mock = true")
        }
    );
}

/// True when `tool --version` runs; a debug test that needs it prints why it
/// is skipped when it does not.
fn tool_present(tool: &str) -> bool {
    let present =
        Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success());
    if !present {
        println!("skipped: {tool} is not installed");
    }
    present
}

const DEBUG_LOOP_C: &str = "#include <stdio.h>\n\
int main(void) {\n\
    int total = 0;\n\
    for (int i = 0; i < 5; i++) {\n\
        total += i;\n\
    }\n\
    printf(\"total %d\\n\", total);\n\
    return 0;\n\
}\n";

#[test]
fn debug_script_drives_gdb_with_breakpoints_conditions_and_watchpoints() {
    if !tool_present("gdb") || !tool_present("gcc") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("loop.c"), DEBUG_LOOP_C).unwrap();
    let built = Command::new("gcc")
        .args(["-g", "-O0", "-o", "loop", "loop.c"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let script = dir.path().join("session.dbg");
    std::fs::write(
        &script,
        "# conditional breakpoint, then a watchpoint, then run to the end\n\
         launch loop\n\
         break loop.c:5 if i == 3\n\
         continue\n\
         expect #0 main at loop.c:5\n\
         locals\n\
         expect total=3\n\
         print total + i\n\
         expect total + i = 6\n\
         watch total\n\
         continue\n\
         expect [watchpoint on total]\n\
         print total\n\
         expect total = 6\n\
         stack\n\
         next\n\
         expect loop.c:\n\
         stop\n",
    )
    .unwrap();
    let output = beast(dir.path(), &["--json", "debug-script", script.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["passed"], true, "{report}");
    let steps = report["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 17, "{report}");
    assert!(steps.iter().all(|step| step["ran"] == true && step["ok"] == true), "{report}");
    assert!(
        steps[1]["output"].as_str().unwrap().contains("if i == 3"),
        "the condition is reported: {}",
        steps[1]
    );

    // A script that expects what did not happen fails, skips the rest, exits 1,
    // and the text form says which line.
    std::fs::write(
        &script,
        "launch loop\nbreak loop.c:5 if i == 99\ncontinue\nexpect stopped: breakpoint\nstack\n",
    )
    .unwrap();
    let failed = beast(dir.path(), &["debug-script", script.to_str().unwrap()]);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let body = String::from_utf8_lossy(&failed.stdout);
    assert!(body.contains("[FAILED] line 4: expect stopped: breakpoint"), "{body}");
    assert!(body.contains("[skipped] line 5: stack"), "{body}");
    assert!(body.contains("the program exited with code 0"), "{body}");
    assert!(body.contains("debug script failed"), "{body}");

    // A syntax error is refused before gdb starts; a missing file likewise.
    std::fs::write(&script, "launch loop\nfly\n").unwrap();
    let bad = beast(dir.path(), &["debug-script", script.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    assert!(String::from_utf8_lossy(&bad.stderr).contains("line 2: unknown command fly"));
    let missing = beast(dir.path(), &["debug-script", "nothing.dbg"]);
    assert!(!missing.status.success());
}

#[test]
fn debug_script_refuses_to_run_without_the_exec_capability() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("prog"), "\x7fELFx").unwrap();
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("deny = []"), "{text}");
    std::fs::write(&config, text.replace("deny = []", "deny = [\"exec\"]")).unwrap();
    let script = dir.path().join("session.dbg");
    std::fs::write(&script, "launch prog\n").unwrap();
    let output = beast(dir.path(), &["--json", "debug-script", script.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_of(&output);
    assert_eq!(report["passed"], false, "{report}");
    assert!(report["steps"][0]["output"].as_str().unwrap().contains("Exec is not granted"));
}

#[test]
fn http_request_extra_root_comes_only_from_the_configured_list() {
    let dir = tempfile::tempdir().unwrap();
    let certs = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let (port, requests) = counting_server();
    // A file the config will list. It is not a certificate, so a listed entry
    // gets past the list check and fails at reading it.
    let root = certs.path().join("internal-ca.pem");
    std::fs::write(&root, "not a certificate").unwrap();
    let script = dir.path().join("script.json");
    let call = |name: &str| {
        format!(
            r#"[{{"type":"tool","name":"http_request","arguments":{{"url":"http://127.0.0.1:{port}/","extra_root":"{name}"}}}}]"#
        )
    };
    let run_with = |name: &str, task: &str| {
        std::fs::write(&script, call(name)).unwrap();
        let run = beast(
            dir.path(),
            &["run", "--task", task, "--script", script.to_str().unwrap(), "--json"],
        );
        let session = json_of(&run)["session_id"].as_str().unwrap().to_string();
        tool_results(dir.path(), &session)[0]["output"].as_str().unwrap().to_string()
    };
    let config = dir.path().join(".beast/config.toml");
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("allow = []", "allow = [\"network\"]\nnetwork_hosts = [\"127.0.0.1\"]");
    std::fs::write(&config, &text).unwrap();

    // Nothing is listed: the model's path is refused as a capability denial.
    let output = run_with(root.to_str().unwrap(), "unlisted root");
    assert!(output.contains("denied") && output.contains("network_roots"), "{output}");
    // The config lists it: the same name now reaches the file, which is not a certificate.
    let listed = text.replace(
        "allow = [\"network\"]",
        &format!("allow = [\"network\"]\nnetwork_roots = [\"{}\"]", root.display()),
    );
    std::fs::write(&config, listed).unwrap();
    let output = run_with(root.to_str().unwrap(), "listed root");
    assert!(output.contains("no certificate") || output.contains("not a PEM"), "{output}");
    // A path the config does not list is still refused.
    let output = run_with("/etc/ssl/certs/ca-certificates.crt", "other root");
    assert!(output.contains("denied") && output.contains("network_roots"), "{output}");
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
}
