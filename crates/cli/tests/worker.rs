//! `beast workers serve|register|list|remove|submit`, end to end over loopback:
//! a real worker process, a real registry, a real job.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

const SECRET_VAR: &str = "BEAST_TEST_WORKER_SECRET";
const SECRET: &str = "cli-test-secret-0123456789";

fn beast(dir: &Path, args: &[&str]) -> Output {
    beast_with(dir, SECRET, args)
}

fn beast_with(dir: &Path, secret: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_beast"))
        .env(SECRET_VAR, secret)
        .arg("--workspace")
        .arg(dir)
        .args(args)
        .output()
        .expect("beast binary")
}

fn text(output: &Output) -> String {
    format!(
        "status {:?}\nstdout {}\nstderr {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json_of(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", text(output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", text(output)))
}

/// A worker process, killed when dropped.
struct Served {
    child: Child,
    addr: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(dir: &Path, extra: &[&str]) -> Served {
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .env(SECRET_VAR, SECRET)
        .arg("--workspace")
        .arg(dir)
        .args(["--json", "workers", "serve", "--listen", "127.0.0.1:0", "--secret-env", SECRET_VAR])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("worker process");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let announced: serde_json::Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|error| panic!("the worker printed {line:?}: {error}"));
    assert_eq!(announced["tls"], false, "{announced}");
    Served { child, addr: announced["listening"].as_str().unwrap().to_string() }
}

#[test]
fn a_worker_process_registers_runs_a_job_and_returns_hashed_outputs() {
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker = serve(
        worker_dir.path(),
        &["--id", "cli-worker", "--allow-command", "grep -q cli-hello out.txt"],
    );

    let coordinator = tempfile::tempdir().unwrap();
    assert!(beast(coordinator.path(), &["init"]).status.success());
    std::fs::write(coordinator.path().join("README.txt"), "seed\n").unwrap();
    std::fs::write(coordinator.path().join(".env"), "TOKEN=not-for-the-worker\n").unwrap();
    std::fs::write(
        coordinator.path().join("script.json"),
        serde_json::json!([
            {"type": "tool", "name": "write_file",
             "arguments": {"path": "out.txt", "content": "cli-hello\n"}},
            {"type": "text", "text": "wrote out.txt"}
        ])
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        coordinator.path().join("job.toml"),
        "id = \"cli\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"body\"\n\
         path = \"out.txt\"\ntext = \"cli-hello\"\n\
         [[requirements]]\ntype = \"command\"\nid = \"grep\"\n\
         command = \"grep -q cli-hello out.txt\"\nexpect_exit = 0\n",
    )
    .unwrap();

    // A wrong secret is refused, and registers nothing.
    let refused = beast_with(
        coordinator.path(),
        "another-secret-0123456789",
        &["--json", "workers", "register", "--addr", &worker.addr, "--secret-env", SECRET_VAR],
    );
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(!text(&refused).contains("another-secret"), "{}", text(&refused));
    let empty = json_of(&beast(coordinator.path(), &["--json", "workers", "list"]));
    assert_eq!(empty["workers"].as_array().unwrap().len(), 0, "{empty}");

    // The secret is read from the variable; a literal value is not an option.
    let literal = beast(
        coordinator.path(),
        &["workers", "register", "--addr", &worker.addr, "--secret", SECRET],
    );
    assert!(!literal.status.success(), "{}", text(&literal));

    let registered = json_of(&beast(
        coordinator.path(),
        &["--json", "workers", "register", "--addr", &worker.addr, "--secret-env", SECRET_VAR],
    ));
    assert_eq!(registered["id"], "cli-worker", "{registered}");
    assert!(registered["capabilities"].to_string().contains("tool:write_file"), "{registered}");

    // `worker` is an alias of `workers`.
    let listed = json_of(&beast(coordinator.path(), &["--json", "worker", "list"]));
    assert_eq!(listed["workers"][0]["id"], "cli-worker", "{listed}");
    assert_eq!(listed["workers"][0]["live"], true, "{listed}");
    // With a ttl of 0 seconds the heartbeat has already expired.
    std::thread::sleep(std::time::Duration::from_millis(30));
    let expired =
        json_of(&beast(coordinator.path(), &["--json", "workers", "list", "--ttl-secs", "0"]));
    assert_eq!(expired["workers"][0]["live"], false, "{expired}");
    // A refresh pings the worker and makes it live again.
    let refreshed = json_of(&beast(
        coordinator.path(),
        &["--json", "workers", "list", "--refresh", "--secret-env", SECRET_VAR, "--ttl-secs", "30"],
    ));
    assert_eq!(refreshed["workers"][0]["live"], true, "{refreshed}");

    let path = |name: &str| coordinator.path().join(name).display().to_string();
    let submitted = beast(
        coordinator.path(),
        &[
            "--json",
            "workers",
            "submit",
            "--task",
            "write out.txt",
            "--script",
            &path("script.json"),
            "--contract",
            &path("job.toml"),
            "--secret-env",
            SECRET_VAR,
        ],
    );
    let report = json_of(&submitted);
    assert_eq!(report["worker_id"], "cli-worker", "{report}");
    assert_eq!(report["verdict"], "verified", "{report}");
    assert_eq!(report["snapshot_skipped"][0], ".env", "{report}");

    // The files on disk are the ones whose hashes the report names.
    let dir = std::path::PathBuf::from(report["result_dir"].as_str().unwrap());
    for (file, key) in [
        ("result.json", "result_sha256"),
        ("diff.patch", "diff_sha256"),
        ("stdout.txt", "stdout_sha256"),
    ] {
        let bytes = std::fs::read(dir.join(file)).unwrap();
        let actual = hash_of(&bytes);
        assert_eq!(actual, report[key].as_str().unwrap(), "{file}");
    }
    let diff = std::fs::read_to_string(dir.join("diff.patch")).unwrap();
    assert!(diff.contains("+cli-hello"), "{diff}");
    assert!(!coordinator.path().join("out.txt").exists(), "the diff is not applied");

    // A contract command the worker was not told to allow is refused, with no result.
    std::fs::write(
        coordinator.path().join("evil.toml"),
        "id = \"evil\"\n[[requirements]]\ntype = \"command\"\nid = \"x\"\n\
         command = \"touch pwned\"\nexpect_exit = 0\n",
    )
    .unwrap();
    let evil = beast(
        coordinator.path(),
        &[
            "workers",
            "submit",
            "--task",
            "x",
            "--script",
            &path("script.json"),
            "--contract",
            &path("evil.toml"),
            "--secret-env",
            SECRET_VAR,
        ],
    );
    assert!(!evil.status.success(), "{}", text(&evil));
    assert!(text(&evil).contains("contract:touch pwned"), "{}", text(&evil));

    // The local form still works beside the new ones.
    std::fs::write(coordinator.path().join("text.json"), r#"[{"type":"text","text":"holding"}]"#)
        .unwrap();
    let run = beast(
        coordinator.path(),
        &["--json", "run", "--task", "hold", "--script", &path("text.json")],
    );
    let run: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let local = beast(
        coordinator.path(),
        &["--json", "workers", run["session_id"].as_str().unwrap(), "--command", "exit 0"],
    );
    assert_eq!(json_of(&local)["state"], "succeeded");
    let neither = beast(coordinator.path(), &["workers"]);
    assert!(!neither.status.success());

    let removed =
        json_of(&beast(coordinator.path(), &["--json", "workers", "remove", "cli-worker"]));
    assert_eq!(removed["removed"], "cli-worker");
    assert!(!beast(coordinator.path(), &["workers", "remove", "cli-worker"]).status.success());
}

#[test]
fn a_worker_refuses_a_non_loopback_address_without_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    let output = beast(
        dir.path(),
        &["workers", "serve", "--listen", "0.0.0.0:0", "--secret-env", SECRET_VAR],
    );
    assert!(!output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("--allow-non-loopback"), "{}", text(&output));
}

/// A coordinator workspace with a seed file and a script that writes `out.txt`.
fn coordinator_with_script() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(beast(dir.path(), &["init"]).status.success());
    std::fs::write(dir.path().join("README.txt"), "seed\n").unwrap();
    std::fs::write(
        dir.path().join("script.json"),
        serde_json::json!([
            {"type": "tool", "name": "write_file",
             "arguments": {"path": "out.txt", "content": "from-worker\n"}},
            {"type": "text", "text": "wrote out.txt"}
        ])
        .to_string(),
    )
    .unwrap();
    // The contract holds when out.txt says so; `bad.toml` asks for text it never has.
    for (name, text) in [("good.toml", "from-worker"), ("bad.toml", "never-written")] {
        std::fs::write(
            dir.path().join(name),
            format!(
                "id = \"c\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"body\"\n\
                 path = \"out.txt\"\ntext = \"{text}\"\n"
            ),
        )
        .unwrap();
    }
    dir
}

fn register(coordinator: &Path, worker: &Served) {
    let output = beast(
        coordinator,
        &["--json", "workers", "register", "--addr", &worker.addr, "--secret-env", SECRET_VAR],
    );
    json_of(&output);
}

fn submit(coordinator: &Path, contract: &str) -> Output {
    let path = |name: &str| coordinator.join(name).display().to_string();
    beast(
        coordinator,
        &[
            "--json",
            "workers",
            "submit",
            "--task",
            "write out.txt",
            "--script",
            &path("script.json"),
            "--contract",
            &path(contract),
            "--secret-env",
            SECRET_VAR,
        ],
    )
}

#[test]
fn workers_apply_puts_a_returned_diff_in_under_the_coordinators_own_checks() {
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker = serve(worker_dir.path(), &["--id", "apply-worker"]);
    let coordinator = coordinator_with_script();
    let root = coordinator.path();
    register(root, &worker);

    let report = json_of(&submit(root, "good.toml"));
    assert_eq!(report["verdict"], "verified", "{report}");
    let job = report["job_id"].as_str().unwrap().to_string();
    let result_dir = root.join(".beast/dist/results").join(&job);
    assert!(!root.join("out.txt").exists(), "submit does not apply the diff");

    // A diff changed on disk after it came back no longer matches its record.
    let diff_path = result_dir.join("diff.patch");
    let original = std::fs::read(&diff_path).unwrap();
    std::fs::write(&diff_path, [original.as_slice(), b"+extra\n"].concat()).unwrap();
    let tampered = beast(root, &["workers", "apply", &job]);
    assert!(!tampered.status.success(), "{}", text(&tampered));
    assert!(text(&tampered).contains("hash mismatch") || text(&tampered).contains("bytes"));
    assert!(!root.join("out.txt").exists());
    std::fs::write(&diff_path, &original).unwrap();

    let applied = json_of(&beast(root, &["--json", "workers", "apply", &job]));
    assert_eq!(applied["files"][0], "out.txt", "{applied}");
    assert_eq!(std::fs::read_to_string(root.join("out.txt")).unwrap(), "from-worker\n");
    // The same diff does not apply twice: the file it creates now exists.
    let again = beast(root, &["workers", "apply", &job]);
    assert!(!again.status.success(), "{}", text(&again));

    // A worker that returned a diff for a protected path gets nothing applied. The record
    // and diff of a forged job agree with each other, as they would when a worker sent them.
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(result_dir.join("result.json")).unwrap()).unwrap();
    for (name, path) in [
        ("forged-security", "security/policy.toml"),
        ("forged-criteria", "contracts/protected/x.toml"),
        ("forged-holdout", "eval/holdout/case.txt"),
        ("forged-git", ".git/config"),
    ] {
        let dir = root.join(".beast/dist/results").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let diff = format!("--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+planted\n");
        let mut forged = record.clone();
        forged["job_id"] = name.into();
        forged["diff"] =
            serde_json::json!({"sha256": hash_of(diff.as_bytes()), "bytes": diff.len()});
        std::fs::write(dir.join("result.json"), forged.to_string()).unwrap();
        std::fs::write(dir.join("diff.patch"), &diff).unwrap();
        let refused = beast(root, &["workers", "apply", name]);
        assert!(!refused.status.success(), "{path}: {}", text(&refused));
        assert!(!root.join(path).exists(), "{path} was written");
    }
    let refused = beast(root, &["workers", "apply", "forged-security"]);
    assert_eq!(refused.status.code(), Some(3), "{}", text(&refused));
    assert!(text(&refused).contains("security/"), "{}", text(&refused));

    // A job the worker did not verify is not applied, whatever its diff holds.
    let failed = submit(root, "bad.toml");
    assert!(!failed.status.success());
    let failed = serde_json::from_slice::<serde_json::Value>(&failed.stdout).unwrap();
    assert_ne!(failed["verdict"], "verified", "{failed}");
    std::fs::remove_file(root.join("out.txt")).unwrap();
    let refused = beast(root, &["workers", "apply", failed["job_id"].as_str().unwrap()]);
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(text(&refused).contains("verdict"), "{}", text(&refused));
    assert!(!root.join("out.txt").exists());

    // The coordinator's own policy decides: with writes denied here, the worker's diff is refused.
    let config = root.join(".beast/config.toml");
    let policy = std::fs::read_to_string(&config).unwrap().replace(
        "[policy]\nallow = []\ndeny = []",
        "[policy]\nallow = []\ndeny = [\"write_file\"]",
    );
    assert!(policy.contains("write_file"), "the config layout changed");
    std::fs::write(&config, policy).unwrap();
    let denied = beast(root, &["workers", "apply", &job]);
    assert!(!denied.status.success(), "{}", text(&denied));
    assert!(!root.join("out.txt").exists());
}

/// Whether a process exists and is not a zombie waiting to be reaped.
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'))
}

fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    for _ in 0..600 {
        if let Some(found) = probe() {
            return found;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn workers_cancel_stops_a_running_job_kills_its_processes_and_marks_it_cancelled() {
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker = serve(worker_dir.path(), &["--id", "cancel-worker"]);
    let coordinator = tempfile::tempdir().unwrap();
    let root = coordinator.path();
    assert!(beast(root, &["init"]).status.success());
    register(root, &worker);

    // The job starts a long-running grandchild and records its pid outside the workspace.
    let scratch = tempfile::tempdir().unwrap();
    let pid_file = scratch.path().join("pid");
    std::fs::write(
        root.join("slow.json"),
        serde_json::json!([
            {"type": "tool", "name": "shell",
             "arguments": {"command": format!("sleep 120 & echo $! > {}; wait", pid_file.display())}},
            {"type": "text", "text": "never reached"}
        ])
        .to_string(),
    )
    .unwrap();
    let mut submitted = Command::new(env!("CARGO_BIN_EXE_beast"))
        .env(SECRET_VAR, SECRET)
        .arg("--workspace")
        .arg(root)
        .args(["--json", "workers", "submit", "--task", "sleep", "--script"])
        .arg(root.join("slow.json"))
        .args(["--secret-env", SECRET_VAR])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("submit process");

    let pid: u32 = wait_for("the job's process", || {
        std::fs::read_to_string(&pid_file).ok()?.trim().parse().ok()
    });
    assert!(alive(pid));
    let jobs = json_of(&beast(root, &["--json", "workers", "jobs"]));
    assert_eq!(jobs["jobs"][0]["state"], "running", "{jobs}");
    let job = jobs["jobs"][0]["id"].as_str().unwrap().to_string();

    let cancelled =
        json_of(&beast(root, &["--json", "workers", "cancel", &job, "--secret-env", SECRET_VAR]));
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");

    // The submit that was waiting ends, not as a success, and its slot on the worker is free.
    let status = wait_for("the submit to end", || submitted.try_wait().unwrap());
    assert!(!status.success());
    wait_for("the job's process to be killed", || (!alive(pid)).then_some(()));
    let jobs = json_of(&beast(root, &["--json", "workers", "jobs"]));
    assert_eq!(jobs["jobs"][0]["state"], "cancelled", "{jobs}");
    let listed = json_of(&beast(
        root,
        &["--json", "workers", "list", "--refresh", "--secret-env", SECRET_VAR],
    ));
    assert_eq!(listed["workers"][0]["live"], true, "{listed}");

    // A job that is no longer running, or that does not exist, cannot be cancelled.
    for id in [job.as_str(), "no-such-job"] {
        let again = beast(root, &["workers", "cancel", id, "--secret-env", SECRET_VAR]);
        assert!(!again.status.success(), "{}", text(&again));
    }
}

/// Cancel a job that is running `command` as its contract command or as the shell tool,
/// and return how long the submit took to end after the cancel.
fn cancel_a_job_running(
    contract_command: bool,
    command: &str,
    pid_file: &Path,
) -> std::time::Duration {
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker = serve(worker_dir.path(), &["--id", "stop-worker", "--allow-command", command]);
    let coordinator = coordinator_with_script();
    let root = coordinator.path();
    register(root, &worker);

    let mut args = vec!["--json".to_string(), "workers".into(), "submit".into()];
    args.extend(["--task".into(), "stop me".into(), "--secret-env".into(), SECRET_VAR.into()]);
    if contract_command {
        std::fs::write(
            root.join("hold.toml"),
            format!(
                "id = \"hold\"\n[[requirements]]\ntype = \"command\"\nid = \"hold\"\n\
                 command = {}\nexpect_exit = 0\n",
                serde_json::Value::String(command.to_string())
            ),
        )
        .unwrap();
        args.extend(["--script".into(), root.join("script.json").display().to_string()]);
        args.extend(["--contract".into(), root.join("hold.toml").display().to_string()]);
    } else {
        std::fs::write(
            root.join("tool.json"),
            serde_json::json!([
                {"type": "tool", "name": "shell", "arguments": {"command": command}},
                {"type": "text", "text": "never reached"}
            ])
            .to_string(),
        )
        .unwrap();
        args.extend(["--script".into(), root.join("tool.json").display().to_string()]);
    }
    let mut submitted = Command::new(env!("CARGO_BIN_EXE_beast"))
        .env(SECRET_VAR, SECRET)
        .arg("--workspace")
        .arg(root)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("submit process");
    let pid: u32 = wait_for("the command to start", || {
        std::fs::read_to_string(pid_file).ok()?.trim().parse().ok()
    });
    assert!(alive(pid));
    let jobs = json_of(&beast(root, &["--json", "workers", "jobs"]));
    let job = jobs["jobs"][0]["id"].as_str().unwrap().to_string();
    let cancelled =
        json_of(&beast(root, &["--json", "workers", "cancel", &job, "--secret-env", SECRET_VAR]));
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");
    let asked = std::time::Instant::now();
    // Far under the tool's 20 second limit and the command's own 120 seconds.
    let status = loop {
        if let Some(status) = submitted.try_wait().unwrap() {
            break status;
        }
        if asked.elapsed() > std::time::Duration::from_secs(8) {
            let _ = submitted.kill();
            panic!("the cancelled job kept running its command");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let took = asked.elapsed();
    assert!(!status.success());
    wait_for("the command to be killed", || (!alive(pid)).then_some(()));
    took
}

#[test]
fn workers_cancel_stops_a_running_contract_command_and_a_running_shell_tool_at_once() {
    let scratch = tempfile::tempdir().unwrap();
    for (contract_command, name) in [(true, "contract"), (false, "tool")] {
        let pid_file = scratch.path().join(format!("{name}.pid"));
        let command = format!("echo $$ > {}; exec sleep 120", pid_file.display());
        let took = cancel_a_job_running(contract_command, &command, &pid_file);
        println!("{name} command: the submit ended {took:?} after the cancel");
    }
}

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .expect("git");
    assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn compete_runs_each_candidates_test_command_on_a_registered_worker() {
    let test_command = "grep -qx 42 answer.txt";
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker =
        serve(worker_dir.path(), &["--id", "compete-worker", "--allow-command", test_command]);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    git(root, &["init", "-q"]);
    std::fs::write(root.join("answer.txt"), "0\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "base"]);
    assert!(beast(root, &["init"]).status.success());
    for (name, value) in [("wrong", "41"), ("right", "42")] {
        std::fs::write(
            root.join(format!("{name}.diff")),
            format!("--- a/answer.txt\n+++ b/answer.txt\n@@ -1 +1 @@\n-0\n+{value}\n"),
        )
        .unwrap();
    }
    register(root, &worker);

    let run = |extra: &[&str]| {
        let mut args = vec!["--json", "compete", "--test-command", test_command];
        args.extend_from_slice(extra);
        args.extend(["wrong.diff", "right.diff"]);
        beast(root, &args)
    };
    let output = run(&["--worker", "compete-worker", "--secret-env", SECRET_VAR]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    let report = json_of(&output);
    assert_eq!(report["winner"], "right", "{report}");
    assert_eq!(report["ranking"][1]["name"], "wrong", "{report}");
    assert_eq!(report["ranking"][1]["verified"], false, "{report}");
    assert_eq!(std::fs::read_to_string(root.join("answer.txt")).unwrap(), "0\n");
    // The base and both candidates each ran as a job on the worker.
    let jobs = json_of(&beast(root, &["--json", "workers", "jobs"]));
    assert_eq!(jobs["jobs"].as_array().unwrap().len(), 3, "{jobs}");

    // A worker that was not told to allow the command, or an unknown one, runs nothing.
    let other = run(&["--worker", "no-such-worker", "--secret-env", SECRET_VAR]);
    assert!(!other.status.success(), "{}", text(&other));
    // A secret without a worker is a mistake, not a silent local run.
    let stray = run(&["--secret-env", SECRET_VAR]);
    assert!(!stray.status.success(), "{}", text(&stray));
}

/// SHA-256 as `sha256sum` prints it, so the test does not share code with what it checks.
fn hash_of(bytes: &[u8]) -> String {
    use std::io::Write;
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sha256sum");
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout).unwrap().split_whitespace().next().unwrap().to_string()
}

/// A job whose contract is one command, submitted from the command line.
fn submit_command(
    coordinator: &Path,
    command: &str,
    max_seconds: Option<u64>,
    extra: &[&str],
) -> Output {
    let limit = max_seconds.map(|secs| format!("max_seconds = {secs}\n")).unwrap_or_default();
    std::fs::write(
        coordinator.join("cmd.toml"),
        format!(
            "id = \"cmd\"\n[[requirements]]\ntype = \"command\"\nid = \"run\"\n\
             command = {}\nexpect_exit = 0\n{limit}",
            serde_json::Value::String(command.to_string())
        ),
    )
    .unwrap();
    let script = coordinator.join("script.json").display().to_string();
    let contract = coordinator.join("cmd.toml").display().to_string();
    let mut args = vec![
        "--json",
        "workers",
        "submit",
        "--task",
        "run it",
        "--script",
        &script,
        "--contract",
        &contract,
        "--secret-env",
        SECRET_VAR,
    ];
    args.extend_from_slice(extra);
    beast(coordinator, &args)
}

#[test]
fn workers_submit_sandbox_confines_the_job_and_a_killed_job_reports_timed_out() {
    let outside = tempfile::tempdir().unwrap();
    let escaped = outside.path().join("escaped");
    let confined = format!("if touch '{}' 2>/dev/null; then exit 1; fi", escaped.display());
    let worker_dir = tempfile::tempdir().unwrap();
    assert!(beast(worker_dir.path(), &["init"]).status.success());
    let worker = serve(
        worker_dir.path(),
        &["--id", "opts-worker", "--allow-command", &confined, "--allow-command", "sleep 30"],
    );
    let coordinator = coordinator_with_script();
    register(coordinator.path(), &worker);

    // A command that runs past its limit is killed by the worker and says so.
    let began = std::time::Instant::now();
    let slow = submit_command(coordinator.path(), "sleep 30", Some(1), &[]);
    assert!(!slow.status.success(), "{}", text(&slow));
    assert!(began.elapsed() < std::time::Duration::from_secs(25), "the limit was not enforced");
    let slow = serde_json::from_slice::<serde_json::Value>(&slow.stdout).unwrap();
    assert_eq!(slow["timed_out"], true, "{slow}");
    let jobs = json_of(&beast(coordinator.path(), &["--json", "workers", "jobs"]));
    assert!(jobs["jobs"][0]["detail"].as_str().unwrap().starts_with("timed out"), "{jobs}");

    let bubblewrap = Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "true"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !bubblewrap {
        println!("skipped the sandbox half: bubblewrap cannot start here");
        return;
    }
    // Without the flag the worker's own configuration (no sandbox) decides.
    let open = submit_command(coordinator.path(), &confined, None, &[]);
    assert!(!open.status.success(), "{}", text(&open));
    assert!(escaped.exists(), "the unconfined job should have written outside its directory");
    std::fs::remove_file(&escaped).unwrap();
    // With `--sandbox` the same job is confined and verifies.
    let boxed = json_of(&submit_command(coordinator.path(), &confined, None, &["--sandbox"]));
    assert_eq!(boxed["verdict"], "verified", "{boxed}");
    assert_eq!(boxed["timed_out"], false, "{boxed}");
    assert!(!escaped.exists(), "the sandboxed job wrote outside its directory");
}
