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
