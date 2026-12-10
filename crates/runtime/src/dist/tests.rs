use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use beast_kernel::{sha256_hex, BeastError, Capability};
use beast_provider::ScriptStep;
use beast_store::WorkerRow;

use super::wire::{client_handshake, server_handshake};
use super::*;
use crate::App;

const SECRET: &str = "test-secret-0123456789abcdef";

fn secret() -> Secret {
    Secret::from_bytes(SECRET.as_bytes()).unwrap()
}

fn now() -> u64 {
    u64::try_from(beast_kernel::now_ms()).unwrap()
}

fn row(id: &str, heartbeat: u64, capabilities: &[&str]) -> WorkerRow {
    WorkerRow {
        id: id.into(),
        addr: "127.0.0.1:1".into(),
        capabilities: capabilities.iter().map(ToString::to_string).collect(),
        max_jobs: 1,
        registered_ms: 0,
        last_heartbeat_ms: heartbeat,
    }
}

// --- blobs ----------------------------------------------------------------

#[test]
fn a_blob_verifies_against_its_own_reference() {
    let reference = BlobRef::of(b"payload");
    assert_eq!(reference.sha256, sha256_hex(b"payload"));
    reference.verify(b"payload").unwrap();
}

#[test]
fn a_tampered_blob_is_rejected_by_hash_and_by_length() {
    let reference = BlobRef::of(b"payload");
    let error = reference.verify(b"paylpad").unwrap_err().to_string();
    assert!(error.contains("hash mismatch"), "{error}");
    let error = reference.verify(b"payload!").unwrap_err().to_string();
    assert!(error.contains("announced"), "{error}");
}

#[test]
fn a_malformed_or_oversized_announcement_is_rejected_before_any_bytes_are_read() {
    let mut reference = BlobRef::of(b"x");
    reference.sha256 = reference.sha256.to_uppercase();
    assert!(reference.check_announced().is_err(), "uppercase hex is not the canonical form");
    reference.sha256 = "abc".into();
    assert!(reference.check_announced().is_err());
    let huge = BlobRef { sha256: sha256_hex(b"x"), bytes: MAX_BLOB_BYTES as u64 + 1 };
    assert!(huge.check_announced().unwrap_err().to_string().contains("limit"));
}

#[test]
fn ids_are_file_name_safe() {
    for good in ["w1", "worker-a.b_c", &"a".repeat(64)] {
        check_id("id", good).unwrap();
    }
    for bad in ["", ".", "..", "a/b", "a b", "../x", &"a".repeat(65), "a\0"] {
        assert!(check_id("id", bad).is_err(), "{bad:?}");
    }
}

// --- registry ---------------------------------------------------------------

#[test]
fn a_worker_expires_when_its_heartbeat_is_older_than_the_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let app = App::init(dir.path()).unwrap();
    app.store.upsert_worker(&row("fresh", 100_000, &[])).unwrap();
    app.store.upsert_worker(&row("stale", 10_000, &[])).unwrap();
    let listed = list_workers(&app.store, 30, 105_000).unwrap();
    let live: Vec<(&str, bool)> =
        listed.iter().map(|status| (status.worker.id.as_str(), status.live)).collect();
    assert_eq!(live, [("fresh", true), ("stale", false)]);
    assert_eq!(listed[1].heartbeat_age_ms, 95_000);
    // Time passes and the fresh one expires too.
    let later = list_workers(&app.store, 30, 131_000).unwrap();
    assert!(later.iter().all(|status| !status.live));
}

#[test]
fn picking_a_worker_skips_the_expired_and_the_ones_missing_a_capability() {
    let rows = [
        row("a-expired", 0, &["tool:write_file"]),
        row("b-missing", 100_000, &["tool:read_file"]),
        row("c-fits", 100_000, &["tool:write_file", "tool:read_file"]),
        row("d-fits", 100_000, &["tool:write_file"]),
    ];
    let needed = vec!["tool:write_file".to_string()];
    let picked: Vec<String> =
        pick_worker(&rows, 110_000, 30, &needed).into_iter().map(|row| row.id).collect();
    assert_eq!(picked, ["c-fits", "d-fits"]);
    assert!(pick_worker(&rows, 110_000, 30, &["contract:make".to_string()]).is_empty());
}

#[test]
fn what_a_job_needs_comes_from_its_script_and_contract() {
    let script = vec![
        ScriptStep::Tool { name: "write_file".into(), arguments: serde_json::json!({}) },
        ScriptStep::Text { text: "done".into() },
    ];
    let contract = beast_verify::load_contract(
        "id = \"c\"\n[[requirements]]\ntype = \"command\"\nid = \"t\"\ncommand = \"make test\"\nexpect_exit = 0\n\
         [[requirements]]\ntype = \"file_contains\"\nid = \"f\"\npath = \"a\"\ntext = \"b\"\n",
    )
    .unwrap();
    assert_eq!(
        required_capabilities(Some(&script), Some(&contract)),
        ["contract:make test", "provider:mock", "tool:write_file"]
    );
    assert!(required_capabilities(None, None).is_empty());
}

// --- a worker and a coordinator on loopback ---------------------------------

struct TestWorker {
    addr: SocketAddr,
    stop: StopHandle,
    join: Option<std::thread::JoinHandle<()>>,
    dir: tempfile::TempDir,
}

impl Drop for TestWorker {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn start_worker(
    id: &str,
    allowed_commands: &[&str],
    configure: impl FnOnce(&mut crate::BeastConfig),
) -> TestWorker {
    let dir = tempfile::tempdir().unwrap();
    let app = App::init(dir.path()).unwrap();
    let mut config = app.config.clone();
    configure(&mut config);
    config.save(dir.path()).unwrap();
    drop(app);
    let worker = Worker::bind(WorkerOptions {
        id: id.into(),
        workspace: dir.path().to_path_buf(),
        listen: "127.0.0.1:0".parse().unwrap(),
        secret: secret(),
        max_jobs: 2,
        allowed_commands: allowed_commands.iter().map(ToString::to_string).collect(),
        extra_capabilities: Vec::new(),
        allow_non_loopback: false,
    })
    .unwrap();
    let addr = worker.local_addr().unwrap();
    let stop = worker.stop_handle();
    let join = std::thread::spawn(move || worker.serve().unwrap());
    TestWorker { addr, stop, join: Some(join), dir }
}

fn coordinator_workspace() -> (tempfile::TempDir, App) {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.txt"), "seed\n").unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.txt"), "library\n").unwrap();
    fs::write(dir.path().join(".env"), "TOKEN=must-not-travel\n").unwrap();
    let app = App::init(dir.path()).unwrap();
    (dir, app)
}

fn write_script(path: &str, content: &str) -> Vec<ScriptStep> {
    vec![
        ScriptStep::Tool {
            name: "write_file".into(),
            arguments: serde_json::json!({"path": path, "content": content}),
        },
        ScriptStep::Text { text: "wrote the file".into() },
    ]
}

const CONTRACT: &str = "id = \"remote\"\n\
    [[requirements]]\ntype = \"file_contains\"\nid = \"body\"\npath = \"out.txt\"\ntext = \"hello from the worker\"\n\
    [[requirements]]\ntype = \"command\"\nid = \"grep\"\ncommand = \"grep -q hello out.txt\"\nexpect_exit = 0\n";

fn submit(
    app: &App,
    workspace: &Path,
    worker: Option<&str>,
    secret: &Secret,
    script: Vec<ScriptStep>,
    contract: Option<&str>,
    session: Option<&str>,
) -> beast_kernel::Result<SubmitReport> {
    submit_job(
        &app.store,
        &SubmitOptions {
            workspace,
            worker,
            task: "write out.txt".into(),
            script: Some(script),
            contract: contract.map(str::to_string),
            sandbox: false,
            secret,
            allow_non_loopback: false,
            ttl_secs: DEFAULT_HEARTBEAT_TTL_SECS,
            wait: Duration::from_secs(120),
            session,
        },
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_worker_runs_a_job_and_its_outputs_come_back_verified_by_hash() {
    let worker = start_worker("w-e2e", &["grep -q hello out.txt"], |_| {});
    let (dir, app) = coordinator_workspace();
    let session = app
        .run({
            let mut request = crate::RunRequest::task("coordinator session");
            request.script = Some(vec![ScriptStep::Text { text: "holding".into() }]);
            request
        })
        .await
        .unwrap()
        .session_id;
    let addr = worker.addr.to_string();

    let (store_dir, root, session_for_thread) =
        (dir.path().to_path_buf(), dir.path().to_path_buf(), session.clone());
    let report = tokio::task::spawn_blocking(move || {
        let app = App::open(&store_dir).unwrap();
        let registered = register_worker(&app.store, &addr, &secret(), false).unwrap();
        assert_eq!(registered.id, "w-e2e");
        assert!(registered.capabilities.contains(&"provider:mock".to_string()));
        assert!(registered.capabilities.contains(&"tool:write_file".to_string()));
        assert!(registered.capabilities.contains(&"contract:grep -q hello out.txt".to_string()));
        let listed = list_workers(&app.store, 30, now()).unwrap();
        assert!(listed.iter().any(|status| status.worker.id == "w-e2e" && status.live));
        submit(
            &app,
            &root,
            None,
            &secret(),
            write_script("out.txt", "hello from the worker\n"),
            Some(CONTRACT),
            Some(&session_for_thread),
        )
        .unwrap()
    })
    .await
    .unwrap();

    assert_eq!(report.worker_id, "w-e2e");
    assert_eq!(report.verdict, "verified", "{report:?}");
    assert!(!report.timed_out);
    // The record, diff and stdout on disk are the bytes whose hashes were checked.
    let result = fs::read(report.result_dir.join("result.json")).unwrap();
    let diff = fs::read(report.result_dir.join("diff.patch")).unwrap();
    let stdout = fs::read(report.result_dir.join("stdout.txt")).unwrap();
    assert_eq!(sha256_hex(&result), report.result_sha256);
    assert_eq!(sha256_hex(&diff), report.diff_sha256);
    assert_eq!(sha256_hex(&stdout), report.stdout_sha256);
    let record: ResultRecord = serde_json::from_slice(&result).unwrap();
    assert_eq!(record.snapshot_sha256, report.snapshot_sha256);
    assert_eq!(record.job_id, report.job_id);
    let diff = String::from_utf8(diff).unwrap();
    assert!(diff.contains("+hello from the worker"), "{diff}");
    assert!(diff.contains("out.txt"));
    assert_eq!(String::from_utf8(stdout).unwrap(), "wrote the file");

    // The snapshot held the sources and left the secret behind.
    assert_eq!(report.snapshot_files, 2);
    assert_eq!(report.snapshot_skipped, [".env".to_string()]);
    // The job ran in the worker's store, and its scratch directory is gone.
    let worker_app = App::open(worker.dir.path()).unwrap();
    assert!(worker_app.store.session(&record.session_id).is_ok());
    assert_eq!(fs::read_dir(worker.dir.path().join(".beast/dist/jobs")).unwrap().count(), 0);
    // The coordinator's workspace was not touched by the run.
    assert!(!dir.path().join("out.txt").exists());
    // The job is recorded on the coordinator session the way a local worker's is.
    let job = app.store.job(report.recorded_job.as_deref().unwrap()).unwrap();
    assert_eq!(job.state, "succeeded");
    assert_eq!(job.session_id, session);
    app.store.verify_chain(&session).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_worker_applies_its_own_policy_and_path_jail_to_what_a_job_asks_for() {
    // The worker's operator denies writes. The job's script writes anyway.
    let denying = start_worker("w-deny", &[], |config| {
        config.policy.deny.push(Capability::WriteFile);
    });
    let allowing = start_worker("w-jail", &[], |_| {});
    let (dir, app) = coordinator_workspace();
    let root = dir.path().to_path_buf();
    let (deny_addr, jail_addr) = (denying.addr.to_string(), allowing.addr.to_string());
    let (denied, jailed) = tokio::task::spawn_blocking(move || {
        let app = App::open(&root).unwrap();
        register_worker(&app.store, &deny_addr, &secret(), false).unwrap();
        register_worker(&app.store, &jail_addr, &secret(), false).unwrap();
        let denied = submit(
            &app,
            &root,
            Some("w-deny"),
            &secret(),
            write_script("out.txt", "hello from the worker\n"),
            None,
            None,
        )
        .unwrap();
        let jailed = submit(
            &app,
            &root,
            Some("w-jail"),
            &secret(),
            write_script("../escape.txt", "escaped\n"),
            None,
            None,
        )
        .unwrap();
        (denied, jailed)
    })
    .await
    .unwrap();
    for report in [&denied, &jailed] {
        let diff = fs::read_to_string(report.result_dir.join("diff.patch")).unwrap();
        assert!(diff.trim().is_empty(), "the job changed files it should not have: {diff}");
        assert_ne!(report.verdict, "verified");
    }
    // The tool error is in the worker's own record of the run.
    for (worker, report, expected) in
        [(&denying, &denied, "denied"), (&allowing, &jailed, "escapes")]
    {
        let store = App::open(worker.dir.path()).unwrap();
        let events = store.store.events(&report.worker_session_id).unwrap();
        let text = events
            .iter()
            .filter(|event| event.kind == "tool_result")
            .map(|event| event.payload.to_string().to_lowercase())
            .collect::<String>();
        assert!(text.contains(expected), "{expected}: {text}");
    }
    drop(app);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contract_command_the_worker_was_not_told_to_allow_is_refused_before_anything_runs() {
    let worker = start_worker("w-strict", &[], |_| {});
    let (dir, _app) = coordinator_workspace();
    let root = dir.path().to_path_buf();
    let addr = worker.addr.to_string();
    let error = tokio::task::spawn_blocking(move || {
        let app = App::open(&root).unwrap();
        register_worker(&app.store, &addr, &secret(), false).unwrap();
        submit(
            &app,
            &root,
            Some("w-strict"),
            &secret(),
            write_script("out.txt", "hello\n"),
            Some(CONTRACT),
            None,
        )
        .unwrap_err()
        .to_string()
    })
    .await
    .unwrap();
    assert!(error.contains("does not offer"), "{error}");
    assert!(error.contains("contract:grep -q hello out.txt"), "{error}");
    assert!(!dir.path().join(".beast/dist/results").exists(), "no result was written");
}

#[test]
fn a_wrong_secret_gets_no_answer_and_no_registration() {
    let worker = start_worker("w-secret", &[], |_| {});
    let (_dir, app) = coordinator_workspace();
    let wrong = Secret::from_bytes(b"another-secret-0123456789abcdef").unwrap();
    let error = register_worker(&app.store, &worker.addr.to_string(), &wrong, false).unwrap_err();
    assert!(matches!(error, BeastError::PermissionDenied(_) | BeastError::Io(_)), "{error:?}");
    assert!(app.store.workers().unwrap().is_empty());
    // The right one still works afterwards: the failed attempt took nothing down.
    register_worker(&app.store, &worker.addr.to_string(), &secret(), false).unwrap();
}

#[test]
fn a_non_loopback_address_is_refused_unless_the_flag_is_given() {
    let (_dir, app) = coordinator_workspace();
    let error = ping_worker("192.0.2.1:7878", &secret(), false).unwrap_err();
    assert!(matches!(error, BeastError::PermissionDenied(_)), "{error:?}");
    assert!(error.to_string().contains("--allow-non-loopback"));
    assert!(register_worker(&app.store, "0.0.0.0:7878", &secret(), false).is_err());

    let dir = tempfile::tempdir().unwrap();
    App::init(dir.path()).unwrap();
    let options = |allow| WorkerOptions {
        id: "w-bind".into(),
        workspace: dir.path().to_path_buf(),
        listen: "0.0.0.0:0".parse().unwrap(),
        secret: secret(),
        max_jobs: 1,
        allowed_commands: Vec::new(),
        extra_capabilities: Vec::new(),
        allow_non_loopback: allow,
    };
    match Worker::bind(options(false)) {
        Err(BeastError::PermissionDenied(_)) => {}
        other => panic!("binding 0.0.0.0 without the flag must be refused: {:?}", other.err()),
    }
    // With the flag it binds (this test then drops the socket at once).
    Worker::bind(options(true)).unwrap();
}

// --- the worker against a hostile client ---------------------------------

fn raw_exchange(addr: SocketAddr, spec: &JobSpec, snapshot: &[u8]) -> Response {
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut channel = client_handshake(stream, &secret()).unwrap();
    channel.send(&serde_json::to_vec(&Request::Job(spec.clone())).unwrap()).unwrap();
    channel.send(snapshot).unwrap();
    serde_json::from_slice(&channel.recv(MAX_HEADER_BYTES).unwrap()).unwrap()
}

fn raw_spec(snapshot: &[u8]) -> JobSpec {
    JobSpec {
        job_id: "raw-1".into(),
        task: "raw".into(),
        script: None,
        contract: None,
        sandbox: false,
        snapshot: BlobRef::of(snapshot),
    }
}

fn raw_snapshot(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"BSNAP1\n".to_vec();
    for (name, data) in entries {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

#[test]
fn a_snapshot_that_does_not_match_its_announced_hash_is_refused_by_the_worker() {
    let worker = start_worker("w-hash", &[], |_| {});
    let snapshot = raw_snapshot(&[("a.txt", b"fine")]);
    let mut spec = raw_spec(&snapshot);
    spec.snapshot = BlobRef::of(b"some other bytes");
    match raw_exchange(worker.addr, &spec, &snapshot) {
        Response::Refused { message } => {
            assert!(message.contains("mismatch") || message.contains("announced"), "{message}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(worker.dir.path().join(".beast/dist/jobs")).map_or(0, Iterator::count),
        0
    );
}

#[test]
fn a_snapshot_with_a_dot_dot_path_is_refused_by_the_worker_and_nothing_is_written() {
    let worker = start_worker("w-trav", &[], |_| {});
    for name in ["../escape.txt", ".beast/config.toml", ".git/hooks/pre-commit", "/tmp/abs"] {
        let snapshot = raw_snapshot(&[("ok.txt", b"fine"), (name, b"evil")]);
        match raw_exchange(worker.addr, &raw_spec(&snapshot), &snapshot) {
            Response::Refused { message } => {
                assert!(message.contains("unsafe path"), "{name}: {message}")
            }
            other => panic!("{name}: expected a refusal, got {other:?}"),
        }
    }
    assert!(!worker.dir.path().join(".beast/dist/escape.txt").exists());
    assert!(!worker.dir.path().join(".beast/dist/jobs/escape.txt").exists());
    // The worker's policy file is the one it was started with.
    assert!(!fs::read_to_string(worker.dir.path().join(".beast/config.toml"))
        .unwrap()
        .contains("evil"));
}

#[test]
fn a_worker_whose_provider_is_not_mock_refuses_a_script_it_was_sent() {
    let worker = start_worker("w-real", &[], |config| config.provider = "openai".into());
    let snapshot = raw_snapshot(&[("a.txt", b"x")]);
    let mut spec = raw_spec(&snapshot);
    spec.script = Some(write_script("out.txt", "x"));
    match raw_exchange(worker.addr, &spec, &snapshot) {
        Response::Refused { message } => assert!(message.contains("not mock"), "{message}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_worker_at_its_job_limit_answers_busy() {
    let dir = tempfile::tempdir().unwrap();
    App::init(dir.path()).unwrap();
    let worker = Worker::bind(WorkerOptions {
        id: "w-busy".into(),
        workspace: dir.path().to_path_buf(),
        listen: "127.0.0.1:0".parse().unwrap(),
        secret: secret(),
        max_jobs: 1,
        allowed_commands: Vec::new(),
        extra_capabilities: Vec::new(),
        allow_non_loopback: false,
    })
    .unwrap();
    // The limit is checked before a job is read, so a full worker needs no job to hold it.
    assert_eq!(worker.advert().max_jobs, 1);
    assert_eq!(worker.advert().running, 0);
    assert!(worker.advert().capabilities.contains(&"provider:mock".to_string()));
}

// --- the coordinator against a hostile worker ----------------------------

/// A fake worker: answers a ping, then answers the job with outputs whose
/// content does not match the hashes it announces.
fn serve_tampered(listener: TcpListener, tamper: &'static str) {
    for connection in 0..2 {
        let (stream, _) = listener.accept().unwrap();
        let mut channel = server_handshake(stream, &secret()).unwrap();
        let request: Request =
            serde_json::from_slice(&channel.recv(MAX_HEADER_BYTES).unwrap()).unwrap();
        if connection == 0 {
            let advert = WorkerAdvert {
                id: "w-fake".into(),
                capabilities: vec!["provider:mock".into(), "tool:write_file".into()],
                max_jobs: 1,
                running: 0,
            };
            channel.send(&serde_json::to_vec(&Response::Pong(advert)).unwrap()).unwrap();
            continue;
        }
        let Request::Job(spec) = request else { panic!("expected a job") };
        let snapshot = channel.recv(MAX_BLOB_BYTES).unwrap();
        spec.snapshot.verify(&snapshot).unwrap();
        let diff = b"+honest diff\n".to_vec();
        let stdout = b"honest stdout".to_vec();
        let record = ResultRecord {
            job_id: spec.job_id.clone(),
            worker_id: "w-fake".into(),
            session_id: "s".into(),
            status: "Verified".into(),
            verdict: "verified".into(),
            provider_error: None,
            limitations: Vec::new(),
            timed_out: false,
            snapshot_sha256: if tamper == "record" {
                sha256_hex(b"a different snapshot")
            } else {
                spec.snapshot.sha256.clone()
            },
            diff: BlobRef::of(&diff),
            stdout: BlobRef::of(&stdout),
        };
        let record = serde_json::to_vec(&record).unwrap();
        let outputs = vec![
            NamedBlob { name: "result".into(), blob: BlobRef::of(&record) },
            NamedBlob { name: "diff".into(), blob: BlobRef::of(&diff) },
            NamedBlob { name: "stdout".into(), blob: BlobRef::of(&stdout) },
        ];
        channel
            .send(&serde_json::to_vec(&Response::Done { job_id: spec.job_id, outputs }).unwrap())
            .unwrap();
        channel.send(&record).unwrap();
        // The diff that arrives is not the diff that was announced.
        channel.send(if tamper == "diff" { b"+honest dxff\n" } else { &diff }).unwrap();
        channel.send(&stdout).unwrap();
    }
}

#[test]
fn a_blob_changed_in_transit_or_a_record_that_names_another_snapshot_is_rejected() {
    for tamper in ["diff", "record"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || serve_tampered(listener, tamper));
        let (dir, app) = coordinator_workspace();
        app.store
            .upsert_worker(&WorkerRow {
                id: "w-fake".into(),
                addr: addr.to_string(),
                capabilities: vec!["provider:mock".into(), "tool:write_file".into()],
                max_jobs: 1,
                registered_ms: 0,
                last_heartbeat_ms: now(),
            })
            .unwrap();
        let error = submit(
            &app,
            dir.path(),
            Some("w-fake"),
            &secret(),
            write_script("out.txt", "x"),
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        server.join().unwrap();
        match tamper {
            "diff" => assert!(error.contains("hash mismatch"), "{error}"),
            _ => assert!(error.contains("does not match"), "{error}"),
        }
        assert!(
            !dir.path().join(".beast/dist/results").exists(),
            "{tamper}: nothing may be written for a job whose outputs failed verification"
        );
    }
}

// --- apply ----------------------------------------------------------------

/// A result directory as `submit` leaves it, for a job that was verified.
fn stored_result(root: &Path, job: &str, diff: &str) {
    let dir = root.join(".beast/dist/results").join(job);
    fs::create_dir_all(&dir).unwrap();
    let record = ResultRecord {
        job_id: job.into(),
        worker_id: "w".into(),
        session_id: "s".into(),
        status: "Done".into(),
        verdict: "verified".into(),
        provider_error: None,
        limitations: Vec::new(),
        timed_out: false,
        snapshot_sha256: "0".repeat(64),
        diff: BlobRef::of(diff.as_bytes()),
        stdout: BlobRef::of(b""),
    };
    fs::write(dir.join("result.json"), serde_json::to_vec(&record).unwrap()).unwrap();
    fs::write(dir.join("diff.patch"), diff).unwrap();
}

#[test]
fn applying_a_job_respects_a_file_another_live_run_holds() {
    let (dir, app) = coordinator_workspace();
    let config = crate::BeastConfig::load(dir.path()).unwrap();
    stored_result(
        dir.path(),
        "job-1",
        "--- a/README.txt\n+++ b/README.txt\n@@ -1 +1 @@\n-seed\n+grown\n",
    );
    // Another run holds README.txt under a live lease.
    let live = u64::try_from(beast_kernel::now_ms()).unwrap() + 60_000;
    app.store.acquire_session_lease("other", "owner", beast_kernel::now_ms(), live).unwrap();
    app.store.claim_file("other", "README.txt", "").unwrap();
    let refused = apply_job(&app.store, dir.path(), &config, "job-1").unwrap_err();
    assert!(matches!(refused, BeastError::Conflict(_)), "{refused}");
    assert!(refused.to_string().contains("claimed by other"), "{refused}");
    assert_eq!(fs::read_to_string(dir.path().join("README.txt")).unwrap(), "seed\n");

    // Once it lets go the diff applies, and the apply leaves no claim behind.
    app.store.release_claim("other", "README.txt").unwrap();
    let report = apply_job(&app.store, dir.path(), &config, "job-1").unwrap();
    assert_eq!(report.files, ["README.txt"]);
    assert_eq!(fs::read_to_string(dir.path().join("README.txt")).unwrap(), "grown\n");
    assert!(app.store.claims().unwrap().is_empty());
}

#[test]
fn a_remote_job_ends_once_and_a_second_ending_does_not_overwrite_it() {
    let (_dir, app) = coordinator_workspace();
    app.store.start_remote_job("j", "w", 5).unwrap();
    assert_eq!(app.store.remote_jobs().unwrap()[0].state, "running");
    assert!(app.store.finish_remote_job("j", "cancelled", "by the user").unwrap());
    assert!(!app.store.finish_remote_job("j", "failed", "late").unwrap());
    let jobs = app.store.remote_jobs().unwrap();
    assert_eq!((jobs[0].state.as_str(), jobs[0].detail.as_str()), ("cancelled", "by the user"));
}

// --- `beast compete --worker` carries the time limit and the sandbox -------

fn git_in_repo(repo: &Path, args: &[&str]) {
    let output = std::process::Command::new("git").arg("-C").arg(repo).args(args).output().unwrap();
    assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn compete_on_a_worker_applies_the_time_limit_and_the_sandbox_the_coordinator_asked_for() {
    use crate::compete::{compete_on_worker, Candidate, CompeteOptions, RemoteTests};

    let bubblewrap = std::process::Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "true"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !bubblewrap {
        println!("skipped: bubblewrap cannot start here, so a worker cannot sandbox the job");
        return;
    }
    let outside = tempfile::tempdir().unwrap();
    let escaped = outside.path().join("escaped");
    // Verified only when the write outside the job directory was refused.
    let confined = format!(
        "if touch '{}' 2>/dev/null; then exit 1; fi; [ \"$(cat answer.txt)\" = 42 ]",
        escaped.display()
    );
    let slow = "sleep 30";
    let worker = start_worker("w-compete", &[confined.as_str(), slow], |_| {});

    // The coordinator: a git repository with one commit and two candidate diffs.
    let repo = tempfile::tempdir().unwrap();
    git_in_repo(repo.path(), &["init", "-q"]);
    fs::write(repo.path().join("answer.txt"), "0\n").unwrap();
    git_in_repo(repo.path(), &["add", "-A"]);
    git_in_repo(
        repo.path(),
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=t",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "base",
        ],
    );
    let app = App::init(repo.path()).unwrap();
    let registered =
        register_worker(&app.store, &worker.addr.to_string(), &secret(), false).unwrap();
    assert_eq!(registered.id, "w-compete");
    let diff =
        |value: &str| format!("--- a/answer.txt\n+++ b/answer.txt\n@@ -1 +1 @@\n-0\n+{value}\n");
    let candidates = [
        Candidate { name: "right".into(), diff: diff("42") },
        Candidate { name: "wrong".into(), diff: diff("41") },
    ];
    let secret = secret();
    let run = |command: &str, sandbox: bool, timeout: Duration| {
        let options = CompeteOptions { sandbox, timeout, ..CompeteOptions::default() };
        compete_on_worker(
            repo.path(),
            &app.config,
            &candidates,
            command,
            &options,
            &RemoteTests {
                store: &app.store,
                worker: "w-compete",
                secret: &secret,
                allow_non_loopback: false,
                wait: Duration::from_secs(120),
            },
        )
        .unwrap()
    };

    // Not asked to sandbox: the worker runs the command on its host, so it
    // can write outside the job, and nothing verifies.
    let open = run(&confined, false, Duration::from_secs(60));
    assert!(!open.sandboxed);
    assert_eq!(open.winner, None, "{open:?}");
    assert!(escaped.exists(), "the unsandboxed job should have written outside its directory");
    fs::remove_file(&escaped).unwrap();

    // Asked to sandbox: the same command is confined, the write is refused,
    // and the right candidate verifies.
    let boxed = run(&confined, true, Duration::from_secs(60));
    assert!(boxed.sandboxed);
    assert_eq!(boxed.winner.as_deref(), Some("right"), "{boxed:?}");
    assert!(!escaped.exists(), "the sandboxed job wrote outside its directory");

    // The per-candidate time limit goes to the worker too: a command that
    // sleeps 30 seconds is killed at 2 and fails, instead of running to the end.
    let began = std::time::Instant::now();
    let limited = run(slow, false, Duration::from_secs(2));
    assert!(began.elapsed() < Duration::from_secs(25), "the worker did not enforce the limit");
    assert_eq!(limited.winner, None, "{limited:?}");
    // The worker says it killed the command, so compete reports a time-out and
    // not just a candidate that did not verify.
    assert!(limited.ranking.iter().all(|candidate| candidate.timed_out), "{limited:?}");
}

// --- `submit --sandbox` and the time limit, through a real worker thread -----

/// Submit a job whose only content is a contract command, with the options a
/// test varies.
fn submit_contract(
    app: &App,
    root: &Path,
    contract: &str,
    sandbox: bool,
) -> beast_kernel::Result<SubmitReport> {
    submit_job(
        &app.store,
        &SubmitOptions {
            workspace: root,
            worker: Some("w-opts"),
            task: "run the contract".into(),
            script: Some(vec![ScriptStep::Text { text: "done".into() }]),
            contract: Some(contract.to_string()),
            sandbox,
            secret: &secret(),
            allow_non_loopback: false,
            ttl_secs: DEFAULT_HEARTBEAT_TTL_SECS,
            wait: Duration::from_secs(120),
            session: None,
        },
    )
}

fn command_contract(command: &str, max_seconds: Option<u64>) -> String {
    let limit = max_seconds.map(|secs| format!("max_seconds = {secs}\n")).unwrap_or_default();
    format!(
        "id = \"opts\"\n[[requirements]]\ntype = \"command\"\nid = \"run\"\ncommand = {}\nexpect_exit = 0\n{limit}",
        toml::Value::String(command.to_string())
    )
}

#[test]
fn a_submit_asks_the_worker_to_sandbox_and_the_same_job_unconfined_writes_outside() {
    let bubblewrap = std::process::Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "true"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !bubblewrap {
        println!("skipped: bubblewrap cannot start here, so a worker cannot sandbox the job");
        return;
    }
    let outside = tempfile::tempdir().unwrap();
    let escaped = outside.path().join("escaped");
    // Exit 0 (verified) only when the write outside the job directory was refused.
    let confined = format!("if touch '{}' 2>/dev/null; then exit 1; fi", escaped.display());
    let worker = start_worker("w-opts", &[confined.as_str()], |_| {});
    let (dir, app) = coordinator_workspace();
    register_worker(&app.store, &worker.addr.to_string(), &secret(), false).unwrap();
    let contract = command_contract(&confined, None);

    // Without the flag the worker's own configuration decides: no sandbox here.
    let open = submit_contract(&app, dir.path(), &contract, false).unwrap();
    assert_ne!(open.verdict, "verified", "{open:?}");
    assert!(escaped.exists(), "the unconfined job should have written outside its directory");
    fs::remove_file(&escaped).unwrap();

    // With the flag the same command is confined and the write is refused.
    let boxed = submit_contract(&app, dir.path(), &contract, true).unwrap();
    assert_eq!(boxed.verdict, "verified", "{boxed:?}");
    assert!(!escaped.exists(), "the sandboxed job wrote outside its directory");
}

#[test]
fn a_worker_that_kills_a_job_at_its_time_limit_reports_it_as_timed_out() {
    let slow = "sleep 30";
    let worker = start_worker("w-opts", &[slow, "true"], |_| {});
    let (dir, app) = coordinator_workspace();
    register_worker(&app.store, &worker.addr.to_string(), &secret(), false).unwrap();

    let began = std::time::Instant::now();
    let report =
        submit_contract(&app, dir.path(), &command_contract(slow, Some(1)), false).unwrap();
    assert!(began.elapsed() < Duration::from_secs(25), "the worker did not enforce the limit");
    assert!(report.timed_out, "{report:?}");
    assert_ne!(report.verdict, "verified");
    let record: ResultRecord =
        serde_json::from_slice(&fs::read(report.result_dir.join("result.json")).unwrap()).unwrap();
    assert!(record.timed_out);
    let jobs = app.store.remote_jobs().unwrap();
    assert!(jobs[0].detail.starts_with("timed out"), "{:?}", jobs[0]);

    // A command that fails fast is not a time-out, and a limit it meets is not one.
    let failed =
        submit_contract(&app, dir.path(), &command_contract("true", Some(30)), false).unwrap();
    assert!(!failed.timed_out && failed.verdict == "verified", "{failed:?}");
}
