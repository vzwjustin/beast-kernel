//! The worker: listen, authenticate, run jobs under the worker's own policy.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use beast_kernel::{redact, BeastError, ExecutionProfile, Result};
use beast_verify::Contract;

use super::snapshot::{safe_relative_name, unpack_snapshot};
use super::wire::{server_handshake, Channel, Secret};
use super::{
    check_id, contract_commands, missing_capabilities, required_capabilities, BlobRef, JobSpec,
    NamedBlob, Request, Response, ResultRecord, WorkerAdvert, MAX_BLOB_BYTES, MAX_HEADER_BYTES,
};
use crate::{App, RunRequest};

/// How long a connection may sit silent while the worker waits for the next
/// frame of a request.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a new connection has to finish the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections served at once, jobs or not.
const MAX_CONNECTIONS: u32 = 64;

/// What `beast worker serve` is given.
#[derive(Clone, Debug)]
pub struct WorkerOptions {
    /// The worker's name in a registry. Letters, digits, `.`, `_`, `-`.
    pub id: String,
    /// The worker's own workspace: its `.beast/config.toml` is the policy and
    /// provider every job runs under, its `.beast/beast.db` records the runs.
    pub workspace: PathBuf,
    pub listen: SocketAddr,
    pub secret: Secret,
    /// Jobs it runs at once. More are answered "busy".
    pub max_jobs: u32,
    /// Contract commands this worker will run, each matched exactly. Empty
    /// means a job whose contract runs a command is refused.
    pub allowed_commands: Vec<String>,
    /// Capabilities to advertise besides the ones derived from the worker's
    /// provider, tools and allowed commands.
    pub extra_capabilities: Vec<String>,
    /// Bind an address that is not loopback. The connection is not encrypted.
    pub allow_non_loopback: bool,
}

struct Shared {
    app: App,
    id: String,
    secret: Secret,
    max_jobs: u32,
    capabilities: Vec<String>,
    allowed_commands: Vec<String>,
    running: AtomicU32,
    connections: AtomicU32,
    stop: Arc<AtomicBool>,
    /// The cancel flag of each running job, by job id.
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// The worker's workspace as the operator gave it. Its `.beast/` holds the
    /// config, the database and the scratch directories of running jobs.
    workspace: PathBuf,
}

/// A bound worker. [`Worker::serve`] runs it.
pub struct Worker {
    listener: TcpListener,
    shared: Arc<Shared>,
}

/// Stops a worker's accept loop. Jobs already running finish.
#[derive(Clone)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Worker {
    /// Bind the listening socket and open the worker's workspace.
    ///
    /// # Errors
    /// `PermissionDenied` for a non-loopback address without
    /// `allow_non_loopback`; `Invalid` for a bad id, limit or capability; and
    /// whatever opening the workspace or binding the socket reports.
    pub fn bind(options: WorkerOptions) -> Result<Self> {
        check_id("worker id", &options.id)?;
        check_bindable(options.listen, options.allow_non_loopback)?;
        if options.max_jobs == 0 {
            return Err(BeastError::Invalid("--max-jobs must be at least 1".into()));
        }
        let workspace = options.workspace.canonicalize()?;
        let app = App::open(&workspace)?;
        let mut capabilities = vec![format!("provider:{}", app.config.provider)];
        for tool in crate::engine::visible_tool_names(&ExecutionProfile::Standard) {
            capabilities.push(format!("tool:{tool}"));
        }
        capabilities
            .extend(options.allowed_commands.iter().map(|command| format!("contract:{command}")));
        capabilities.extend(options.extra_capabilities.iter().cloned());
        capabilities.sort();
        capabilities.dedup();
        let listener = TcpListener::bind(options.listen)?;
        let stop = Arc::new(AtomicBool::new(false));
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                app,
                id: options.id,
                secret: options.secret,
                max_jobs: options.max_jobs,
                capabilities,
                allowed_commands: options.allowed_commands,
                running: AtomicU32::new(0),
                connections: AtomicU32::new(0),
                stop,
                cancels: Mutex::new(HashMap::new()),
                workspace,
            }),
        })
    }

    /// The address the worker listens on (the real port when `:0` was asked).
    ///
    /// # Errors
    /// When the socket cannot report it.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    #[must_use]
    pub fn advert(&self) -> WorkerAdvert {
        advert(&self.shared)
    }

    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle(Arc::clone(&self.shared.stop))
    }

    /// Accept connections until stopped. Each connection is served on its own
    /// thread; a connection that fails its handshake is dropped.
    ///
    /// # Errors
    /// When the listener fails.
    pub fn serve(self) -> Result<()> {
        self.listener.set_nonblocking(true)?;
        while !self.shared.stop.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    // A stranger can hold a connection open without a secret,
                    // so the number of connections is capped.
                    if self.shared.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        self.shared.connections.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    let shared = Arc::clone(&self.shared);
                    std::thread::spawn(move || {
                        // A failed connection has no one to report to.
                        let _ = serve_connection(&shared, stream);
                        shared.connections.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

/// Refuse an address that is not loopback unless `allowed`.
///
/// # Errors
/// `PermissionDenied`, naming the flag that allows it.
pub fn check_bindable(addr: SocketAddr, allowed: bool) -> Result<()> {
    if addr.ip().is_loopback() || allowed {
        return Ok(());
    }
    Err(BeastError::PermissionDenied(format!(
        "{addr} is not a loopback address. Traffic is not encrypted, so a worker binds \
         127.0.0.1 unless you pass --allow-non-loopback and trust the network"
    )))
}

fn advert(shared: &Shared) -> WorkerAdvert {
    WorkerAdvert {
        id: shared.id.clone(),
        capabilities: shared.capabilities.clone(),
        max_jobs: shared.max_jobs,
        running: shared.running.load(Ordering::SeqCst),
    }
}

fn send_json<T: serde::Serialize>(channel: &mut Channel<TcpStream>, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|error| BeastError::Other(error.to_string()))?;
    channel.send(&bytes)
}

fn serve_connection(shared: &Shared, stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(READ_TIMEOUT))?;
    let mut channel = server_handshake(stream, &shared.secret)?;
    channel.set_read_timeout(Some(READ_TIMEOUT))?;
    let request: Request = serde_json::from_slice(&channel.recv(MAX_HEADER_BYTES)?)
        .map_err(|error| BeastError::Invalid(format!("bad request: {error}")))?;
    match request {
        Request::Ping => send_json(&mut channel, &Response::Pong(advert(shared))),
        Request::Cancel { job_id } => {
            let flag = shared.cancels.lock().ok().and_then(|jobs| jobs.get(&job_id).cloned());
            match flag {
                Some(flag) => {
                    // The run loop and the tool in flight both watch this flag;
                    // the tool's process group is killed.
                    flag.store(true, Ordering::SeqCst);
                    send_json(&mut channel, &Response::Cancelled { job_id })
                }
                None => send_json(
                    &mut channel,
                    &Response::Refused { message: format!("no running job {job_id}") },
                ),
            }
        }
        Request::Job(spec) => {
            let Some(_slot) = Slot::take(shared) else {
                return send_json(
                    &mut channel,
                    &Response::Refused {
                        message: format!(
                            "worker busy: it runs at most {} jobs at once",
                            shared.max_jobs
                        ),
                    },
                );
            };
            let cancel = match Running::register(shared, &spec.job_id) {
                Ok(running) => running,
                Err(error) => {
                    return send_json(
                        &mut channel,
                        &Response::Refused { message: error.to_string() },
                    )
                }
            };
            // A refusal is the only reply a failed job gets, and it is sent
            // after the snapshot was read, so the client is not left writing.
            let ran = receive_and_run(shared, &mut channel, &spec, &cancel.flag);
            if cancel.flag.load(Ordering::SeqCst) {
                return send_json(&mut channel, &Response::Cancelled { job_id: spec.job_id });
            }
            match ran {
                Ok(outputs) => {
                    let named: Vec<NamedBlob> = outputs
                        .iter()
                        .map(|(name, bytes)| NamedBlob {
                            name: (*name).to_string(),
                            blob: BlobRef::of(bytes),
                        })
                        .collect();
                    send_json(
                        &mut channel,
                        &Response::Done { job_id: spec.job_id.clone(), outputs: named },
                    )?;
                    for (_, bytes) in &outputs {
                        channel.send(bytes)?;
                    }
                    Ok(())
                }
                Err(error) => send_json(
                    &mut channel,
                    &Response::Refused { message: redact(&error.to_string()) },
                ),
            }
        }
    }
}

/// A running job's cancel flag in the worker's table, removed when dropped.
struct Running<'a> {
    shared: &'a Shared,
    id: String,
    flag: Arc<AtomicBool>,
}

impl<'a> Running<'a> {
    fn register(shared: &'a Shared, id: &str) -> Result<Self> {
        check_id("job id", id)?;
        let flag = Arc::new(AtomicBool::new(false));
        let mut jobs = shared
            .cancels
            .lock()
            .map_err(|_| BeastError::Other("the worker's job table is poisoned".into()))?;
        if jobs.contains_key(id) {
            return Err(BeastError::Invalid(format!("job {id} is already running")));
        }
        jobs.insert(id.to_string(), Arc::clone(&flag));
        Ok(Self { shared, id: id.to_string(), flag })
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Ok(mut jobs) = self.shared.cancels.lock() {
            jobs.remove(&self.id);
        }
    }
}

/// A claim on one of the worker's job slots, given back when dropped.
struct Slot<'a>(&'a AtomicU32);

impl<'a> Slot<'a> {
    fn take(shared: &'a Shared) -> Option<Self> {
        let mut current = shared.running.load(Ordering::SeqCst);
        loop {
            if current >= shared.max_jobs {
                return None;
            }
            match shared.running.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(Self(&shared.running)),
                Err(seen) => current = seen,
            }
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn receive_and_run(
    shared: &Shared,
    channel: &mut Channel<TcpStream>,
    spec: &JobSpec,
    cancel: &Arc<AtomicBool>,
) -> Result<Vec<(&'static str, Vec<u8>)>> {
    // The announcement is checked before any byte of the snapshot is read.
    spec.snapshot.check_announced()?;
    let snapshot = channel.recv(MAX_BLOB_BYTES)?;
    // From here a refusal ends the job; nothing has been unpacked or run.
    spec.snapshot.verify(&snapshot)?;
    // Nothing is waited for while the job runs.
    channel.set_read_timeout(None)?;
    run_job(shared, spec, &snapshot, cancel)
}

/// Check a job against this worker, run it, and return its outputs:
/// `result`, `diff` and `stdout`, in that order.
fn run_job(
    shared: &Shared,
    spec: &JobSpec,
    snapshot: &[u8],
    cancel: &Arc<AtomicBool>,
) -> Result<Vec<(&'static str, Vec<u8>)>> {
    let contract = parse_contract(spec.contract.as_deref(), &shared.allowed_commands)?;
    if spec.script.is_some() && shared.app.config.provider != "mock" {
        return Err(BeastError::PermissionDenied(
            "this worker does not run a script supplied with a job: its provider is not mock"
                .into(),
        ));
    }
    // The worker works out what the job needs itself. It does not trust a
    // list the coordinator might send.
    let needed = required_capabilities(spec.script.as_deref(), contract.as_ref());
    let missing = missing_capabilities(&shared.capabilities, &needed);
    if !missing.is_empty() {
        return Err(BeastError::PermissionDenied(format!(
            "this worker does not offer: {}",
            missing.join(", ")
        )));
    }

    let workspace = shared.workspace.clone();
    let guard = JobDir::create(&workspace, &uuid::Uuid::new_v4().to_string())?;
    let work = guard.root.join("work");
    std::fs::create_dir(&work)?;
    unpack_snapshot(snapshot, &work)?;
    baseline_commit(&work)?;

    let mut request = RunRequest::task(spec.task.clone());
    request.script.clone_from(&spec.script);
    request.contract = contract;
    request.workspace_override = Some(work.clone());
    // Hooks, filter packs, standing contracts and model cards come from the
    // worker's own workspace, never from the unpacked snapshot.
    request.extensions_root = Some(workspace);
    // The directory is private to this job, so file claims have nothing to guard.
    request.isolated = true;
    request.cancel = Some(Arc::clone(cancel));

    // The worker's configuration, with only the workspace pointed at the job.
    // The provider, model, budget and policy are the worker's.
    let mut config = shared.app.config.clone();
    config.workspace = work.display().to_string();
    if spec.sandbox {
        // The coordinator asked for confinement: only ever more than the
        // worker's own setting. The contract's build and test commands need the
        // toolchains, which the sandbox then mounts read-only.
        config.filesystem_sandbox = true;
        config.sandbox_toolchains = true;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| BeastError::Other(format!("cannot start a runtime: {error}")))?;
    let report = runtime.block_on(crate::engine::execute(&shared.app.store, &config, request))?;

    let diff = crate::engine::workspace_diff(&work).ok_or_else(|| {
        BeastError::Unavailable("git could not take the diff of the job's workspace".into())
    })?;
    let diff = diff.into_bytes();
    let stdout = report.assistant_text.clone().into_bytes();
    for (name, bytes) in [("diff", &diff), ("stdout", &stdout)] {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(BeastError::Invalid(format!(
                "the {name} of the job is over the {MAX_BLOB_BYTES} byte transfer limit"
            )));
        }
    }
    let record = ResultRecord {
        job_id: spec.job_id.clone(),
        worker_id: shared.id.clone(),
        session_id: report.session_id.clone(),
        status: format!("{:?}", report.status),
        verdict: report.verdict.to_string(),
        provider_error: report.provider_error.clone().map(|text| redact(&text)),
        limitations: report.limitations.clone(),
        timed_out: report.certificate.as_ref().is_some_and(|certificate| {
            certificate.verification.iter().any(beast_verify::killed_at_time_limit)
        }),
        snapshot_sha256: spec.snapshot.sha256.clone(),
        diff: BlobRef::of(&diff),
        stdout: BlobRef::of(&stdout),
    };
    let record =
        serde_json::to_vec_pretty(&record).map_err(|error| BeastError::Other(error.to_string()))?;
    drop(guard);
    Ok(vec![("result", record), ("diff", diff), ("stdout", stdout)])
}

/// Parse a job's contract and refuse what the worker's operator did not allow:
/// a command that is not in `allowed`, or a file path outside the workspace.
/// Standing contracts are dropped; the worker reads its own.
fn parse_contract(text: Option<&str>, allowed: &[String]) -> Result<Option<Contract>> {
    let Some(text) = text else { return Ok(None) };
    let mut contract = beast_verify::load_contract(text).map_err(BeastError::Invalid)?;
    contract.standing.clear();
    for command in contract_commands(&contract) {
        if !allowed.contains(&command) {
            return Err(BeastError::PermissionDenied(format!(
                "the contract runs {command:?}, which this worker was not started with \
                 --allow-command"
            )));
        }
    }
    for requirement in &contract.requirements {
        if let beast_verify::Requirement::FileContains { path, .. } = requirement {
            safe_relative_name(path)?;
        }
    }
    Ok(Some(contract))
}

/// Make the unpacked tree a git repository with one commit, so the job's change
/// is the difference from it.
fn baseline_commit(work: &Path) -> Result<()> {
    let git = |args: &[&str]| -> Result<()> {
        let output = beast_tools::git_in(work)
            .args(["-c", "user.name=beast-worker", "-c", "user.email=worker@localhost"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .map_err(|error| BeastError::Unavailable(format!("git did not start: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(BeastError::Unavailable(format!(
                "git {} failed: {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    };
    git(&["init", "-q"])?;
    git(&["add", "-A"])?;
    git(&["commit", "-q", "--allow-empty", "-m", "snapshot"])
}

/// A directory for one job under `.beast/dist/jobs/`, removed when dropped.
struct JobDir {
    root: PathBuf,
}

impl JobDir {
    fn create(workspace: &Path, name: &str) -> Result<Self> {
        let root = workspace.join(".beast").join("dist").join("jobs").join(name);
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }
}

impl Drop for JobDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
