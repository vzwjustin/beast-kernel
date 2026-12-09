//! The coordinator: the registry of workers and the client that sends jobs.

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use beast_kernel::{now_ms, BeastError, Result};
use beast_provider::ScriptStep;
use beast_store::{Store, WorkerRow};
use serde::Serialize;

use super::snapshot::pack_snapshot;
use super::wire::{client_handshake, Channel, Secret};
use super::worker::check_bindable;
use super::{
    check_id, missing_capabilities, required_capabilities, BlobRef, JobSpec, Request, Response,
    ResultRecord, WorkerAdvert, MAX_BLOB_BYTES, MAX_HEADER_BYTES,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a ping or a refusal may take to come back.
const QUICK_TIMEOUT: Duration = Duration::from_secs(15);

fn millis() -> u64 {
    u64::try_from(now_ms()).unwrap_or(u64::MAX)
}

fn parse_addr(addr: &str, allow_non_loopback: bool) -> Result<SocketAddr> {
    let parsed: SocketAddr = addr.parse().map_err(|_| {
        BeastError::Invalid(format!(
            "{addr:?} is not an IP address and port such as 127.0.0.1:7878"
        ))
    })?;
    check_bindable(parsed, allow_non_loopback)?;
    Ok(parsed)
}

fn connect(addr: SocketAddr, secret: &Secret) -> Result<Channel<TcpStream>> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .map_err(|error| BeastError::Unavailable(format!("cannot reach {addr}: {error}")))?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(QUICK_TIMEOUT))?;
    stream.set_write_timeout(Some(QUICK_TIMEOUT))?;
    client_handshake(stream, secret)
}

fn send_json<T: Serialize>(channel: &mut Channel<TcpStream>, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|error| BeastError::Other(error.to_string()))?;
    channel.send(&bytes)
}

fn recv_response(channel: &mut Channel<TcpStream>) -> Result<Response> {
    serde_json::from_slice(&channel.recv(MAX_HEADER_BYTES)?)
        .map_err(|error| BeastError::Invalid(format!("bad reply from the worker: {error}")))
}

/// Ask the worker at `addr` who it is and what it offers.
///
/// # Errors
/// When the address is not loopback and not allowed, the worker cannot be
/// reached, the secret is wrong, or the reply is not a ping answer.
pub fn ping_worker(addr: &str, secret: &Secret, allow_non_loopback: bool) -> Result<WorkerAdvert> {
    let addr = parse_addr(addr, allow_non_loopback)?;
    let mut channel = connect(addr, secret)?;
    send_json(&mut channel, &Request::Ping)?;
    match recv_response(&mut channel)? {
        Response::Pong(advert) => {
            check_id("worker id", &advert.id)?;
            Ok(advert)
        }
        Response::Refused { message } => Err(BeastError::Unavailable(message)),
        Response::Done { .. } => {
            Err(BeastError::Invalid("the worker answered a ping with a job".into()))
        }
    }
}

/// Ping the worker at `addr` and record it in the registry, with a heartbeat of
/// now. Registering the same id again updates it.
///
/// # Errors
/// As [`ping_worker`], or when the registry cannot be written.
pub fn register_worker(
    store: &Store,
    addr: &str,
    secret: &Secret,
    allow_non_loopback: bool,
) -> Result<WorkerRow> {
    let advert = ping_worker(addr, secret, allow_non_loopback)?;
    let now = millis();
    let existing = store.workers()?.into_iter().find(|row| row.id == advert.id);
    let row = WorkerRow {
        id: advert.id,
        addr: addr.to_string(),
        capabilities: advert.capabilities,
        max_jobs: advert.max_jobs,
        registered_ms: existing.map_or(now, |row| row.registered_ms),
        last_heartbeat_ms: now,
    };
    store.upsert_worker(&row)?;
    Ok(row)
}

/// A registered worker and whether its heartbeat is within the ttl.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkerStatus {
    #[serde(flatten)]
    pub worker: WorkerRow,
    pub live: bool,
    /// Milliseconds since its last heartbeat.
    pub heartbeat_age_ms: u64,
}

/// Every registered worker with its liveness at `now_ms`.
///
/// # Errors
/// When the registry cannot be read.
pub fn list_workers(store: &Store, ttl_secs: u64, now_ms: u64) -> Result<Vec<WorkerStatus>> {
    let ttl_ms = ttl_secs.saturating_mul(1000);
    Ok(store
        .workers()?
        .into_iter()
        .map(|worker| WorkerStatus {
            live: worker.is_live(now_ms, ttl_ms),
            heartbeat_age_ms: now_ms.saturating_sub(worker.last_heartbeat_ms),
            worker,
        })
        .collect())
}

/// Ping every registered worker and record the answer as a heartbeat. A worker
/// that does not answer keeps its old heartbeat and so expires. Returns each
/// worker's id with the error text of a failed ping.
///
/// # Errors
/// When the registry cannot be read or written.
pub fn refresh_workers(
    store: &Store,
    secret: &Secret,
    allow_non_loopback: bool,
) -> Result<Vec<(String, std::result::Result<WorkerAdvert, String>)>> {
    let mut results = Vec::new();
    for row in store.workers()? {
        match ping_worker(&row.addr, secret, allow_non_loopback) {
            Ok(advert) if advert.id == row.id => {
                store.upsert_worker(&WorkerRow {
                    capabilities: advert.capabilities.clone(),
                    max_jobs: advert.max_jobs,
                    last_heartbeat_ms: millis(),
                    ..row.clone()
                })?;
                results.push((row.id, Ok(advert)));
            }
            Ok(advert) => results.push((
                row.id.clone(),
                Err(format!("the address now answers as worker {}, not {}", advert.id, row.id)),
            )),
            Err(error) => results.push((row.id, Err(error.to_string()))),
        }
    }
    Ok(results)
}

/// The registered workers that are live at `now_ms` and offer every entry of
/// `needed`, in id order.
#[must_use]
pub fn pick_worker(
    rows: &[WorkerRow],
    now_ms: u64,
    ttl_secs: u64,
    needed: &[String],
) -> Vec<WorkerRow> {
    let ttl_ms = ttl_secs.saturating_mul(1000);
    let mut chosen: Vec<WorkerRow> = rows
        .iter()
        .filter(|row| row.is_live(now_ms, ttl_ms))
        .filter(|row| missing_capabilities(&row.capabilities, needed).is_empty())
        .cloned()
        .collect();
    chosen.sort_by(|a, b| a.id.cmp(&b.id));
    chosen
}

/// What `beast worker submit` is given.
#[derive(Debug)]
pub struct SubmitOptions<'a> {
    /// The workspace to send a snapshot of, and whose `.beast/` keeps the
    /// registry and the results.
    pub workspace: &'a Path,
    /// A registered worker's id. `None` picks a live one that offers what the
    /// job needs.
    pub worker: Option<&'a str>,
    pub task: String,
    pub script: Option<Vec<ScriptStep>>,
    pub contract: Option<String>,
    pub secret: &'a Secret,
    pub allow_non_loopback: bool,
    pub ttl_secs: u64,
    /// How long to wait for the result after the job was accepted.
    pub wait: Duration,
    /// A coordinator session to record the job on, as `beast workers` does for
    /// a local command.
    pub session: Option<&'a str>,
}

/// What came back from a submitted job.
#[derive(Clone, Debug, Serialize)]
pub struct SubmitReport {
    pub job_id: String,
    pub worker_id: String,
    pub addr: String,
    /// The run's session in the worker's store.
    pub worker_session_id: String,
    pub status: String,
    pub verdict: String,
    pub snapshot_sha256: String,
    pub snapshot_files: usize,
    /// Files left out of the snapshot (secrets, links).
    pub snapshot_skipped: Vec<String>,
    /// SHA-256 of `result.json` as received.
    pub result_sha256: String,
    pub diff_sha256: String,
    pub stdout_sha256: String,
    pub provider_error: Option<String>,
    pub limitations: Vec<String>,
    /// Where `result.json`, `diff.patch` and `stdout.txt` were written.
    pub result_dir: PathBuf,
    /// The row in the jobs table, when a session was given.
    pub recorded_job: Option<String>,
}

/// Send a job to a worker and bring its outputs back.
///
/// The coordinator checks that the chosen worker is reachable, offers what the
/// job needs and has a free slot; packs a snapshot of the workspace; sends it;
/// and verifies every blob that returns (size, SHA-256, and that the record
/// names the same snapshot, diff and report) before writing anything under
/// `.beast/dist/results/<job id>/`.
///
/// # Errors
/// When no worker fits, the worker refuses or is busy, a transferred blob does
/// not match its hash, or a file cannot be written.
pub fn submit_job(store: &Store, options: &SubmitOptions<'_>) -> Result<SubmitReport> {
    let contract = options
        .contract
        .as_deref()
        .map(|text| beast_verify::load_contract(text).map_err(BeastError::Invalid))
        .transpose()?;
    let needed = required_capabilities(options.script.as_deref(), contract.as_ref());
    let rows = store.workers()?;
    let candidates: Vec<WorkerRow> = match options.worker {
        Some(id) => vec![rows.into_iter().find(|row| row.id == id).ok_or_else(|| {
            BeastError::NotFound(format!("worker {id}; see `beast worker list`"))
        })?],
        None => {
            let live = pick_worker(&rows, millis(), options.ttl_secs, &needed);
            if live.is_empty() {
                return Err(BeastError::Unavailable(format!(
                    "no live registered worker offers {needed:?}; \
                     see `beast worker list --refresh`"
                )));
            }
            live
        }
    };

    // The first candidate that answers, offers the job's needs and has room.
    let mut why_not = Vec::new();
    let mut chosen = None;
    for row in candidates {
        match ping_worker(&row.addr, options.secret, options.allow_non_loopback) {
            Err(error) => why_not.push(format!("{}: {error}", row.id)),
            Ok(advert) if advert.id != row.id => {
                why_not.push(format!("{}: the address now answers as {}", row.id, advert.id));
            }
            Ok(advert) => {
                let missing = missing_capabilities(&advert.capabilities, &needed);
                if !missing.is_empty() {
                    why_not.push(format!("{}: does not offer {}", row.id, missing.join(", ")));
                } else if advert.running >= advert.max_jobs {
                    why_not.push(format!(
                        "{}: busy ({} of {} slots)",
                        row.id, advert.running, advert.max_jobs
                    ));
                } else {
                    store.upsert_worker(&WorkerRow {
                        capabilities: advert.capabilities,
                        max_jobs: advert.max_jobs,
                        last_heartbeat_ms: millis(),
                        ..row.clone()
                    })?;
                    chosen = Some(row);
                    break;
                }
            }
        }
    }
    let Some(worker) = chosen else {
        return Err(BeastError::Unavailable(format!(
            "no worker took the job: {}",
            why_not.join("; ")
        )));
    };

    let (snapshot, stats) = pack_snapshot(options.workspace)?;
    let job_id = uuid::Uuid::new_v4().to_string();
    let spec = JobSpec {
        job_id: job_id.clone(),
        task: options.task.clone(),
        script: options.script.clone(),
        contract: options.contract.clone(),
        snapshot: BlobRef::of(&snapshot),
    };
    let recorded_job = options
        .session
        .map(|session| store.lease_job(session, &format!("remote:{}:{job_id}", worker.id)))
        .transpose()?;
    let outcome = exchange(&worker, options, &spec, &snapshot);
    let (state, detail) = match &outcome {
        Ok(done) if done.record.verdict == "verified" => ("succeeded", "verified".to_string()),
        Ok(done) => ("failed", format!("the worker's verdict was {}", done.record.verdict)),
        Err(error) => ("failed", error.to_string()),
    };
    if let (Some(session), Some(job)) = (options.session, &recorded_job) {
        store.finish_job(job, state, &detail)?;
        store.append_event(
            session,
            "worker_result",
            serde_json::json!({
                "job_id": job, "state": state, "detail": detail,
                "worker": worker.id, "remote_job": job_id,
            }),
        )?;
    }
    let done = outcome?;

    let result_dir = options.workspace.join(".beast").join("dist").join("results").join(&job_id);
    std::fs::create_dir_all(&result_dir)?;
    for (name, bytes) in
        [("result.json", &done.result), ("diff.patch", &done.diff), ("stdout.txt", &done.stdout)]
    {
        std::fs::write(result_dir.join(name), bytes)?;
    }
    Ok(SubmitReport {
        job_id,
        worker_id: worker.id,
        addr: worker.addr,
        worker_session_id: done.record.session_id.clone(),
        status: done.record.status.clone(),
        verdict: done.record.verdict.clone(),
        snapshot_sha256: spec.snapshot.sha256,
        snapshot_files: stats.files,
        snapshot_skipped: stats.skipped,
        result_sha256: BlobRef::of(&done.result).sha256,
        diff_sha256: done.record.diff.sha256.clone(),
        stdout_sha256: done.record.stdout.sha256.clone(),
        provider_error: done.record.provider_error.clone(),
        limitations: done.record.limitations.clone(),
        result_dir,
        recorded_job,
    })
}

/// The outputs of a finished job, after every check.
struct Received {
    record: ResultRecord,
    result: Vec<u8>,
    diff: Vec<u8>,
    stdout: Vec<u8>,
}

fn exchange(
    worker: &WorkerRow,
    options: &SubmitOptions<'_>,
    spec: &JobSpec,
    snapshot: &[u8],
) -> Result<Received> {
    let addr = parse_addr(&worker.addr, options.allow_non_loopback)?;
    let mut channel = connect(addr, options.secret)?;
    send_json(&mut channel, &Request::Job(spec.clone()))?;
    // A worker that refuses the job (busy, a limit) may close before it has
    // read the snapshot. Its refusal is worth more than the broken pipe.
    let sent = channel.send(snapshot);
    channel.set_read_timeout(Some(options.wait))?;
    let response = match recv_response(&mut channel) {
        Ok(response) => response,
        Err(error) => return Err(sent.err().unwrap_or(error)),
    };
    let outputs = match response {
        Response::Done { job_id, outputs } if job_id == spec.job_id => outputs,
        Response::Done { .. } => {
            return Err(BeastError::Invalid("the worker answered for another job".into()))
        }
        Response::Refused { message } => {
            return Err(BeastError::Unavailable(format!(
                "worker {} refused the job: {message}",
                worker.id
            )))
        }
        Response::Pong(_) => {
            return Err(BeastError::Invalid("the worker answered a job with a ping".into()))
        }
    };
    if outputs.len() != 3
        || outputs.iter().map(|output| output.name.as_str()).collect::<Vec<_>>()
            != ["result", "diff", "stdout"]
    {
        return Err(BeastError::Invalid("the worker returned an unexpected set of outputs".into()));
    }
    let mut blobs = Vec::new();
    for output in &outputs {
        // The size is checked before the frame is read, the hash after.
        output.blob.check_announced()?;
        let bytes = channel.recv(MAX_BLOB_BYTES)?;
        output.blob.verify(&bytes)?;
        blobs.push(bytes);
    }
    let stdout = blobs.pop().unwrap_or_default();
    let diff = blobs.pop().unwrap_or_default();
    let result = blobs.pop().unwrap_or_default();
    let record: ResultRecord = serde_json::from_slice(&result)
        .map_err(|error| BeastError::Invalid(format!("the result record is not valid: {error}")))?;
    // The record must describe this job, this snapshot and these two blobs.
    if record.job_id != spec.job_id
        || record.snapshot_sha256 != spec.snapshot.sha256
        || record.diff != outputs[1].blob
        || record.stdout != outputs[2].blob
        || record.worker_id != worker.id
    {
        return Err(BeastError::Invalid(
            "the result record does not match the job, snapshot or outputs it came with".into(),
        ));
    }
    Ok(Received { record, result, diff, stdout })
}
