//! Distributed workers over TCP: registration, artifact transfer, remote jobs.
//!
//! A worker is `beast worker serve`: it listens, proves it holds a shared
//! secret, and runs jobs a coordinator sends. A coordinator keeps a registry of
//! workers in its `.beast/beast.db` (`beast worker register`, `list`) and sends a
//! job with `beast worker submit`.
//!
//! What moves, always as a content-addressed blob (SHA-256, size announced and
//! capped, checked on receipt):
//!
//! - to the worker: a snapshot of the coordinator's workspace ([`snapshot`]);
//! - back: the result record (JSON), the diff the run made, and the run's report
//!   text. The record names the other two by hash and the snapshot it ran on.
//!
//! The worker runs the job through the same `execute` a local `beast run`
//! uses, in a private directory it unpacks the snapshot into, under the
//! worker's own `.beast/config.toml` policy. The coordinator chooses the task,
//! an optional mock-provider script and an optional contract, and nothing else:
//! not the provider, model, budget, profile, policy, hooks or test command. A
//! contract's commands run on the worker only if the worker's operator listed
//! that exact command with `--allow-command`.
//!
//! Limits, stated plainly: there is no TLS ([`wire`] explains what the secret
//! does and does not protect), the worker's tools are not sandboxed any more
//! than a local run's are, and this is a pull-and-push between a few machines
//! you trust, not a scheduler: nothing queues, retries or reassigns a job.
//! `cancel` stops a running job; `apply` puts a returned diff into the
//! coordinator's workspace under the coordinator's own policy and claims.

pub mod coordinator;
pub mod snapshot;
pub mod wire;
pub mod worker;

use beast_kernel::{sha256_hex, BeastError, Result};
use beast_provider::ScriptStep;
use beast_verify::{Contract, Requirement};
use serde::{Deserialize, Serialize};

pub use coordinator::{
    apply_job, cancel_job, list_workers, pick_worker, ping_worker, refresh_workers,
    register_worker, submit_job, ApplyReport, SubmitOptions, SubmitReport, WorkerStatus,
};
pub use snapshot::{pack_snapshot, safe_relative_name, unpack_snapshot, PackStats};
pub use wire::Secret;
pub use worker::{StopHandle, Worker, WorkerOptions};

/// The most bytes in one transferred blob, and in a whole snapshot.
pub const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;
/// The most files in one snapshot.
pub const MAX_SNAPSHOT_FILES: usize = 20_000;
/// The most bytes in a request or response header frame.
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// How long after its last answer a worker still counts as live.
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 30;

/// A blob by content: its SHA-256 and its length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256: String,
    pub bytes: u64,
}

impl BlobRef {
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        Self { sha256: sha256_hex(data), bytes: data.len() as u64 }
    }

    /// Check that `data` is the blob this names.
    ///
    /// # Errors
    /// When the reference is malformed, announces more than [`MAX_BLOB_BYTES`],
    /// or `data` has another length or hash.
    pub fn verify(&self, data: &[u8]) -> Result<()> {
        self.check_announced()?;
        if data.len() as u64 != self.bytes {
            return Err(BeastError::Invalid(format!(
                "blob is {} bytes but {} were announced",
                data.len(),
                self.bytes
            )));
        }
        let actual = sha256_hex(data);
        if actual != self.sha256 {
            return Err(BeastError::Invalid(format!(
                "blob hash mismatch: announced {}, received {actual}",
                self.sha256
            )));
        }
        Ok(())
    }

    /// Check the reference alone, before any bytes are read for it.
    ///
    /// # Errors
    /// When the hash is not 64 lowercase hex digits or the size is over the cap.
    pub fn check_announced(&self) -> Result<()> {
        if self.sha256.len() != 64
            || !self.sha256.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(BeastError::Invalid("a blob hash is not 64 lowercase hex digits".into()));
        }
        if self.bytes > MAX_BLOB_BYTES as u64 {
            return Err(BeastError::Invalid(format!(
                "a blob of {} bytes is over the {MAX_BLOB_BYTES} byte limit",
                self.bytes
            )));
        }
        Ok(())
    }
}

/// A job: what the coordinator asks for. Nothing in it names a provider, a
/// model, a budget, a policy or a test command; the worker decides those.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSpec {
    /// The coordinator's name for the job. Letters, digits, `.`, `_`, `-`.
    pub job_id: String,
    pub task: String,
    /// A script for the mock provider. A worker whose provider is not `mock`
    /// refuses a job that has one.
    pub script: Option<Vec<ScriptStep>>,
    /// Contract TOML. The worker parses it with the same loader as a local run.
    pub contract: Option<String>,
    /// Run the contract's commands in the worker's filesystem sandbox even if its
    /// configuration does not ask for one. A request can only add confinement:
    /// a worker that already sandboxes keeps doing so whatever this says.
    #[serde(default)]
    pub sandbox: bool,
    /// The snapshot that follows this header as a blob frame.
    pub snapshot: BlobRef,
}

/// What a worker says about itself: in a ping and in the registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerAdvert {
    pub id: String,
    pub capabilities: Vec<String>,
    pub max_jobs: u32,
    /// Jobs running at the moment of the answer.
    pub running: u32,
}

/// One named output of a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedBlob {
    pub name: String,
    pub blob: BlobRef,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Request {
    Ping,
    Job(JobSpec),
    /// Stop a running job and kill its processes.
    Cancel {
        job_id: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Response {
    Pong(WorkerAdvert),
    /// The outputs follow as blob frames, in this order.
    Done {
        job_id: String,
        outputs: Vec<NamedBlob>,
    },
    Refused {
        message: String,
    },
    /// The job was stopped: the answer to a cancel, and what the connection
    /// that sent the job gets in place of outputs.
    Cancelled {
        job_id: String,
    },
}

/// The result record a worker returns, the first output of a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRecord {
    pub job_id: String,
    pub worker_id: String,
    /// The session the run has in the worker's own store.
    pub session_id: String,
    pub status: String,
    pub verdict: String,
    pub provider_error: Option<String>,
    pub limitations: Vec<String>,
    /// A contract command was still running at its `max_seconds` and the worker
    /// killed it. The verdict is then not `verified`.
    #[serde(default)]
    pub timed_out: bool,
    /// The snapshot the run started from, as the worker received it.
    pub snapshot_sha256: String,
    pub diff: BlobRef,
    pub stdout: BlobRef,
}

/// The job id as a safe file and event name.
///
/// # Errors
/// When it is empty, over 64 bytes, or has a character outside letters, digits,
/// `.`, `_` and `-`, or is `.` or `..`.
pub fn check_id(kind: &str, id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(BeastError::Invalid(format!(
            "{kind} {id:?} must be 1-64 letters, digits, '.', '_' or '-'"
        )))
    }
}

/// The capabilities a job needs a worker to advertise: `provider:mock` for a
/// script, `tool:<name>` for each tool the script calls, and
/// `contract:<command>` for each command the contract runs.
#[must_use]
pub fn required_capabilities(
    script: Option<&[ScriptStep]>,
    contract: Option<&Contract>,
) -> Vec<String> {
    let mut needed = Vec::new();
    if let Some(steps) = script {
        needed.push("provider:mock".to_string());
        for step in steps {
            match step {
                ScriptStep::Tool { name, .. } | ScriptStep::Cut { name, .. }
                    if !name.is_empty() =>
                {
                    needed.push(format!("tool:{name}"));
                }
                ScriptStep::Tools { calls } => {
                    needed.extend(calls.iter().map(|call| format!("tool:{}", call.name)));
                }
                _ => {}
            }
        }
    }
    if let Some(contract) = contract {
        needed.extend(contract_commands(contract).into_iter().map(|c| format!("contract:{c}")));
    }
    needed.sort();
    needed.dedup();
    needed
}

/// Every command a contract would run, standing contracts included.
#[must_use]
pub fn contract_commands(contract: &Contract) -> Vec<String> {
    let mut commands: Vec<String> = contract
        .requirements
        .iter()
        .filter_map(|requirement| match requirement {
            Requirement::Command { command, .. } => Some(command.clone()),
            // These run no command, so a worker has nothing to allow for them.
            Requirement::FileContains { .. } | Requirement::Intent { .. } => None,
        })
        .collect();
    for standing in &contract.standing {
        commands.extend(contract_commands(standing));
    }
    commands
}

/// The entries of `needed` that `have` does not list.
#[must_use]
pub fn missing_capabilities(have: &[String], needed: &[String]) -> Vec<String> {
    needed.iter().filter(|item| !have.contains(item)).cloned().collect()
}

#[cfg(test)]
mod tests;
