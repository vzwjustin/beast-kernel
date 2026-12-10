//! `beast workers serve|register|list|remove|submit|jobs|cancel|apply`: workers on other
//! processes or machines, over TCP, with a shared secret and no TLS.
//!
//! `beast workers <session> --command <cmd>` is the older local form and is
//! handled in `main.rs`; this file is the rest of the same command.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use beast_kernel::{now_ms, BeastError};
use beast_runtime::dist::{
    apply_job, cancel_job, list_workers, refresh_workers, register_worker, submit_job, Secret,
    SubmitOptions, Worker, WorkerOptions, DEFAULT_HEARTBEAT_TTL_SECS,
};
use beast_runtime::{App, BeastConfig};
use clap::{Args, Subcommand};

/// Where the shared secret comes from. It is never a value on the command line.
#[derive(Args, Clone, Debug)]
pub(crate) struct SecretArgs {
    /// A file holding the shared secret (at least 16 bytes; on Unix, mode 600).
    #[arg(long)]
    secret_file: Option<PathBuf>,
    /// The name of an environment variable holding the shared secret.
    #[arg(long)]
    secret_env: Option<String>,
}

impl SecretArgs {
    pub(crate) fn load(&self) -> beast_kernel::Result<Secret> {
        Secret::from_source(self.secret_file.as_deref(), self.secret_env.as_deref())
    }

    pub(crate) fn given(&self) -> bool {
        self.secret_file.is_some() || self.secret_env.is_some()
    }
}

#[derive(Subcommand)]
pub(crate) enum WorkerAction {
    /// Listen for jobs from a coordinator and run each under THIS workspace's policy.
    ///
    /// The connection is not encrypted (no TLS): use loopback, or a network you trust.
    /// A job is the coordinator's task and files; the provider, model, budget and policy
    /// are this workspace's `.beast/config.toml`. A contract command from a job runs only
    /// if it was listed here with --allow-command.
    Serve {
        /// Address to listen on. Anything but a loopback address needs --allow-non-loopback.
        #[arg(long, default_value = "127.0.0.1:7878")]
        listen: String,
        /// The name this worker registers under. Default: worker-<process id>.
        #[arg(long)]
        id: Option<String>,
        #[command(flatten)]
        secret: SecretArgs,
        /// Jobs this worker runs at once.
        #[arg(long, default_value_t = 1)]
        max_jobs: u32,
        /// A contract command this worker will run, matched exactly. Repeat for each.
        #[arg(long = "allow-command")]
        allow_command: Vec<String>,
        /// An extra capability to advertise. Repeat for each.
        #[arg(long = "capability")]
        capability: Vec<String>,
        /// Listen on a non-loopback address. Traffic is readable by anyone on the path.
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// Contact a worker and add it to this workspace's registry.
    Register {
        /// The worker's address, as `beast workers serve` printed it.
        #[arg(long)]
        addr: String,
        #[command(flatten)]
        secret: SecretArgs,
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// Show registered workers and whether each heartbeat is within the ttl.
    List {
        /// Ping every worker first, so a reachable one gets a fresh heartbeat.
        /// Needs the shared secret.
        #[arg(long)]
        refresh: bool,
        /// Seconds after its last answer that a worker still counts as live.
        #[arg(long, default_value_t = DEFAULT_HEARTBEAT_TTL_SECS)]
        ttl_secs: u64,
        #[command(flatten)]
        secret: SecretArgs,
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// Forget a registered worker.
    Remove { id: String },
    /// Send a task and a snapshot of this workspace to a worker and bring the result back.
    ///
    /// The result record, the diff and the report text are written under
    /// `.beast/dist/results/<job id>/` after their SHA-256 hashes were checked. The diff is
    /// not applied to this workspace. Exits 0 only when the worker's verdict is verified.
    Submit {
        #[arg(long)]
        task: String,
        /// A registered worker's id. Without it, a live one that offers what the job needs.
        #[arg(long)]
        worker: Option<String>,
        /// A JSON script for the mock provider; the worker must run the mock provider.
        #[arg(long)]
        script: Option<PathBuf>,
        /// A contract file. Its commands must have been allowed on the worker.
        #[arg(long)]
        contract: Option<PathBuf>,
        /// Ask the worker to run the contract's commands in its filesystem sandbox. This can
        /// only add confinement: a worker that already sandboxes does so whatever this says.
        #[arg(long)]
        sandbox: bool,
        /// A session in this workspace to record the job on, as the local form does.
        #[arg(long)]
        session: Option<String>,
        #[command(flatten)]
        secret: SecretArgs,
        #[arg(long, default_value_t = DEFAULT_HEARTBEAT_TTL_SECS)]
        ttl_secs: u64,
        /// Seconds to wait for the result once the worker accepted the job.
        #[arg(long, default_value_t = 600)]
        wait_secs: u64,
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// List the jobs this workspace sent to workers and their state
    /// (`running`, `succeeded`, `failed`, `cancelled`).
    Jobs,
    /// Stop a running job on its worker and mark it cancelled here.
    ///
    /// The worker stops the run and kills the process group of the command it is running.
    /// `beast workers submit` for that job then ends as interrupted. A descendant that left
    /// the process group survives. Refused when the job is not running or the worker has no
    /// such job yet or any more.
    Cancel {
        /// The job id, from `beast workers jobs`.
        job: String,
        #[command(flatten)]
        secret: SecretArgs,
        #[arg(long)]
        allow_non_loopback: bool,
    },
    /// Apply the diff a verified job returned to THIS workspace.
    ///
    /// It is applied as an `apply_patch` call of a local run would be: under this workspace's
    /// policy and file claims, never the worker's, and all files or none. Refused when the
    /// diff was changed after it came back, the job was not verified, the diff writes
    /// `security/`, `eval/holdout`, `contracts/protected`, `.git`, `.beast` or a secret, a
    /// file is claimed by a live run, or a hunk does not match. Hooks are not run.
    Apply {
        /// The job id, from `beast workers submit` or `beast workers jobs`.
        job: String,
    },
}

pub(crate) async fn worker_command(
    workspace: &Path,
    action: WorkerAction,
    json: bool,
) -> beast_kernel::Result<u8> {
    match action {
        WorkerAction::Serve {
            listen,
            id,
            secret,
            max_jobs,
            allow_command,
            capability,
            allow_non_loopback,
        } => {
            let listen: SocketAddr = listen.parse().map_err(|_| {
                BeastError::Invalid(format!("{listen:?} is not an IP address and port"))
            })?;
            let options = WorkerOptions {
                id: id.unwrap_or_else(|| format!("worker-{}", std::process::id())),
                workspace: workspace.to_path_buf(),
                listen,
                secret: secret.load()?,
                max_jobs,
                allowed_commands: allow_command,
                extra_capabilities: capability,
                allow_non_loopback,
            };
            serve(options).await
        }
        WorkerAction::Register { addr, secret, allow_non_loopback } => {
            let secret = secret.load()?;
            let application = App::open(workspace)?;
            let row = register_worker(&application.store, &addr, &secret, allow_non_loopback)?;
            super::print_value(json, &row);
            Ok(0)
        }
        WorkerAction::List { refresh, ttl_secs, secret, allow_non_loopback } => {
            let application = App::open(workspace)?;
            let mut failures = Vec::new();
            if refresh {
                let secret = secret.load()?;
                for (id, outcome) in
                    refresh_workers(&application.store, &secret, allow_non_loopback)?
                {
                    if let Err(error) = outcome {
                        failures.push(serde_json::json!({"id": id, "error": error}));
                    }
                }
            } else if secret.given() {
                return Err(BeastError::Invalid("a secret is only used with --refresh".into()));
            }
            let now = u64::try_from(now_ms()).unwrap_or(u64::MAX);
            let workers = list_workers(&application.store, ttl_secs, now)?;
            super::print_value(
                json,
                &serde_json::json!({"ttl_secs": ttl_secs, "workers": workers, "refresh_failures": failures}),
            );
            Ok(0)
        }
        WorkerAction::Remove { id } => {
            let application = App::open(workspace)?;
            if !application.store.remove_worker(&id)? {
                return Err(BeastError::NotFound(format!("worker {id}")));
            }
            super::print_value(json, &serde_json::json!({"removed": id}));
            Ok(0)
        }
        WorkerAction::Jobs => {
            let application = App::open(workspace)?;
            super::print_value(
                json,
                &serde_json::json!({"jobs": application.store.remote_jobs()?}),
            );
            Ok(0)
        }
        WorkerAction::Cancel { job, secret, allow_non_loopback } => {
            let secret = secret.load()?;
            let application = App::open(workspace)?;
            let row = cancel_job(&application.store, &job, &secret, allow_non_loopback)?;
            super::print_value(json, &row);
            Ok(0)
        }
        WorkerAction::Apply { job } => {
            let application = App::open(workspace)?;
            let config = BeastConfig::load(workspace)?;
            let report = apply_job(&application.store, workspace, &config, &job)?;
            super::print_value(json, &report);
            Ok(0)
        }
        WorkerAction::Submit {
            task,
            worker,
            script,
            contract,
            sandbox,
            session,
            secret,
            ttl_secs,
            wait_secs,
            allow_non_loopback,
        } => {
            let secret = secret.load()?;
            let script = script
                .map(|path| {
                    let text = std::fs::read_to_string(&path)?;
                    serde_json::from_str(&text).map_err(|error| {
                        BeastError::Invalid(format!("{}: {error}", path.display()))
                    })
                })
                .transpose()?;
            let contract = contract.map(std::fs::read_to_string).transpose()?;
            let workspace = workspace.to_path_buf();
            let report = tokio::task::spawn_blocking(move || {
                let application = App::open(&workspace)?;
                submit_job(
                    &application.store,
                    &SubmitOptions {
                        workspace: &workspace,
                        worker: worker.as_deref(),
                        task,
                        script,
                        contract,
                        sandbox,
                        secret: &secret,
                        allow_non_loopback,
                        ttl_secs,
                        wait: Duration::from_secs(wait_secs),
                        session: session.as_deref(),
                    },
                )
            })
            .await
            .map_err(|error| BeastError::Other(format!("submit stopped: {error}")))??;
            super::print_value(json, &report);
            Ok(u8::from(report.verdict != "verified"))
        }
    }
}

async fn serve(options: WorkerOptions) -> beast_kernel::Result<u8> {
    let non_loopback = !options.listen.ip().is_loopback();
    let worker = Worker::bind(options)?;
    let addr = worker.local_addr()?;
    let advert = worker.advert();
    if non_loopback {
        eprintln!(
            "warning: listening on {addr}, which is not loopback. The connection is not \
             encrypted; the shared secret keeps strangers out but anyone on the path can read \
             the files and results."
        );
    }
    // A script that starts the worker reads this line to learn the port.
    println!(
        "{}",
        serde_json::json!({
            "listening": addr.to_string(),
            "worker_id": advert.id,
            "max_jobs": advert.max_jobs,
            "capabilities": advert.capabilities,
            "tls": false,
        })
    );
    let stop = worker.stop_handle();
    let mut serving = tokio::task::spawn_blocking(move || worker.serve());
    tokio::select! {
        result = &mut serving => {
            result.map_err(|error| BeastError::Other(format!("worker stopped: {error}")))??;
        }
        _ = tokio::signal::ctrl_c() => {
            stop.stop();
            serving
                .await
                .map_err(|error| BeastError::Other(format!("worker stopped: {error}")))??;
        }
    }
    Ok(0)
}
