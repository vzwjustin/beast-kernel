//! Orchestration kernel.
//!
//! The runtime schedules one agent unless a profile and budget explicitly allow
//! delegation. Verification is a separate step from the model's last message.

mod ssh_worker;
pub use ssh_worker::{classify_ssh_result, plan_ssh_worker, run_ssh_worker, SshPlan};
mod dap;
pub use dap::handle_dap_request;
mod acp;
pub mod dist;
pub use acp::{handle_acp_request, AcpState};
mod agent_graph;
mod agents;
mod ask;
mod bench;
mod bisect;
pub use ask::AskRequest;
pub use bench::{
    ablatable_keys, compare_results, load_suite, parse_ablations, read_results, render_comparison,
    render_summary, results_path_refusal, run_suite, write_results, BenchOptions, BenchResults,
    Comparison, ProviderMode, Suite, NOT_EXTERNAL,
};
pub use bisect::{
    bisect, BisectOptions, BisectReport, CommitInfo, Outcome as BisectOutcome, TestedCommit,
    Verdict as BisectVerdict,
};
mod code_index;
pub use code_index::code_search;
mod compete;
mod engine;
mod experiment;
mod extensions;
mod fingerprint;
mod genome;
mod hypotheses;
mod improve;
pub use improve::{
    apply_sweep_winner, parse_sweep_params, render_sweep, revert_config_improvement, run_sweep,
    AppliedImprovement, CandidateVerdict, RevertedImprovement, SweepOptions, SweepParam,
    SweepReport, MAX_SWEEP_GRID,
};
mod ext;
mod intent;
pub use intent::SessionVerification;
mod mcp;
mod mcp_server;
mod merge;
mod package;
mod raw_output;
mod report;
mod sbom;
mod taskgraph;
mod test_failures;
pub use agents::reap_crashed_agents;
pub use compete::{
    compete, compete_on_worker, compete_with_jobs, compete_with_options, conflicts,
    Candidate as CompeteCandidate, CandidateResult, CandidateStatus, CompeteOptions, CompeteReport,
    ConflictReport, MergeStep, RemoteTests,
};
pub use experiment::{commit_experiment_result, record_bisect_result, run_checked_experiment};
pub use fingerprint::{
    check as fingerprint_check, compare_commands as fingerprint_compare, load as fingerprint_load,
    observe_reference as fingerprint_observe_reference, record as fingerprint_record,
    save as fingerprint_save, suggested_cases as fingerprint_suggested_cases,
    Case as FingerprintCase, Divergence, FingerprintReport, FingerprintSpec, NormalizeRule,
    Observation, StoredFingerprint,
};
pub use genome::{
    genome_drift, genome_snapshot, AddedEdge, EdgeFeatureChange, FeatureChange, GenomeDrift,
    GenomeSnapshotInfo, NpmDrift,
};
pub use merge::{
    check_diffs as check_diff_merges, merge_refs, Conflict as MergeConflict, DiffMergeCheck,
    HunkView, MergeCheck, MergeCommand, MergeOptions, MergeReport, MergeVerify, MergedFile,
    PairMerge, Unchecked, VerifyStatus,
};
pub use package::{
    package, verify as package_verify, Checksum, PackageOptions, PackageReport, BUILD_TARGET,
};
pub use report::agents_report;
pub use sbom::{add_licenses, sbom, sbom_from_lock, sbom_with_licenses, SbomScope};
pub use taskgraph::{TaskGraph, TaskPlan, TaskReport};
mod lsp;
pub use lsp::serve_lsp;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use beast_filters::{apply, FilterMode};
use beast_index::{check_workspace_boundaries, unmatched_boundaries, Boundary};
use beast_kernel::{
    authorize, now_rfc3339, redact, resolve_in_workspace, self_improvement_block_reason,
    sha256_hex, AgentRole, AuthRequest, BeastError, Capability, Decision, ExecutionProfile, Policy,
    Result, TaskStatus, Verdict,
};
use beast_provider::provider_presets;
use beast_store::{db_path, Lesson, SessionRow, Store};
use beast_verify::Contract;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use beast_provider::{Activity, ModelCard, RouteDecision, ScriptStep};
pub use engine::{
    execute, explain_session, run_test_command, visible_tool_names, RunReport, RunRequest,
    StagnationDetector, TestRun, Watch,
};
pub use ext::{
    enforce_signature, export_revocations, generate_key, import_mcp_json, import_revocations,
    list_manifests, load_mcp_servers, load_signing_key_env, load_signing_key_file, mcp_server_for,
    revoke_key, revoke_manifest, revoked_keys, revoked_manifests, rotate_key, sign_manifest,
    signature_state, trust_key, trusted_keys, untrust_key, write_imported, ManifestKind,
    McpServerEntry, RevocationExport, RevocationImport,
};
pub use mcp::{
    mcp_call_tool, mcp_call_tool_with_env, mcp_list_tools, mcp_list_tools_with_env, McpCall,
};
pub use mcp_server::handle_mcp_request;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BeastConfig {
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    pub workspace: String,
    #[serde(default)]
    pub budget: beast_kernel::Budget,
    #[serde(default)]
    pub profile: Option<ExecutionProfile>,
    #[serde(default = "yes")]
    pub require_os_network_isolation: bool,
    #[serde(default = "yes")]
    pub fail_closed: bool,
    /// Estimated tokens the running transcript may hold before its oldest
    /// turns are dropped. The system message and the task are not counted.
    #[serde(default = "default_transcript_budget")]
    pub transcript_token_budget: u32,
    /// Run the shell tool inside the bubblewrap filesystem sandbox. A shell
    /// call is refused when the sandbox cannot start.
    #[serde(default)]
    pub filesystem_sandbox: bool,
    /// Which filesystem sandbox a shell call uses: `"auto"` (the default:
    /// bubblewrap, else Landlock when this kernel and the `beast-landlock-exec`
    /// helper allow it), `"bwrap"`, or `"landlock"`. Naming a backend other
    /// than `"auto"` also turns the sandbox on, as `filesystem_sandbox = true` does.
    #[serde(default)]
    pub sandbox: beast_tools::SandboxBackend,
    /// With the sandbox on and bubblewrap as the backend, also expose the
    /// host's Rust and Node toolchains read-only (`$CARGO_HOME` bin, registry
    /// and git, `$RUSTUP_HOME`, the prefix of `cargo`, `rustc`, `node`, `npm`
    /// on `PATH`) so a build or test command can run. Off by default.
    #[serde(default)]
    pub sandbox_toolchains: bool,
    /// CPU seconds one process of a shell command may use. 0, the default, sets
    /// no limit. Applied with `ulimit`; see `beast_tools::ShellLimits`.
    #[serde(default)]
    pub shell_cpu_seconds: u64,
    /// Address space in MiB one process of a shell command may map. 0, the
    /// default, sets no limit.
    #[serde(default)]
    pub shell_memory_mb: u64,
    /// The largest file in MiB one process of a shell command may write. 0, the
    /// default, sets no limit.
    #[serde(default)]
    pub shell_file_mb: u64,
    /// The most tokens the model may write in one reply.
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u32,
    /// The most bytes of shortened shell output one session keeps in full.
    /// Zero keeps none.
    #[serde(default = "default_raw_output_bytes")]
    pub raw_output_bytes: u64,
    /// The user's changes to the default policy.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Limits and per-role overrides for sub-agents.
    #[serde(default)]
    pub agents: AgentsConfig,
    /// With `model = "auto"`, how many times a run whose contract check
    /// rejected its work may be continued on the next stronger model of the
    /// same provider. 0, the default, never escalates. A stronger model costs
    /// more, so this is the opt-in. Each continuation counts against the run's
    /// original budget: it grants no new one.
    #[serde(default)]
    pub max_escalations: u32,
    /// Signed-manifest rules for `.beast/` extensions.
    #[serde(default)]
    pub extensions: ExtensionsConfig,
    /// How the code index reads the repository.
    #[serde(default)]
    pub index: IndexConfig,
    /// Whether the scripted `mock` provider may be used: as the configured
    /// provider, for a scripted run, or when the router picks a model. Turn it
    /// off in production so a run can only talk to a real provider.
    #[serde(default = "yes")]
    pub allow_mock: bool,
}

/// Extension settings in `.beast/config.toml`:
///
/// ```toml
/// [extensions]
/// require_signature = true
/// ```
///
/// With it set, the loaders refuse a hook set, MCP server file, filter pack,
/// plugin manifest, or skill that is unsigned or signed by a key that is not
/// in `.beast/trust/`, or by a key whose trust has expired or been rotated out.
/// A signature proves origin, not safety: a loaded manifest is still held to
/// the policy. Off by default. A revoked key or a revoked manifest
/// (`beast ext revoke`, `beast ext revoke-manifest`) is refused either way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionsConfig {
    #[serde(default)]
    pub require_signature: bool,
}

/// Code-index settings in `.beast/config.toml`:
///
/// ```toml
/// [index]
/// go_tags = ["integration", "e2e"]
/// ```
///
/// `go_tags` are the Go build tags (`go build -tags`) the index reads
/// `//go:build` and `// +build` lines with: a file whose constraint needs one of
/// them stays in its package. With none, a constraint on a tag no default build
/// sets leaves the file out. A name may hold several tags separated by commas or
/// spaces. They apply to `callers`, `graph`, the test-selection command,
/// `code-search` and the `code_index` tool (everything that calls
/// `index_workspace`); the language-server answers, `compete` and `merge` still
/// read the default build.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexConfig {
    #[serde(default)]
    pub go_tags: Vec<String>,
}

/// Capabilities the user grants or takes away in `.beast/config.toml`:
///
/// ```toml
/// [policy]
/// allow = ["network"]
/// deny = ["exec", "git_write"]
/// ```
///
/// The names are `read_file`, `write_file`, `exec`, `network`, `git_write`,
/// `read_secret`, `write_policy`, `write_eval_criteria`, and `spawn_agent`.
/// A name in both lists is denied. The file is the user's: the agent cannot
/// write it through a file tool, and a shell change to it is undone.
///
/// `network_hosts` lists the hostnames the `http_request` tool may contact. It
/// does not grant `network`: a host is reachable only when `network` is
/// allowed and the exact name is listed. A wildcard or a URL in it matches
/// nothing.
///
/// ```toml
/// [policy]
/// allow = ["network"]
/// network_hosts = ["docs.example.com"]
/// ```
///
/// `network_roots` lists absolute paths of PEM files holding root certificates
/// that one `http_request` call may add to its trust with `extra_root`, for a
/// host whose certificate a private authority signed. The call must give the
/// entry exactly as listed; the model cannot name any other file, and a file
/// inside the workspace is refused because the model could write it.
///
/// ```toml
/// [policy]
/// network_roots = ["/etc/ssl/internal-ca.pem"]
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub allow: Vec<Capability>,
    #[serde(default)]
    pub deny: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_roots: Vec<String>,
}

/// Sub-agent settings in `.beast/config.toml`:
///
/// ```toml
/// [agents]
/// max_parallel = 2
///
/// [agents.roles.reviewer]
/// model = "mock-premium"
/// max_requests = 6
/// ```
///
/// Role names are `implementer`, `test_engineer`, `investigator`, `reviewer`,
/// and `security`. A role with no entry runs on the parent's model and budget.
/// That is the model the parent was routed to, so a child is routed and
/// escalated (`max_escalations`) only when its role sets `model = "auto"`.
/// `max_delegations` in `[budget]` caps the sub-agents of the whole run.
/// `max_parallel` is how many sub-agents started by one model turn run at the
/// same time; 0 or 1 runs them one at a time.
/// `block_on_merge_conflict` (default false) makes the merge check of a batch
/// stop a change instead of only reporting: a sub-agent change that conflicts
/// with an earlier one of the batch (the same definition or lines) is not applied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    #[serde(default)]
    pub roles: BTreeMap<AgentRole, RoleConfig>,
    #[serde(default = "default_max_parallel")]
    pub max_parallel: u32,
    #[serde(default)]
    pub block_on_merge_conflict: bool,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            roles: BTreeMap::new(),
            max_parallel: default_max_parallel(),
            block_on_merge_conflict: false,
        }
    }
}

fn default_max_parallel() -> u32 {
    2
}

/// What one role overrides. Unset fields keep the parent's values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub max_requests: Option<u32>,
    #[serde(default)]
    pub max_tokens: Option<u64>,
}

fn default_max_output_tokens() -> u32 {
    8_192
}

fn default_raw_output_bytes() -> u64 {
    2 * 1024 * 1024
}

fn yes() -> bool {
    true
}

fn default_transcript_budget() -> u32 {
    60_000
}

impl BeastConfig {
    #[must_use]
    pub fn for_workspace(workspace: &Path) -> Self {
        Self {
            provider: "mock".into(),
            model: "mock-fast".into(),
            base_url: None,
            api_key_env: None,
            workspace: workspace.display().to_string(),
            budget: beast_kernel::Budget::default(),
            profile: None,
            require_os_network_isolation: true,
            fail_closed: true,
            transcript_token_budget: default_transcript_budget(),
            filesystem_sandbox: false,
            sandbox: beast_tools::SandboxBackend::default(),
            sandbox_toolchains: false,
            shell_cpu_seconds: 0,
            shell_memory_mb: 0,
            shell_file_mb: 0,
            max_output_tokens: default_max_output_tokens(),
            raw_output_bytes: default_raw_output_bytes(),
            policy: PolicyConfig::default(),
            agents: AgentsConfig::default(),
            max_escalations: 0,
            extensions: ExtensionsConfig::default(),
            index: IndexConfig::default(),
            allow_mock: true,
        }
    }

    /// Whether shell calls run in a filesystem sandbox: `filesystem_sandbox`, or
    /// a `sandbox` backend named other than `auto`.
    #[must_use]
    pub fn sandbox_enabled(&self) -> bool {
        self.filesystem_sandbox || self.sandbox != beast_tools::SandboxBackend::Auto
    }

    /// The sandbox settings a tool context gets from this configuration.
    #[must_use]
    pub fn sandbox_settings(&self) -> beast_tools::SandboxSettings {
        beast_tools::SandboxSettings { backend: self.sandbox, toolchains: self.sandbox_toolchains }
    }

    /// The per-command shell limits this configuration sets.
    #[must_use]
    pub fn shell_limits(&self) -> beast_tools::ShellLimits {
        beast_tools::ShellLimits {
            cpu_seconds: self.shell_cpu_seconds,
            memory_mb: self.shell_memory_mb,
            file_mb: self.shell_file_mb,
        }
    }

    #[must_use]
    pub fn policy_for(&self, workspace: &Path) -> Policy {
        let mut policy = Policy::workspace_default(workspace.to_path_buf());
        policy.require_os_network_isolation = self.require_os_network_isolation;
        policy.fail_closed = self.fail_closed;
        for capability in &self.policy.allow {
            policy.deny.retain(|denied| denied != capability);
            if !policy.allow.contains(capability) {
                policy.allow.push(capability.clone());
            }
        }
        policy.network_hosts = self.policy.network_hosts.clone();
        policy.network_roots = self.policy.network_roots.clone();
        // A denial is applied last, so it wins over a grant of the same name.
        for capability in &self.policy.deny {
            policy.allow.retain(|allowed| allowed != capability);
            if !policy.deny.contains(capability) {
                policy.deny.push(capability.clone());
            }
        }
        policy
    }

    /// A runner for a contract's command requirements that goes through the same
    /// guarded shell as the `shell` tool: the Exec check under `policy`, network
    /// isolation, this configuration's limits and filesystem sandbox, and the
    /// undo of changes to protected files. A refusal is the `Err` of the call.
    /// `limit` is the longest the command may run; with none the guarded shell
    /// still needs one, so it is an hour.
    pub fn command_runner(
        &self,
        policy: Policy,
    ) -> impl Fn(&str, Option<std::time::Duration>) -> std::result::Result<Option<i32>, String>
    {
        self.stoppable_command_runner(policy, None)
    }

    /// The context the guarded shell runs a command in: `policy`, network
    /// isolation when the machine has it, and this configuration's limits and
    /// filesystem sandbox.
    pub(crate) fn tool_context(
        &self,
        policy: Policy,
        stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> beast_tools::ToolContext {
        beast_tools::ToolContext {
            policy,
            session_id: "verify".into(),
            claims: std::collections::HashMap::new(),
            network_isolation: beast_tools::network_isolation_available(),
            filesystem_sandbox: self.sandbox_enabled(),
            sandbox: self.sandbox_settings(),
            shell_limits: self.shell_limits(),
            stop,
        }
    }

    /// [`Self::command_runner`] whose command is killed, and the call ends with
    /// `Err("interrupted")`, when `stop` is set while it runs.
    pub fn stoppable_command_runner(
        &self,
        policy: Policy,
        stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> impl Fn(&str, Option<std::time::Duration>) -> std::result::Result<Option<i32>, String>
    {
        const NO_LIMIT: std::time::Duration = std::time::Duration::from_secs(3600);
        let context = self.tool_context(policy, stop);
        move |command, limit| {
            let limit = limit.unwrap_or(NO_LIMIT);
            let started = std::time::Instant::now();
            let output =
                beast_tools::run_guarded_shell(&context, command, limit, context.stop.as_deref())?;
            // The guarded shell reports a command it killed at the limit as exit 124.
            Ok(match output.exit_code {
                Some(124) if started.elapsed() >= limit => None,
                code => Some(code.unwrap_or(1)),
            })
        }
    }

    /// Why a run may not use the mock provider, when `allow_mock` is off and the
    /// run would: the configured provider is `mock`, or a script was given.
    #[must_use]
    pub fn mock_refusal(&self, scripted: bool) -> Option<String> {
        if self.allow_mock || !(scripted || self.provider == "mock") {
            return None;
        }
        Some(
            "the mock provider is turned off (`allow_mock = false` in .beast/config.toml); set a real provider and model, and run without a script"
                .into(),
        )
    }

    pub fn load(workspace: &Path) -> Result<Self> {
        let path = workspace.join(".beast/config.toml");
        let text = fs::read_to_string(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                BeastError::Invalid(format!(
                    "{} does not exist; run `beast init` in the workspace first",
                    path.display()
                ))
            } else {
                BeastError::from(error)
            }
        })?;
        toml::from_str(&text).map_err(|error| BeastError::Invalid(error.to_string()))
    }

    pub fn save(&self, workspace: &Path) -> Result<()> {
        fs::create_dir_all(workspace.join(".beast"))?;
        let text =
            toml::to_string_pretty(self).map_err(|error| BeastError::Invalid(error.to_string()))?;
        fs::write(workspace.join(".beast/config.toml"), text)?;
        Ok(())
    }
}

pub struct App {
    pub store: Store,
    pub config: BeastConfig,
}

impl App {
    /// Create `.beast/` with a default configuration and open the database.
    ///
    /// A workspace that already has a configuration keeps it: a second
    /// `init` changes no setting. No contract and no architecture rule is
    /// written, because a default one would say nothing true about the
    /// project.
    pub fn init(workspace: &Path) -> Result<Self> {
        fs::create_dir_all(workspace.join(".beast"))?;
        let config = if workspace.join(".beast/config.toml").is_file() {
            BeastConfig::load(workspace)?
        } else {
            let config = BeastConfig::for_workspace(workspace);
            config.save(workspace)?;
            config
        };
        let store = Store::open(&db_path(workspace))?;
        Ok(Self { store, config })
    }

    pub fn open(workspace: &Path) -> Result<Self> {
        let config = BeastConfig::load(workspace)?;
        let store = Store::open(&db_path(workspace))?;
        Ok(Self { store, config })
    }

    pub async fn run(&self, request: RunRequest) -> Result<RunReport> {
        execute(&self.store, &self.config, request).await
    }

    /// Continue a stored session. See [`engine::resume`] for what is and is not restored.
    pub async fn resume(&self, session_id: &str, request: RunRequest) -> Result<RunReport> {
        engine::resume(&self.store, &self.config, session_id, request).await
    }

    /// Write `.beast/contracts/<kind>.toml` from a built-in example.
    ///
    /// `kind` is `library` or `service`. An existing file is not overwritten.
    pub fn write_contract_template(workspace: &Path, kind: &str) -> Result<PathBuf> {
        let text = match kind {
            "library" => beast_verify::library_contract_example(),
            "service" => beast_verify::service_contract_example(),
            other => {
                return Err(BeastError::Invalid(format!(
                    "unknown contract template {other}; use library or service"
                )))
            }
        };
        let path = workspace.join(".beast/contracts").join(format!("{kind}.toml"));
        if path.exists() {
            return Err(BeastError::Conflict(format!("{} already exists", path.display())));
        }
        fs::create_dir_all(workspace.join(".beast/contracts"))?;
        fs::write(&path, text.trim_start())?;
        Ok(path)
    }

    pub async fn run_isolated(workspace: &Path, request: RunRequest) -> Result<RunReport> {
        let config = BeastConfig::for_workspace(workspace);
        let store = Store::open(&db_path(workspace))?;
        execute(&store, &config, request).await
    }

    pub fn switch_model(&self, session_id: &str, model: &str) -> Result<()> {
        let session = self.store.session(session_id)?;
        self.store.update_session(session_id, &session.status, model, &session.provider)
    }

    pub fn checkpoint(
        &self,
        session_id: &str,
        workspace: &Path,
        relative_paths: &[String],
    ) -> Result<String> {
        let mut files = Vec::new();
        for relative in relative_paths {
            let path = resolve_in_workspace(workspace, Path::new(relative))?;
            let bytes = fs::read(&path)?;
            files.push((relative.clone(), bytes));
        }
        let id = self.store.save_checkpoint(session_id, &files)?;
        self.store.append_event(
            session_id,
            "checkpoint",
            serde_json::json!({"id": id, "files": relative_paths}),
        )?;
        Ok(id)
    }

    pub fn restore(
        &self,
        session_id: &str,
        checkpoint_id: &str,
        workspace: &Path,
    ) -> Result<Vec<String>> {
        let restored = self.store.restore_checkpoint(checkpoint_id, workspace)?;
        self.store.append_event(
            session_id,
            "rewind",
            serde_json::json!({"checkpoint": checkpoint_id, "files": restored}),
        )?;
        Ok(restored)
    }

    pub fn replay(&self, session_id: &str) -> Result<String> {
        self.store.verify_chain(session_id)?;
        let events = self.store.events(session_id)?;
        let mut lines = Vec::new();
        for event in events {
            lines.push(format!(
                "{} {} {}",
                event.id,
                event.kind,
                redact(&event.payload.to_string())
            ));
        }
        Ok(lines.join("\n"))
    }

    pub fn fork(&self, session_id: &str) -> Result<String> {
        self.store.fork_session(session_id)
    }

    pub fn export_session(&self, session_id: &str) -> Result<serde_json::Value> {
        let session = self.store.session(session_id)?;
        let events = self.store.events(session_id)?;
        let memories = self.store.memories(session_id, true)?;
        Ok(serde_json::json!({
            "session": session,
            "events": events,
            "memories": memories,
        }))
    }

    pub fn supervise_worker(&self, session_id: &str, command: &str) -> Result<WorkerReport> {
        let job_id = self.store.lease_job(session_id, command)?;
        let status = Command::new("sh").arg("-c").arg(command).status();
        let (state, detail) = match status {
            Ok(status) if status.success() => ("succeeded".to_string(), "exit 0".to_string()),
            Ok(status) => ("failed".to_string(), format!("exit {}", status.code().unwrap_or(-1))),
            Err(error) => ("failed".to_string(), error.to_string()),
        };
        self.store.finish_job(&job_id, &state, &detail)?;
        self.store.append_event(
            session_id,
            "worker_result",
            serde_json::json!({"job_id": job_id, "state": state, "detail": detail}),
        )?;
        self.store.verify_chain(session_id)?;
        let session = self.store.session(session_id)?;
        Ok(WorkerReport { job_id, state, session_status: session.status })
    }

    pub fn load_plugin(&self, manifest: &PluginManifest) -> Result<PluginGrant> {
        if manifest.requested.iter().any(|capability| {
            matches!(capability, Capability::WritePolicy | Capability::WriteEvalCriteria)
        }) {
            return Err(BeastError::Protected(format!(
                "plugin {} requested a protected capability",
                manifest.name
            )));
        }
        let workspace = PathBuf::from(&self.config.workspace);
        let policy = self.config.policy_for(&workspace);
        let effective = manifest
            .requested
            .iter()
            .filter(|capability| policy.allows(capability))
            .cloned()
            .collect();
        Ok(PluginGrant { name: manifest.name.clone(), effective })
    }

    pub fn relevant_lessons(&self, text: &str) -> Result<Vec<Lesson>> {
        self.store.relevant_lessons(text)
    }

    pub fn record_lesson(&self, lesson: &Lesson) -> Result<()> {
        self.store.put_lesson(lesson)
    }

    /// Record a lesson under a one-word signature. A task that contains that
    /// word gets `invariant` in its compiled context.
    pub fn add_lesson(
        &self,
        signature: &str,
        invariant: &str,
        root_cause: &str,
        test_name: Option<String>,
    ) -> Result<Lesson> {
        if signature.split_whitespace().count() != 1 {
            return Err(BeastError::Invalid("signature must be one word".into()));
        }
        let lesson = Lesson {
            id: Uuid::new_v4().to_string(),
            root_cause: beast_kernel::redact(root_cause),
            invariant_text: beast_kernel::redact(invariant),
            signature: signature.to_string(),
            test_name,
        };
        self.record_lesson(&lesson)?;
        Ok(lesson)
    }

    /// Give a stored lesson its invariant. A run records a candidate with none,
    /// and a person writes it here: only text a person supplied reaches a
    /// prompt, so a run cannot put its own conclusion into one.
    ///
    /// # Errors
    /// When the invariant is empty or no lesson has that id.
    pub fn promote_lesson(&self, id: &str, invariant: &str) -> Result<Lesson> {
        if invariant.trim().is_empty() {
            return Err(BeastError::Invalid("an invariant cannot be empty".into()));
        }
        if !self.store.set_lesson_invariant(id, &beast_kernel::redact(invariant))? {
            return Err(BeastError::NotFound(format!("lesson {id}")));
        }
        self.store
            .lessons()?
            .into_iter()
            .find(|lesson| lesson.id == id)
            .ok_or_else(|| BeastError::NotFound(format!("lesson {id}")))
    }

    /// Copy lessons from another workspace's database file.
    pub fn import_lessons(&self, database: &Path) -> Result<usize> {
        if !database.is_file() {
            return Err(BeastError::NotFound(database.display().to_string()));
        }
        self.store.import_lessons(&Store::open(database)?)
    }
}

#[derive(Clone, Debug)]
pub struct WorkerReport {
    pub job_id: String,
    pub state: String,
    pub session_status: String,
}

#[derive(Clone, Debug, serde::Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub tools: Vec<String>,
    pub requested: Vec<Capability>,
}

#[derive(Clone, Debug)]
pub struct PluginGrant {
    pub name: String,
    pub effective: Vec<Capability>,
}

pub fn authorize_mcp_tool(policy: &Policy, tool: &str) -> Decision {
    let capability = if tool.contains("policy") || tool.contains("eval") {
        Capability::WritePolicy
    } else if tool.contains("secret") {
        Capability::ReadSecret
    } else {
        Capability::Network
    };
    authorize(policy, &AuthRequest { capability, path: None, detail: format!("mcp:{tool}") })
}

/// Resolve `relative` inside the workspace and apply the self-improvement block
/// rules to both the name given and the file it leads to. Returns the resolved
/// path and that path relative to the workspace.
fn guarded_target(workspace: &Path, relative: &str) -> Result<(PathBuf, String)> {
    if let Some(reason) = self_improvement_block_reason(relative) {
        return Err(BeastError::Protected(reason.to_string()));
    }
    let path = resolve_in_workspace(workspace, Path::new(relative))?;
    // The same rules on the file the path leads to. A link named `alias`
    // that points at `security/` is caught here and not by the name.
    let root = workspace.canonicalize()?;
    let real = path.strip_prefix(&root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
    if let Some(reason) = self_improvement_block_reason(&real) {
        return Err(BeastError::Protected(reason.to_string()));
    }
    Ok((path, real))
}

/// The only harness file a self-improvement may write, and only through
/// [`apply_config_improvement`].
pub const IMPROVABLE_CONFIG: &str = ".beast/config.toml";

/// Write `bytes` to the workspace's `.beast/config.toml` and to no other file.
///
/// `apply_improvement` refuses all of `.beast/`; this is the one exception, for
/// the parameter sweep (`beast improve sweep --apply`). It runs the same block
/// rules on the name and on the file the name leads to, and then requires that
/// file to be the config itself, so a link that leads elsewhere is refused. The
/// file must already exist: a sweep improves a configuration, it does not
/// create one.
pub fn apply_config_improvement(workspace: &Path, bytes: &[u8]) -> Result<()> {
    let (path, real) = guarded_target(workspace, IMPROVABLE_CONFIG)?;
    if real != IMPROVABLE_CONFIG {
        return Err(BeastError::Protected(format!(
            "{IMPROVABLE_CONFIG} leads to {real}; only the config file itself may be written"
        )));
    }
    if !path.is_file() {
        return Err(BeastError::Invalid(format!(
            "{IMPROVABLE_CONFIG} does not exist; run `beast init` in the workspace first"
        )));
    }
    write_replacing(&path, bytes)?;
    Ok(())
}

/// Replace `path` with `bytes` so a reader sees the old file or the new one,
/// never a half-written one: the bytes go to `<path>.tmp` beside it, are
/// synced, take the old file's permissions, and are renamed over it. A stale
/// temporary file from a crashed write is removed first, and the temporary
/// file is removed again if any step fails.
fn write_replacing(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    let temporary = PathBuf::from(name);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        // The old file's mode first, so the new bytes are never readable under
        // the default mode when the old file was private.
        file.set_permissions(fs::metadata(path)?.permissions())?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        // Make the rename itself durable.
        // The rename has happened by now, so a failure to sync the directory is
        // not reported as a failed write.
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            if let Ok(directory) = fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    Ok(())
}

pub fn apply_improvement(workspace: &Path, relative: &str, bytes: &[u8]) -> Result<()> {
    let (path, real) = guarded_target(workspace, relative)?;
    if beast_tools::harness_state_path(&real) || beast_tools::repository_state_path(&real) {
        return Err(BeastError::Protected(
            ".beast/ and .git/ are protected from self-improvement".into(),
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct CapabilityReport {
    pub name: String,
    pub available: bool,
    pub detail: String,
}

#[must_use]
/// Whether this workspace lets runs use the scripted mock provider.
fn mock_provider_report(workspace: &Path) -> CapabilityReport {
    let allowed = BeastConfig::load(workspace).map_or(true, |config| config.allow_mock);
    report(
        "mock_provider",
        allowed,
        if allowed {
            "the scripted mock provider is allowed (the default); set `allow_mock = false` in .beast/config.toml to refuse it for runs, scripted runs and routing, so only a real provider can answer"
        } else {
            "the scripted mock provider is turned off: a run with provider `mock` or a script is refused, and the router never picks a mock card"
        },
    )
}

pub fn doctor(workspace: &Path) -> Vec<CapabilityReport> {
    let mut reports = vec![
        report("sqlite", true, "embedded rusqlite, no external database"),
        mock_provider_report(workspace),
        report("openai_chat_protocol", true, "streaming chat completions adapter"),
        report("anthropic_messages_protocol", true, "streaming messages adapter"),
        report(
            "os_network_isolation",
            beast_tools::network_isolation_available(),
            beast_tools::NETWORK_ISOLATION,
        ),
        report("git", command_ok("git", &["--version"]), "git executable"),
        report("rustc", command_ok("rustc", &["--version"]), "rustc executable"),
    ];
    for preset in provider_presets() {
        if !preset.implemented {
            let detail = match preset.name {
                "gemini" | "bedrock" | "huggingface" => {
                    "fixture parser only; the live API is not enabled"
                }
                _ => "no native adapter; not silently treated as available",
            };
            reports.push(report(preset.name, false, detail));
        }
    }
    let sandbox = beast_tools::probe_filesystem_sandbox("bwrap");
    reports.push(report("filesystem_sandbox", sandbox.available, &sandbox.detail));
    reports.push(report(
        "shell_in_filesystem_sandbox",
        sandbox.available && BeastConfig::load(workspace).is_ok_and(|config| config.filesystem_sandbox),
        "off unless filesystem_sandbox = true in .beast/config.toml. When on, a shell call is refused if bwrap cannot start",
    ));
    reports.push(report(
        "architecture_genome",
        true,
        "beast genome snapshot records a deterministic baseline of the workspace's dependency graphs in .beast/genome.json, and beast genome drift reports what changed since (exit 1 on any drift). Cargo: crates, normal/dev/build edges, each crate's declared features and each edge's optional flag and enabled features, with added edges checked against declared boundary rules; [workspace] members accept glob syntax (**, prefix-*, *-suffix, ?, [..]) and exclude is a literal path as Cargo reads it. npm: a root package.json with workspaces (array or {packages}) is snapshotted with package edges in dependencies, dev, peer and optional kept apart; mixed repos record both. Manifests only: no lock files or resolved versions, Cargo features switched on through other features (`dep/feat`, `dep?/feat`) are followed; npm workspace negation follows npm's own order and `pnpm-workspace.yaml` is read (hand-parsed: anchors and multi-line flow lists are errors), implicit Cargo members (the root package and path dependencies inside the workspace directory) are added as Cargo does, other ecosystems are not read, boundary rules apply to Cargo edges only, and there is no symbol-level graph. A baseline written by an older build reads as features and npm not recorded: only crate and edge drift is reported until it is replaced with --overwrite. A manual command, not a gate. A shell command cannot rewrite the baseline (the write guard watches it)",
    ));
    reports.push(report(
        "symbol_search",
        true,
        "beast code-search and the code_index search query rank indexed definitions against a task description by lexical BM25-style word match over symbol name, file path and the comment above the definition, with a light stemmer, a call-site (by name) nudge, an uncommitted-file nudge, and printed score parts. It is not semantic: no embeddings or synonyms. Test code is demoted to 0.3 of its word-match score unless the task mentions tests. Ranking quality is measured only as a smoke test: 27 task descriptions labelled by hand against this repository's own source gave hit@1 .222, hit@3 .481, hit@10 .704 and MRR .378 (before the tuning: .148, .370, .593, .279). The gain is clear on the 18 queries it was tuned on and weak on the 9 held-out ones (MRR .185 to .197), 8 of the 27 tasks find nothing in the first ten, and it is one repo and one labeller, not a benchmark. Parent and signature are not scored (the index keeps neither). It runs only on request; nothing ranks or prefetches symbols into a run's context automatically",
    ));
    reports.push(report(
        "import_bindings",
        true,
        "Python from-imports of modules and import-as, and TS/JS default, namespace and require bindings of relative paths, are resolved to the indexed file they name, so callers, graph --impact and tests-for follow them (a test is selected for a change to that file only, not another file defining the same name). A name that does not resolve to exactly one indexed file stays a method call. Not handled: shadowing, re-export chains through __init__.py or index.ts, module.exports =, TS path aliases, and calls more than one segment below the bound name",
    ));
    reports.push(report(
        "code_index_reexports",
        true,
        "Re-exports are followed from the file an import names to the file that defines the name: Python `from .mod import f [as g]` and `from .mod import *` (honouring `__all__`), TS/JS `export { f [as g] } from`, `export { default as X } from` and `export * from`, and Rust `pub use path::Item [as Alias];`, `pub use path::*;`, `use a::b as c;` and `mod x;` with `#[path]`, at most four hops, loop-safe, for the name actually imported. `impact` follows a named import through the chain for that name only and uses a resolved Rust `use` instead of the stem match. Go imports resolve through `go.mod`'s module line to the package directory's non-test files for callers, impact and tests-for (`replace` and `go.work` `use` are read; a file whose `//go:build` or `// +build` is certainly off is left out; `vendor/modules.txt` is read; file-name suffixes and `-tags` are not), and Rust `#[cfg(feature = \"x\")]` on `use` and `mod x;` is skipped only when the feature is off in the crate's default features and no other crate of the repository turns it on, read as if all were built together (a dependent's `default-features = false` is honoured for crates that are not workspace members; command-line features are not seen; a `#[cfg]` on an enclosing inline `mod` gates what is inside; other `#[cfg]` is read as active and noted). Not followed: macro-generated re-exports, glob conflicts, type-level paths, assignment re-exports, `export * as`, `module.exports =`, path aliases, Cargo `package =` renames. An unresolved or ambiguous name stays a name-based match; `graph --impact` judges an import the syntax tree read by its resolved edge only (one that resolves nowhere is external and reaches nothing); a Rust path starting with a library crate's name resolves by `Cargo.toml`; a text match stays only for unread import lines and Go without a `go.mod`",
    ));
    reports.push(report(
        "git_bisect",
        true,
        "beast bisect --good REV --bad REV --test-command CMD searches the first-parent commits of good..bad with a command you supply, in a scratch worktree under .beast/worktrees that is removed afterwards; your checkout, index, HEAD and branches are not touched. The command runs through the shell tool's guarded path (Exec check, network isolation, configured limits, sandbox if enabled); exit 0 passes, 125 skips, anything else fails, and a run killed at --timeout-secs counts as a failure. It is git-history bisection, not checkpoint or session time travel. It assumes the test passes up to one commit and fails from then on, searches first-parent history (`--descend-merges` bisects a merge's second parent to name the real culprit: one level, second parent only), does not update submodules, does not reuse build caches between commits, and was only run on Linux; `--record-session S` stores its result as an experiment event, a stop request kills a command running under bubblewrap, and a SIGKILLed run leaves its worktree",
    ));
    reports.push(report(
        "compete_early_stop_and_flakiness",
        true,
        "beast compete --stop-at-first-verified cancels the test commands of candidates still running (SIGKILL to the process group) once one verifies and skips candidates not yet started, reporting both as cancelled or skipped, not failed; the winner is the first verified candidate in input order among those that finished, which with --jobs can differ from the wall-clock order. --repeat K runs each verified candidate K times in the same worktree and marks it flaky if the runs disagree; a flaky candidate ranks below verified ones and is never the winner. Each candidate's test wall time is measured and used only as a tiebreak after verified status and change size. Limits: test commands run directly on the host (no container or VM; `--sandbox` runs each under bubblewrap with the network cut, a per-candidate `--timeout-secs` and its own `CARGO_TARGET_DIR`, tested with bubblewrap 0.9.0 only, mounting the host's cargo, rustc, rustup and node read-only so `cargo test --offline` runs there; crates with registry dependencies and `npm test` were not run; `--worker` carries `--timeout-secs` and `--sandbox` to the worker, which enforces them and may add its own); a descendant that left the process group survives a cancel; each repeat has its own worktree and build directory; durations are noisy under --jobs; maintainability, performance and security are not scored; nothing is applied to the workspace",
    ));
    reports.push(report(
        "task_graph",
        true,
        "beast tasks run FILE runs a TOML or JSON task graph through the sub-agent machinery (worktrees, role policy, budget split, depth one) when `[policy] allow` has `spawn_agent` and `budget.max_delegations` covers the tasks. Cycles, unknown dependencies, oversized queues (at most 64) and capability keys are refused at submit; repeated work is joined after normalising case, spacing and file order. A task starts as soon as the tasks it waits for are settled, highest priority first among ready tasks within `max_parallel`; the graph, joined duplicates and duplicates of earlier sessions' graphs are stored as a `task_graph` event before the run. A task is verified only when its own `[task.contract]` check passes, otherwise it is unverified and its dependents are cancelled with a stated reason. Limits: scripted sub-agents only, nothing is preempted, the parent turn is generated from the file rather than by a model, a graph-wide `[contract]` and a per-task `contract_file` exist, an earlier verified identical task whose contract still passes is reused (the re-check runs on the parent workspace, not the original task's tree), and changes land in end order so breach attribution is coarser than for waves",
    ));
    reports.push(report(
        "distributed_workers",
        true,
        "Workers can run over TCP: `beast workers serve` listens (127.0.0.1 unless `--allow-non-loopback`), a coordinator registers and lists workers with heartbeat expiry, and `submit` sends a task and a workspace snapshot. Blobs are SHA-256 verified and size-capped, and unpacking refuses unsafe paths. A job runs under the worker's own policy: the coordinator cannot set the provider, model, budget or policy, and a contract command runs only if the worker was started with `--allow-command` for it. There is NO TLS: the shared secret authenticates peers and each frame has a MAC, but nothing is encrypted, so use loopback or a trusted network. `beast workers apply <job>` applies a verified job's returned diff under the coordinator's own policy, claims and protected-path checks (all files or none; pre-write hooks are not run), `jobs` and `cancel <job>` list and stop remote jobs (the worker kills the command's process group; a descendant that left it survives), and `beast compete --worker NAME` runs each candidate's test command on a registered worker and uses only its verdict. Tested over loopback on one machine only; use an SSH or WireGuard tunnel across a network, which was not tried. `submit --sandbox` asks the worker to sandbox the job (it can only add confinement; contract commands tested under bubblewrap). A worker reports `timed_out` when it killed a contract command at its max_seconds; only that case is reported. `cancel` stops a running contract command, measured test command or shell tool call by killing its process group; a command that detaches with `setsid` is not stopped. No queue, retry or reassignment; a worker is pinged for its heartbeat, it does not push one",
    ));
    reports.push(report(
        "provider_capabilities",
        true,
        "Model cards declare vision and structured-output support (undeclared is not assumed) plus tools, streaming and context window. A request is checked against the card before it is sent: it falls back with a note or fails with a clear error. `beast ask` carries workspace images and a JSON schema (validated and repaired once through the same adapter), and a native Gemini generateContent adapter is chosen by a card's adapter kind. Limits: none of this has run against a real endpoint (there is no API key here); reply shapes come from provider docs and local mock servers; Gemini responseJsonSchema is unconfirmed by a REST example; `beast run --image/--schema` carries images (only to a card that declares vision, otherwise a clear refusal and a failover to one that does) and a schema (native where the card and adapter allow it with tools, otherwise system text with a recorded note, one repair, then the run fails), but resume and sub-agents do not re-attach them and a contract cannot require a schema; a failover rebuilds the provider from the new card's adapter but keeps the first card's provider name, base URL and key; the seeded cards declare no vision or structured output (no citable source); provider id gemini stays the Gemini CLI, so use another id with adapter = gemini_generate_content",
    ));
    reports.push(report(
        "pty_http_tools",
        true,
        "`pty` runs a program on a terminal under the shell tool's exec rules (workspace, no network, resource limits, protected files restored, scrubbed environment) and ends with the run or a stop. `http_request` does GET and HEAD of http and https URLs only when `network` is allowed and the exact host is listed in `[policy] network_hosts`; redirects are re-checked, no credential or environment is sent, and the body is capped and redacted. Limits: no browser, no database tool, no cookies or client certificate, no proxy; https was tested only against a local TLS server with generated certificates (unknown, expired and wrong-name certificates are refused with the certificate error; a call may add one root listed in `[policy] network_roots` as `extra_root`; revocation and public servers are untested); `pty` is Linux-tested only, its bubblewrap path on one host (bwrap 0.9.0), and a secret split across two reads can escape redaction",
    ));
    reports.push(report(
        "semantic_merge",
        true,
        "`beast merge` and the compete and sub-agent merge check do a line-level three-way merge with Tree-sitter definition extents: edits to different definitions merge, edits to the same one conflict. `beast merge --verify` runs your command (or the standing contracts' commands) on the merged tree through the guarded shell path and reports verified, failed or unchecked; only a verified tree is called clean or written. `[agents] block_on_merge_conflict` is off by default and, when on, blocks a found conflict in sub-agent batches and in `compete --combine`; the `compete` report calls a conflict between alternatives (only one can be applied) or parts of one change (cannot be combined) by whether `--combine` was given, which is the caller's word, not something the diffs show. Limits: without `--verify` the merged tree is not compiled or tested, a rename git detects is followed when the other side edited the file (not in compete or sub-agent diffs), two insertions at one point outside a shared definition are both kept in the order of their text and listed in the report (the order is a guess, not the author's intent), binary, symlink and submodule changes on both sides conflict, a line-fallback definition extent runs to the next definition (no CLI path reaches it), `--verify` runs command, `file_contains` and scoped `intent` requirements from a `--contract` file and from the standing contracts of the merged tree (a standing contract with `paths` runs only when the merge changes a file under them, and the report lists the ones set aside and the `contracts/protected` files the merge changes, since a side can loosen the gate it is checked against; an `intent` with no scope stays unchecked; merge intent has no task text, so it reports the definitions touched and cannot narrow to them), intent scope names the innermost definition containing each changed line from the code index and falls back to git's hunk-header context (which reads a method edit as its `impl` or class) when the file or language cannot be read, and an unchecked sub-agent change is noted, not blocked",
    ));
    reports.push(report(
        "signed_extensions",
        true,
        "Hook sets, `mcp.toml`, filter packs, plugin manifests and skills can carry a detached Ed25519 signature checked against `.beast/trust/`. With `[extensions] require_signature = true` the loaders refuse unsigned or untrusted manifests; the default is off. A signature proves which key vouched for the bytes, not that the manifest is safe, and the policy still decides what it may do. The signature is checked per skill file, so one bad skill is refused alone, and skills are loaded into a run as optional repository-trust context through the same check (a `skills_in_context` event names what was loaded and what was left out). Keys can be revoked (`.beast/trust/revoked.json`, `beast ext revoke`; a revoked key beats the trust list, and an unreadable revocation file refuses), even with `require_signature` off, and one manifest can be revoked by the digest of its signed bytes (`beast ext revoke-manifest`). `trust --expires` and `ext rotate` expire and rotate keys, and apply only with `require_signature` on; see `signature_dates_and_revocation_feed` for how expiry is dated. Key files need Unix; the WASM runtime is not built",
    ));
    reports.push(report(
        "live_session_watch",
        true,
        "`beast watch` follows a session by polling the event table from a read-only connection, so the run need not cooperate, and stops when the session reaches a final status. The Ratatui view ran on a real pseudo-terminal in one test (Linux, one size, the `q` key); resize, other keys, other terminals and macOS or Windows are untested. The meter reads the run's `run_budget` event, so sessions recorded before it show the config limits. A run killed before it writes a final status is followed until a timeout or `q`. The macOS app has no live view",
    ));
    reports.push(report(
        "linux_app",
        true,
        "crates/gui builds `beast-gui`, a native egui window for the local `beast` CLI (no web view), laid out like a chat app for code: a session sidebar grouped by day, a centred conversation with the task as a bubble and BEAST's reply as plain sentences with tool-call cards (shell, read, edit, test) and a folded details view, a rounded composer, and a git-backed Changes panel with a coloured diff. It shows human status sentences from the session events, has dark and light palettes with a WCAG AA contrast test, a Browse folder dialog (rfd xdg-portal, zenity fallback; run only through zenity), a remembered last workspace under XDG config, and an accesskit tree checked by tests. It finds `beast` through BEAST_BIN, its own directory, /usr/local/bin, then PATH, spawns it for subscriptions, connect and run, and reads sessions from .beast/beast.db read-only. It reads no tokens and uses no network, and runs read-only `git` in the workspace for the Changes panel on a background thread with a 20 second deadline, dropping answers that went stale and killing the call. Verified under Xvfb with software GL and screenshots only. Not verified: Wayland, a real window manager or desktop, a real HiDPI output, a screen reader, the portal path, other distros. No syntax colouring. It needs libxkbcommon-x11 on X11 and an OpenGL driver. The macOS app has no session or watch view, so the two are not equal",
    ));
    reports.push(report(
        "desktop_launch_and_install",
        true,
        "`beast app` starts the desktop app (`beast-gui`, found beside `beast` and then on PATH) on the workspace, with BEAST_BIN set so the window drives this same binary; with no DISPLAY or WAYLAND_DISPLAY it exits 1 and says so, and with no app installed it exits 1 and says how to build it. `scripts/install.sh [--from DIR] [--prefix DIR]` copies `beast` and `beast-gui` into PREFIX/bin (default ~/.local, no root) and writes a menu entry whose Exec is the installed path. Tested by running the real binaries: the missing display and missing app errors, a real window opened under Xvfb, and an install into a temp prefix. Limits: Linux only, no root install, no package manager package, `beast package` still archives only the `beast` binary, and the window was only opened under Xvfb",
    ));
    reports.push(report(
        "linux_app_tools",
        true,
        "The Linux window can run 20 beast commands from forms in its sidebar (code search, impact, tests-for, callers, genome, merge, conflicts, intent, review, compete, bisect, task graphs, workers, bench, debug script, debug, sbom, package, extensions, lessons) and any other subcommand, read from `beast --help`, from a free-text arguments line under More commands. Each page builds the exact argv, runs the real `beast` process with streamed output and a Stop button, and shows a summary card with the raw output folded; a `/` palette in the composer and Ctrl+Shift+P open any of them. Tested by 22 tests that run the real binary on temp git workspaces, argv and summary unit tests, and a test that every command in `beast --help` has a page or is listed under More. Limits: one tool at a time (a task and a tool run side by side, see `linux_app_job_slots_and_worker_forms`); summary sentences are written for known output shapes and fall back to a generic line; commands needing a model or key show the CLI's own refusal; workers cancel, apply and remove have no page; Browse, Wayland, the light theme and a screen reader were not checked; the Stop buttons of the task and of Connect are clicked in tests (egui pointer events in the unit tests, and one real X11 click on Stop task in the real window under Xvfb, driven by `xdotool`, which is skipped where Xvfb, `xdotool` or ImageMagick `import` is missing), while Stop on a tool and on a worker was tested through the model only",
    ));
    reports.push(report(
        "linux_app_job_slots_and_worker_forms",
        true,
        "The Linux app (`beast-gui`) runs a task, one tool, one `workers serve` and one `beast connect` at once, each in its own process slot with its own Stop and a Running chip, and the forms for `workers serve`, `register`, `submit` (with a sandbox tick box), `cancel`, `apply` and `remove` pass a masked shared secret to `beast` through the `BEAST_GUI_SHARED_SECRET` environment variable (the CLI's `--secret-env`), so it is not in the argument list, preview or result text, and any echo of it in output is cut. Tick boxes are square. The theme choice is saved, the workspace bar wraps and the light theme was screenshotted under Xvfb. Limits: the variable is readable by the same user through /proc/<pid>/environ and a transformed copy of the secret is not redacted; the subscriptions read has its own slot, so a workspace change does not stop a running task (which goes on in its old folder), and neither does a Connect, which runs beside the task and is stopped only by its own Stop connect (tested with a stand-in `beast`; a Connect against an installed, signed-in CLI was never run); one connect at a time, one worker per window, and Cancel a job needs the tool slot, so a Send started from the same window must be stopped first; the Changes panel's `git` calls share a 20 second deadline, are killed (with their process group) when the view changes under them, and a `git` that passes the deadline shows a note, tested with a real repository and a stand-in `git` that sleeps, but a huge repository was not tried and one refresh asked while another is running still waits for it (up to the deadline); Wayland, a real desktop and a screen reader were not run",
    ));
    reports.push(report(
        "guarded_measurements",
        true,
        "`beast mutate`, `beast test` and a run's test-command measurements run through the guarded shell (Exec check, network isolation, limits, sandbox); a refusal blocks them: `mutate` leaves the file untouched, and a run ends blocked and not verified. Limits: output past 1 MiB per stream is cut with a notice and is not parsed for failing test names (the exit code still fails the run), a measured command has a one-hour limit, and the sandbox and network-isolation paths of `mutate` and `run` were not exercised",
    ));
    let landlock = beast_tools::probe_landlock_sandbox();
    reports.push(report(
        "landlock_sandbox",
        landlock.available,
        &format!("Shell commands run under Landlock when bubblewrap cannot start or `sandbox = \"landlock\"`: `beast-landlock-exec` (next to `beast`) restricts writes to the workspace and a private tmp, then execs, under `unshare --net`. Reads stay open everywhere; `.beast/`, `.git/config`, `.git/hooks` and files held by other sessions are not made read-only (the guard undoes policy and criteria edits only); unix-socket connects are unrestricted; `pty` and `debug` still need bubblewrap. Tested on one kernel (6.18). Here: {}", landlock.detail),
    ));
    reports.push(report(
        "signature_dates_and_revocation_feed",
        true,
        "Extension signatures made by `beast ext sign` carry a signed UTC day and a key's expiry is judged on it; undated older signatures use the clock and a future date is refused. `beast ext revoke-import FILE` merges an offline feed of key ids and manifest digests into the revocation list, adding only and refusing a malformed file whole. `beast ext revoke-export FILE --key-file K` writes this workspace's list as a feed and signs it (`FILE.sig`, kind `revocations`, Ed25519, the same trust list as manifests); with `require_signature` on, `revoke-import` refuses an unsigned feed, a tampered one and one signed by an untrusted, expired, rotated-out or revoked key, and with it off an unsigned feed is still merged (it can only add revocations) but a bad signature or a revoked signer is refused. The signature proves which trusted key vouched for the bytes, not that the list is complete: a feed cannot un-revoke anything, there is no feed freshness or version check (an old signed feed can be replayed, which only re-adds revocations), and nothing fetches a feed. The date is the signer's own claim, so a stolen key must be revoked, and a clock a day behind refuses a fresh signature",
    ));
    reports.push(report(
        "index_build_vendor_edges",
        true,
        "Go `// +build` and `vendor/modules.txt` are read, and so is a `go 1.22` `go.work` with a `go work vendor` directory (its `## workspace` line decides; workspace modules resolve in place, other imports only to listed vendored packages). `[index] go_tags = [\"integration\"]` in `.beast/config.toml` is `go build -tags` for the index: a constraint that names a set tag is on, any other non-target tag is off; it reaches `callers`, `graph`, `tests-for`, `code-search` and the `code_index` tool, not the language-server answers, `compete` or `merge`. Target tags and `_GOOS`/`_GOARCH` suffixes are unknown so those files are kept; `-mod` flags are not read. A TS or JS dynamic `import(\"./x\")` with a string literal is a module edge (`const m = await import(...)` binds `m`, a destructured await names its members); a computed or template specifier, an assigned or returned promise that is later awaited elsewhere, and a `.then` callback's parameter are not followed to a definition. Cargo implicit members and a dependent's `default-features = false` are honoured, TS side-effect imports are module edges, and a nameless npm member takes its folder name. None was run on a large real repository",
    ));
    reports.push(report(
        "mutation_testing",
        true,
        "beast mutate swaps comparison, arithmetic, &&/|| (and/or) and true/false operators in one git-tracked, unmodified Rust/Python/TS/JS/Go file. It runs a test command per mutant and restores the file after each, backed up under .beast/mutate-backup. It is a report, not a gate. It does not detect equivalent mutants, does not separate non-compiling mutants from killed ones, does not mutate inside Rust macros or test code, runs mutants in place one at a time (no isolation, no parallelism), and covers one file per run",
    ));
    reports.push(report(
        "competing_patches",
        true,
        "beast compete --test-command CMD a.diff b.diff ... applies each diff in its own detached git worktree of HEAD, through the run's applier and policy (a protected path is refused), runs the command in each, and ranks them: verified (applies, exits 0, fails no test the base passed) first, by change size, then the rest. Each result lists the file:symbol places it touches (the innermost definition whose syntax node contains each changed line; the nearest one above for a definition the line parser found) and the report lists candidates that touch the same place. Nothing is applied to the workspace and the worktrees are removed. Candidates run one after another unless --jobs N tests up to N at once (each in its own worktree, but the test commands share the machine, so a fixed port, a shared database or a timing-sensitive test can fail only because of a neighbor); the ranking does not depend on finish order. Only tests and change size are scored, not maintainability, performance or security; nothing generates the candidates. The test command is run as written by whoever runs the command. Tested with sh scripts on a throwaway git repository",
    ));
    reports.push(report(
        "diff_conflict_check",
        true,
        "beast conflicts a.diff b.diff ... applies the diffs in the order given to one scratch copy of HEAD, through the run's applier and policy, and reports which diff does not apply after the earlier ones and which pairs touch the same file or symbol (the innermost definition containing each changed line in the base). It runs no test, applies nothing to the workspace, and exits 1 unless every diff applies and no two overlap. A clean result is a text check, not proof the combined code builds or passes. It merges nothing: it does not produce a combined diff, and nothing calls it on its own between sub-agents or parallel runs. The order given matters; a different order can apply differently. Tested on a throwaway git repository",
    ));
    reports.push(report(
        "behavioral_fingerprint",
        true,
        "beast fingerprint <spec.toml> runs a reference and a candidate command on the spec's cases and compares exit code, timeout, stdout and stderr after the spec's regex normalization rules; wall time is advisory only. --record stores the reference's observations in .beast/fingerprints/<name>.json and --against checks a candidate with no reference run. A case's expect_* fields are written requirements, reported as required; everything else found is behavior observed in that reference and says the two differ, not which is right. --suggest prints [[case]] fragments that pin the reference's output for divergent cases. Not captured: files, network, memory, thread ordering, timing distributions. The commands run as written, outside the agent's policy, by whoever runs the command; a too-wide normalize rule hides real differences. Tested with sh scripts only",
    ));
    reports.push(report(
        "stagnation_signals",
        true,
        "a run is told, and in some cases stopped, when it repeats itself. The same tool error three times in a row (standalone numbers ignored) adds a note and six times stops the run as blocked. A file whose content goes back to an earlier version twice adds a note and four times stops the run. Three shell results in a row that fail the same set of tests (read from libtest, pytest and go test output only) add one note and never stop the run. With model = \"auto\" and max_escalations > 0 a stopped run continues on a stronger model. Only the scripted provider has driven these; no real model's reaction to the notes is measured, and a test runner with another output format gives no test signal.",
    ));
    reports.push(report(
        "intent_tracking",
        true,
        "beast intent <session> lists the requirement versions a session holds (version 1 is the task, each follow-up adds the next, all mandatory) with the path-like words each names, the files the run changed, and the changed files that no instruction points at; this report is advisory and matches loosely. A contract may also carry `type = \"intent\"`, which rejects a run whose changed files (reported by its tools, plus the diff) are outside the path words of the task, the requirement's `scope`, or recorded mandatory follow-ups, and names the paths. `beast intent diff <session> [vA vB]` shows instructions, scope paths and acceptance criteria that changed between versions, from the record with no model. Scope is path words only: symbols and meaning are not seen, shell changes the tools did not report are missed, a task that names no path fails the requirement, and symbol-level scope is not read. `beast verify --session <id>` judges the requirement against a stored session's change (the workspace against the run's start revision, read now); a session that started in a dirty tree has no start revision and so no git diff",
    ));
    reports.push(report(
        "prompt_prefix_tracking",
        true,
        "each model_request event records how many of its messages repeat the start of the previous request of the same leg (shared_prefix_messages of previous_messages), and beast tokens lists the requests that changed an earlier message. It compares the messages this program sends as stored JSON; it does not know a provider's cache breakpoints, tokenization or time-to-live, and it measures nothing for the first request of a leg. Observed: the system message is compiled again every turn and gains a component whenever a memory is added, such as the file observation after a read, so that request shares no messages with the one before. Nothing yet keeps the prefix stable or marks a cache breakpoint; provider_reported.cached_tokens is the only evidence of a cache hit",
    ));
    reports.push(report(
        "regression_test_selection",
        true,
        "beast tests-for lists the tests a change can affect, from the symbol index: tests in a changed file, tests whose bare or path calls name a definition in a changed file, (inferred) tests that only make a method call with such a name, because the receiver's type is unknown, and (inferred) tests whose file imports a changed file. Rust #[test], Python test_*.py, Go *_test.go and JS/TS *.test.*/*.spec.* files are detected. Calls in standard Rust macros such as assert_eq! are read; calls in other macros, calls through helpers, dynamic dispatch and reflection are not. It reads no coverage data, runs nothing, and is not a substitute for the full suite",
    ));
    reports.push(report(
        "shell_resource_limits",
        BeastConfig::load(workspace).is_ok_and(|config| config.shell_limits().any()),
        "off unless shell_cpu_seconds, shell_memory_mb or shell_file_mb is above 0 in .beast/config.toml. Per process, not per process tree. Memory is address space (ulimit -v), not resident memory. Exit 152 (CPU) or 153 (file size) gets a note saying the limit most likely caused it, because a command can exit with those numbers itself; a failure that prints an out-of-memory phrase (Cannot allocate memory, MemoryError, std::bad_alloc and a few more) under shell_memory_mb gets a note that says the limit may have caused it, and nothing else about memory is reported. Tested on Linux with dash, with and without bwrap; not on macOS",
    ));
    reports.push(report(
        "contract_budget",
        true,
        "a contract may carry a [budget] table (max_input_tokens, max_output_tokens, max_requests, max_cost_micros, max_tool_calls, max_wall_ms, max_loop_turns, each at least 1). It can only tighten the run's budget: the effective value is the smaller of the two, standing contracts under contracts/protected count too, and the change is recorded as budget_tightened on contract_bound and session_resumed. A misspelled field is refused; a misspelled table name is still ignored",
    ));
    reports.push(report(
        "sbom",
        true,
        "beast sbom prints a CycloneDX 1.5 bill of materials from Cargo.lock: components, SHA-256 checksums the lockfile holds, package URLs, dependency edges. In a workspace with a beast-cli package it lists only what that binary links: cargo tree --locked --offline --package beast-cli for this build's target with default features, normal dependencies only (proc macros, build-only and dev-only packages and the Linux app's crates are left out); --all lists the whole lockfile, and a workspace without beast-cli gets the whole lockfile too. metadata.properties beast:scope says which. Edges come from the lockfile, so one between two listed packages may be a build-only edge. Licenses only with --licenses, which asks cargo metadata --locked --offline --filter-platform (the packages for this target must be in Cargo's cache, which a build leaves there; with --all every package must be, so run cargo fetch --locked first; a package with only a license-file gets none). Features other than the defaults and other targets are not covered. No suppliers, vulnerability data, or signature. Cargo workspaces only",
    ));
    reports.push(report(
        "package_verify",
        true,
        "beast package --verify DIR re-hashes every file in SHA256SUMS, then checks that the sums list one .tar.gz and sbom.cdx.json and that the archive is a gzip tar holding an executable beast, README.md and an sbom.cdx.json identical to the one beside it (tested with damaged, truncated, mismatched and missing parts; unpacking is capped at 2 GiB). It finds a damaged or inconsistent release. It cannot tell a release someone rebuilt with new sums from the original: nothing is signed, and release.yml has never run",
    ));
    reports.push(report(
        "workspace_hooks",
        true,
        "pre_tool and post_tool programs from .beast/hooks.toml, under the shell's network isolation and a 20 second limit. A hook sees the tool name, the path argument, and a redacted command, and never file contents. A shell call outside the filesystem sandbox can edit the hook file",
    ));
    reports.push(report(
        "model_overlay_in_run_loop",
        true,
        ".beast/models.toml sets the run loop's cost estimate, lowers the transcript budget to three quarters of the card's window, and lowers the reply cap to the card's max_output_tokens when it states one. With model = \"auto\" its cards are the candidates the router picks from. It does not select the provider, and nothing probes the numbers in it",
    ));
    reports.push(report(
        "measured_failure_sets",
        true,
        "beast run --test-command runs the tests before and after a run and verifies the contract with the two failure sets. A failure the baseline did not have is measured a second time, and one that does not repeat is named in a recheck event and still counts. Failing test names are read from cargo, pytest, and go output; any other failed command counts as one unnamed failure. The baseline is measured once",
    ));
    reports.push(report(
        "standing_contracts",
        true,
        "every *.toml file in contracts/protected/ is a contract each run and each beast verify in the workspace must satisfy, with or without a task contract. One with paths applies only when the diff touches a listed prefix and is reported not_applicable otherwise; without a diff it applies. A session keeps the standing contracts it started with. write_file and apply_patch refuse contracts/protected/ and eval/holdout/ without WriteEvalCriteria. A shell call outside the filesystem sandbox can still edit those files, and only a diff shows that it did",
    ));
    reports.push(report(
        "subscription_runs",
        true,
        "beast run --provider claude drives Claude Code as a model only: its built-in tools, MCP servers, slash commands, and the user's CLAUDE.md, hooks, plugins, and skills are off, and it asks for BEAST's tools in <tool_call> blocks that BEAST runs under its own policy, path jail, hooks, and budget. Claude ran real BEAST-driven tasks on 2026-12-07. Codex, Gemini, and Cursor still run their own agents with their own permissions, outside BEAST's path jail, and were run only as fakes. Runs are recorded under the name <id>-cli; the CLI's own token count and cost are shown live but not recorded",
    ));
    reports.push(report(
        "model_routing_in_run_loop",
        true,
        "model = \"auto\" (or --model auto) lets the router pick the model for a run from the registry cards of the configured provider, and a provider error moves the run to the next card in the route. It does not cross providers, a resumed session has no fallbacks, and with no recorded history the cheapest eligible card is chosen",
    ));
    reports.push(report(
        "code_index_tool",
        true,
        "the model can ask code_index for definitions, callers, and impact during a run. Each call reads every source file and parses only those whose text changed since the last call in this process. Callers lists bare calls, then path calls such as math::add() labelled (path math::add), then method calls labelled (method, receiver type unknown). Calls in standard Rust macros are recorded; calls in other macros are not",
    ));
    reports.push(report(
        "policy_from_config",
        true,
        "[policy] allow and deny in .beast/config.toml add to or remove from the default capabilities for a run. A name in both is denied",
    ));
    reports.push(report(
        "shell_cannot_keep_protected_changes",
        true,
        "a shell command that changes .beast/*.toml, .beast/filters, skills, plugins, or contracts, or top-level contracts/protected or eval/holdout, has the change undone and the call marked failed, unless the policy grants the matching write. Not covered: .git/, nested copies of those directories, files over 1 MiB or past 16 MiB in total, and a background process that writes after the command returns",
    ));
    reports.push(report(
        "lessons_on_failures",
        true,
        "when a tool result is an error and contains a stored lesson's whole signature, ignoring case, the lesson's invariant is added to that result, once per lesson per session, and a lesson_matched event is written. A signature under five characters never matches. Matching is substring only, a lesson is not checked for being right, and a lesson with an empty invariant attaches nothing. A run records a candidate (empty invariant) when the contract rejected it and a stronger model then fixed it; a person finds it with beast lessons list --candidates and promotes it with beast lessons promote",
    ));
    reports.push(report(
        "daily_cost_limit",
        true,
        "a run stops with budget_exhausted when the estimated cost of every session in this workspace's database over the last 24 hours passes budget.max_cost_micros_per_day, 25 dollars by default; zero sets no limit. The cost is the harness's estimate from the model card, not a bill. A run that is live in another process is counted only after it has written a reply, and other workspaces are not counted",
    ));
    reports.push(report(
        "diff_scans",
        true,
        "verify and beast review read the diff as text for weakened tests, edits to protected paths, todo!( and unimplemented!( added to source, and source that holds two values one test assertion also holds next to a comparison. The last one also lists a lookup table its test checks, so it is recorded and never rejects. Nothing is compiled, an assertion spread over several lines is not read, and outside git a run has no diff to scan",
    ));
    reports.push(report(
        "raw_output_retention",
        true,
        "a shell result a filter shortened by more than 200 bytes is stored in full, redacted, as a session event. The model reads it with the tool_output tool and a person with beast output. One session keeps at most raw_output_bytes of it, 2 MiB by default; past that a result says its full text was not kept. Nothing deletes what was stored, and output past the shell tool's capture limit (1 MiB per stream; a cut says how many bytes) was never kept",
    ));
    reports.push(report(
        "claim_before_write",
        true,
        "write_file and apply_patch claim the files they name before writing, one SQL statement per file, so two live runs cannot both write one. A shell call cannot be claimed ahead: in a git workspace the files it changed are claimed after it ran, and a conflict is recorded but the write already happened. Outside git, shell writes are not claimed. With filesystem_sandbox = true, files another session holds are mounted read-only for the shell call",
    ));
    reports.push(report(
        "spawn_agent_in_run_loop",
        true,
        "with [policy] allow = [\"spawn_agent\"] and budget.max_delegations above 0 (never on a lightweight task) the model is offered spawn_agent(role, task, id, after). It runs a child session in a detached git worktree of the workspace's HEAD (uncommitted edits are not visible to it), under the role's narrowed policy and the parent's remaining budget, with a child that cannot spawn. The parent's hooks, filter packs, and standing contracts apply to it. The worktree is always removed. An implementer or test_engineer change comes back as a diff applied to the parent under the parent's policy and claims, all files or none; a diff that renames, deletes, changes a mode, holds binary data, creates a file that already exists, or no longer matches is not applied and is returned as text, and a child that did not finish normally has nothing applied. Read-only roles never have anything applied. Files git ignores are not carried back, an executable bit is not kept, and a file is rewritten with a final newline. max_tokens of a role caps input and output tokens each. Several spawn_agent calls in one model turn run as a batch: their children run at the same time on one task, at most [agents] max_parallel (default 2; 0 or 1 means one at a time) at once, each with an equal share of what the parent has left (requests, tokens, cost, and tool calls less one per spawn call; the share is the same when they run one at a time). Wall time is not split: a child that waited for a place gets what is left of the parent's wall time when it starts, or does not start. A batch's diffs are applied in call order after every child of it has ended; a diff that no longer applies because an earlier child of the batch changed the same file is not applied and is returned as text, naming that agent. A call with the same role and task as an agent already recorded for the session or as an earlier call of its batch is refused and starts nothing. Task graph in one turn: a call may carry id (1 to 32 letters, digits, - or _, unique among the turn's spawn calls) and after (ids of other spawn calls of the same turn). Calls are levelled into waves: wave 0 waits for nothing, wave k waits only for earlier waves. Every row and agent_spawned event (with label and after) is made up front in call order, so the Nth spawn of the session still takes the Nth scripted run, and later waves stay queued; with more than one wave an agent_graph event lists the waves, and each wave that runs more than one child emits agent_batch with its wave number. Each wave runs as a batch (concurrent, bounded by max_parallel), its diffs are applied to the parent in call order, and only then does the next wave start. A dependent's worktree is made at HEAD, the diffs that were applied to the parent for the calls it waits for (directly or not) are applied to it in the order they were applied, and its own change is read against a git tree of that state (the tree is only an object in the repository's store: no commit, ref, or change to the parent's HEAD, index, or working tree; unreachable objects stay until git gc). Its task is followed by each direct dependency's id, role, end state, what became of its change, and its final message (redacted, cut to 2000 characters). A dependent whose dependency did not end done, or is a writing role whose change was not applied (a writer that changed nothing counts as satisfied), is not started: its row ends cancelled, naming the dependency and why, and so are its own dependents. A duplicate id, an unknown id, a call that names itself, every call on a cycle (the cycle is named), a call that waits for a refused call (including one a hook refused or the run stopped before), is an error result with no row and no worktree; the other calls of the turn still run. Such a refused call counts as a delegation, as a call with malformed arguments does (only a repeat does not), and a resume counts the same. The budget is split once, up front, across every call that can run, so a call that is later cancelled leaves its share unused rather than giving it to others; the parent's limits bound the whole tree. The Guard and the parent-files check wrap each wave, after its worktrees are set up and before its diffs are applied, and a breach fails that wave's children, applies nothing from it, and cancels every later wave, related or not. Stopping the parent stops running children and no later wave starts. Graph limits: ids and after name only calls of the same turn (no names across turns), there are no priorities and no preemption, running agents cannot message each other, a dependent sees only changes that were applied to the parent and its dependencies' final messages (not their unapplied diffs, not the parent's uncommitted edits, not files git ignores), one wave must finish completely before the next starts even if a call of it waits for only some of the previous wave, and a dependency's change that no longer applies to the dependent's copy fails the dependent. Other limits: a change one child makes outside its worktree cannot be attributed, so every child of that wave is recorded as failed and nothing from it is applied; the children run as futures of the parent's one task and share its store connection, so their run loops interleave at awaits (shell commands and git run on blocking threads) and are not CPU-parallel; spawn calls of a turn run together at the position of the first one, so a non-spawn tool placed between them runs after the batch though its result keeps its place; checks on the tool-call budget for the later calls of a batch use the counts from before the batch; each child reads the day's cost once when it starts, so children of a batch can together pass max_cost_micros_per_day by what its siblings spend. A shell command in a child is not confined to the worktree: a change it makes to the parent's policy or acceptance files is put back, and any other change to the parent's files fails the agent and is reported, not undone. A child under a subscription CLI provider runs that CLI's own agent. A run that crashes leaves its agent rows running until the next run marks them crashed and removes their worktrees. Git in the shared .git: a child's shell shares the parent's .git, so it can write core.fsmonitor, a filter driver, or a hook there. The config, hooks, and info/ of .git are copied before each wave and put back after it (a change fails the wave's children and applies nothing), and every git call the harness makes over the workspace turns off the fsmonitor and the hooks directory and empties the filter drivers the repository's own config names (git-lfs in global config still runs, and a diff passes --no-ext-diff --no-textconv). That does not stop a program the child runs from changing .git while the wave runs, only the harness from running what is left. With filesystem_sandbox = true a child's shell does not see the parent's checkout or .git at all (only its own worktree is writable, the worktree's git dir is not mounted, so git cannot run in it), which an acceptance test shows contains the same attempt. Other limits: a refused call still holds its id for the rest of the turn; the tool-call reserve of one per spawn call ignores refused calls, so the parent can overshoot max_tool_calls by at most the number of refused spawn calls; hooks that change files after a diff is applied can make a dependent's seed differ from the parent's tree; a dependency's file list in a dependent's task is cut to 20 names of 120 characters. Not exercised: a real model driving spawn_agent or its ids, a graph call refused by a pre-tool hook, a dependency diff that fails to apply to a dependent's copy, a read-only role as a dependent, two dependencies of one call that change the same file, an after that is not a list of strings, and the refusal of a call cut off by the run's end",
    ));
    reports.push(report(
        "debug_adapter",
        false,
        "beast dap answers DAP-style JSON-RPC lines and refuses every request that would debug (breakpoints, launch, attach, stepping, stack, evaluate) as unsupported, without spawning a process. It is the server side only: there is no listener and no perf adapter. The model-facing debug tool is listed separately as debug_tool",
    ));
    reports.push(report(
        "debug_tool",
        true,
        "The model can call debug (start, set_breakpoint, continue, step_over, step_into, step_out, stack, locals, evaluate, stop) to run an ELF program in the workspace under gdb -i dap and read real stack frames and variable values. It needs the exec capability and runs under shell's confinement: the bubblewrap sandbox when filesystem_sandbox = true (refused if bwrap cannot start), otherwise the network cut off and the debugger on the host. Only gdb 15.1 on Linux was tested. It supports conditional breakpoints and watch/rwatch/awatch watchpoints (hardware watchpoints worked here; the software fallback was not tried). `beast debug-script FILE` drives the same tool without a model, one call per line, under the same policy. There is no attach, remote debugging or perf, and no lldb-dap or debugpy adapter was written or run. start stops at the start of main. evaluate can call the program's functions, so it runs arbitrary code in the debuggee. The beast dap server still refuses every request",
    ));
    reports.push(report(
        "bench_suites",
        true,
        "beast bench run runs local TOML suites of tasks in fresh temporary workspaces through the normal run path and records verified-verdict pass/fail, turns, tool calls, estimated tokens and cost, and session ids as JSON; beast bench compare diffs two result files of the same suite, and --ablate changes allow-listed settings such as budget limits. Script-mode tasks are offline and deterministic. These are local suites, not SWE-bench or Terminal-Bench: no dataset is downloaded, no external score is produced, live-mode tasks (which spend money) need --live and have not been run against a real provider, and the shipped suites are small scripted tasks, so a pass is not a measure of any model",
    ));
    reports.push(report(
        "release_packaging",
        true,
        "beast package writes a reproducible Linux tar.gz with the binary, README, LICENSE files and a CycloneDX SBOM, plus SHA256SUMS; beast package --verify rechecks it. The archive bytes are reproducible for the same binary and flate2 version. Nothing is signed, so SHA256SUMS detects change, not origin. There is no installer and no Windows or macOS package; it was run on Linux x86_64 only. The SBOM covers Cargo only and has no vulnerability data or suppliers. The release workflow in .github/workflows has never run. The store refuses a database from a newer schema; no migration beyond layout 1 exists yet",
    ));
    reports.push(report(
        "self_improvement_sweep",
        true,
        "beast improve sweep tries values of a few settings that bench --ablate allows (budgets, max_escalations, token and output limits, model) on a train suite, checks the best on a different validate suite, and with --apply writes a strict-improvement winner to .beast/config.toml only, recording an event. It is exhaustive grid search over at most 16 combinations. It does not use a model to write changes and does not touch prompts, code, policy, security paths, suites, fixtures or scorers. The shipped suites are scripted, so a win is mostly about budgets and is narrow. No live suite has been run. `beast improve revert SESSION` restores the config from the text an applied sweep stored (it refuses if the config changed since or the sweep was already reverted; sweeps applied before it cannot be reverted)",
    ));
    reports.push(report(
        "escalate_on_rejection",
        BeastConfig::load(workspace).is_ok_and(|config| config.max_escalations > 0 && config.model == "auto"),
        "off unless max_escalations > 0 and model = \"auto\" in .beast/config.toml. A run the contract rejected, or one that was stopped for repeating itself (the same tool call, the same tool error, or a file edited back and forth), is then continued on the next stronger card of the provider (higher tier, then price), up to that many times, against the run's original budget. A named model is never replaced. beast resume escalates a rejected continuation the same way, when the configuration asks for it and the session was routed. A sub-agent gets the model its parent was routed to, so it escalates only when its role has model = \"auto\" under [agents.roles.<role>] and a standing contract can reject it; its legs count against its share of the parent budget. Only the scripted provider has driven it; card prices and limits are placeholders unless verified",
    ));
    reports.push(report(
        "compose_nested_calls",
        true,
        "the compose tool runs a list of tool calls in one call. Each nested call goes through the same policy as a direct one, and now through the run's hooks and tool-call budget too: a pre-tool hook sees the nested tool name, path, and command and a failing one refuses that call only, a post-tool hook runs after each nested call that ran, and each nested call counts against max_tool_calls (a call past the limit is refused; the compose call itself counts once). A compose inside a compose is refused before anything runs. Not covered: a nested write takes no file claim before it runs (the claim is taken after, the same window as a shell call), a nested shell call's output is not passed through filter packs, nested calls are not counted for stagnation, and the model is not stopped from naming a tool the profile did not offer (policy still decides). Exercised by acceptance tests with a failing hook, a post-hook log, the budget, and nested compose",
    ));
    reports.push(report(
        "hypothesis_ledger_in_run_loop",
        true,
        "the hypothesis tool records proposals, support, and rejection as events. A change to the one file a hypothesis cites rejects it. Nothing checks whether a hypothesis is true",
    ));

    reports.push(report(
        "landlock",
        false,
        "doctor does not restrict this process. beast-landlock-probe enforces a write ruleset in a child when the kernel allows it",
    ));
    reports.push(report(
        "perf",
        beast_tools::optional_tool_available("perf"),
        "perf --version; no profile was captured",
    ));
    reports.push(report(
        "rr",
        beast_tools::optional_tool_available("rr"),
        "rr --version; no recording was captured",
    ));
    for (name, detail) in [
        ("postgresql", "optional and not bundled"),
        ("ebpf", "no probe is wired"),
        ("wasmtime", "plugin sandbox is not bundled"),
        (
            "ssh_workers",
            "up to four SSH commands. A moved revision is not spawned. No fleet is bundled",
        ),
        (
            "language_server",
            "`beast lsp` speaks LSP over stdio (Content-Length framing) and answers documentSymbol, workspace/symbol, definition, references and hover from the code index, read-only and jailed to the workspace, with UTF-16 columns. Tested against the real binary with Rust, Python and TypeScript files; no editor was attached. References are call sites matched by name, not type-aware. Each request re-reads the workspace. Open buffers are not tracked, so answers follow the saved file. There are no diagnostics, completion, rename, or other requests (they return -32601)",
        ),
        ("tantivy", "full-text index is not bundled"),
        (
            "tree_sitter",
            "Rust, Python, TypeScript, TSX, and Go grammars in beast-index. Imports stay inferred",
        ),
        ("formal_verification", "certificates are empirical, not proofs"),
        ("browser_automation", "no browser driver is bundled"),
    ] {
        let available = matches!(name, "tree_sitter" | "language_server");
        reports.push(report(name, available, detail));
    }
    reports
}

fn report(name: &str, available: bool, detail: &str) -> CapabilityReport {
    CapabilityReport { name: name.into(), available, detail: detail.into() }
}

fn command_ok(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[derive(Clone, Debug, Serialize)]
pub struct BenchmarkReport {
    pub name: String,
    pub duration_us: u128,
    pub bytes_in: usize,
    pub bytes_out: usize,
    pub exit_code: i32,
    pub measured: bool,
}

#[must_use]
pub fn run_benchmark() -> BenchmarkReport {
    let fixture = "\
   Compiling beast v0.1.0
error[E0425]: cannot find value `missing`
warning: unused variable
error: could not compile
";
    let started = Instant::now();
    let mut filtered = apply("cargo test", fixture, 101, FilterMode::Compact, &[]);
    for _ in 0..200 {
        filtered = apply("cargo test", fixture, 101, FilterMode::Compact, &[]);
    }
    let duration_us = started.elapsed().as_micros();
    BenchmarkReport {
        name: "cargo-filter".into(),
        duration_us,
        bytes_in: fixture.len(),
        bytes_out: filtered.text.len(),
        exit_code: filtered.exit_code,
        measured: true,
    }
}

#[derive(Clone, Debug)]
pub struct Cockpit {
    pub session_id: String,
    pub status: String,
    pub objective: String,
    pub verdict: String,
    pub events: Vec<String>,
    pub usage_line: String,
    pub files: Vec<String>,
    pub unresolved: Vec<String>,
    pub agent: String,
}

impl App {
    pub fn cockpit(&self, session_id: &str) -> Result<Cockpit> {
        let session = self.store.session(session_id)?;
        let events = self.store.events(session_id)?;
        let objective = events
            .iter()
            .find(|event| event.kind == "user_instruction")
            .and_then(|event| event.payload.get("text"))
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let verdict = events
            .iter()
            .rev()
            .find(|event| event.kind == "verification")
            .and_then(|event| event.payload.get("verdict"))
            .and_then(|value| value.as_str())
            .unwrap_or("unverified")
            .to_string();
        let files = events
            .iter()
            .filter(|event| event.kind == "tool_result")
            .flat_map(|event| {
                event
                    .payload
                    .get("files")
                    .and_then(|value| value.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|value| value.as_str().map(str::to_string))
            })
            .collect();
        let unresolved =
            if verdict == "verified" { vec![] } else { vec![format!("verdict is {verdict}")] };
        Ok(Cockpit {
            session_id: session_id.to_string(),
            status: session.status,
            objective,
            verdict,
            events: events
                .iter()
                .map(|event| {
                    format!("{} {}", event.kind, event.hash.chars().take(8).collect::<String>())
                })
                .collect(),
            usage_line: format!("{} events", events.len()),
            files,
            unresolved,
            agent: "primary".into(),
        })
    }
}

fn architecture_rules(workspace: &Path) -> Result<Vec<Boundary>> {
    // A workspace with no rules file has no rules. Any other read error is
    // an error, so an unreadable file is not taken for an empty one.
    let files = [".beast/architecture.toml", "architecture.toml"];
    let Some(path) = files.iter().map(|name| workspace.join(name)).find(|path| path.exists())
    else {
        return Ok(Vec::new());
    };
    let text = fs::read_to_string(path)?;
    #[derive(Deserialize)]
    struct File {
        #[serde(default)]
        boundary: Vec<BoundaryToml>,
    }
    #[derive(Deserialize)]
    struct BoundaryToml {
        crate_name: String,
        forbidden_dependencies: Vec<String>,
    }
    let file: File =
        toml::from_str(&text).map_err(|error| BeastError::Invalid(error.to_string()))?;
    let rules: Vec<Boundary> = file
        .boundary
        .into_iter()
        .map(|rule| Boundary {
            crate_name: rule.crate_name,
            forbidden_dependencies: rule.forbidden_dependencies,
        })
        .collect::<Vec<_>>();
    Ok(rules)
}

pub fn check_architecture(workspace: &Path) -> Result<Vec<String>> {
    Ok(check_workspace_boundaries(workspace, &architecture_rules(workspace)?))
}

/// Crate names in the architecture file that no manifest declares. Such a rule
/// checks nothing, so `beast contracts` names it instead of passing silently.
pub fn unmatched_architecture_rules(workspace: &Path) -> Result<Vec<String>> {
    Ok(unmatched_boundaries(workspace, &architecture_rules(workspace)?))
}

pub fn index_workspace(workspace: &Path) -> Result<beast_index::CodeIndex> {
    beast_index::index_path_with(workspace, &index_options(workspace)?).map_err(BeastError::Invalid)
}

/// What `[index]` in `.beast/config.toml` sets. No config file is the default
/// (no tags); one that exists but cannot be read, or names a tag that is not a Go
/// build tag, is an error rather than a silent default.
pub(crate) fn index_options(workspace: &Path) -> Result<beast_index::IndexOptions> {
    if !workspace.join(".beast/config.toml").exists() {
        return Ok(beast_index::IndexOptions::default());
    }
    let config = BeastConfig::load(workspace)?;
    beast_index::IndexOptions::with_go_tags(config.index.go_tags.iter().map(String::as_str))
        .map_err(|error| BeastError::Invalid(format!("[index] go_tags: {error}")))
}

pub fn new_session_row(workspace: &Path, provider: &str, model: &str) -> SessionRow {
    let now = now_rfc3339();
    SessionRow {
        id: Uuid::new_v4().to_string(),
        created_at: now.clone(),
        updated_at: now,
        provider: provider.into(),
        model: model.into(),
        status: "running".into(),
        workspace: workspace.display().to_string(),
        parent_id: None,
    }
}

#[must_use]
pub fn status_name(status: &TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "pending",
        TaskStatus::Running => "running",
        TaskStatus::Blocked => "blocked",
        TaskStatus::Verified => "verified",
        TaskStatus::Rejected => "rejected",
        TaskStatus::Failed => "failed",
        TaskStatus::BudgetExhausted => "budget_exhausted",
        TaskStatus::Unverified => "unverified",
        TaskStatus::Interrupted => "interrupted",
    }
}

#[must_use]
pub fn verdict_is_success(verdict: &Verdict) -> bool {
    matches!(verdict, Verdict::Verified)
}

pub fn load_contract_file(path: &Path) -> Result<Contract> {
    let text = fs::read_to_string(path)?;
    beast_verify::load_contract(&text).map_err(BeastError::Invalid)
}

#[must_use]
pub fn fingerprint(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
mod acceptance;
#[cfg(test)]
mod provider_loop_tests;

#[cfg(test)]
mod agents_config_tests {
    use super::*;

    fn parse(extra: &str) -> std::result::Result<BeastConfig, toml::de::Error> {
        let base = BeastConfig::for_workspace(Path::new("/w"));
        let mut text = toml::to_string_pretty(&base).unwrap();
        // The serialized default carries its own [agents]; drop it so `extra` is the only one.
        if let Some(at) = text.find("[agents]") {
            text.truncate(at);
        }
        text.push_str(extra);
        toml::from_str(&text)
    }

    #[test]
    fn agents_table_parses_and_a_config_without_it_gets_defaults() {
        let config =
            parse("[agents.roles.reviewer]\nmodel = \"mock-premium\"\nmax_requests = 6\n").unwrap();
        let reviewer = &config.agents.roles[&AgentRole::Reviewer];
        assert_eq!(reviewer.model.as_deref(), Some("mock-premium"));
        assert_eq!((reviewer.max_requests, reviewer.max_tokens), (Some(6), None));

        let plain = parse("").unwrap();
        assert_eq!(plain.agents, AgentsConfig::default());
        assert!(plain.agents.roles.is_empty());
        assert_eq!(plain.agents.max_parallel, 2);
        assert_eq!(config.agents.max_parallel, 2, "a table without it keeps the default");
        assert_eq!(parse("[agents]\nmax_parallel = 4\n").unwrap().agents.max_parallel, 4);
        assert_eq!(parse("[agents]\nmax_parallel = 0\n").unwrap().agents.max_parallel, 0);
        assert!(parse("[agents]\nmax_parallel = -1\n").is_err());
        assert!(!plain.agents.block_on_merge_conflict, "report-only unless asked");
        assert!(
            parse("[agents]\nblock_on_merge_conflict = true\n")
                .unwrap()
                .agents
                .block_on_merge_conflict
        );

        assert!(parse("[agents.roles.boss]\nmodel = \"x\"\n").is_err());
        assert!(parse("[agents]\nbogus = 1\n").is_err());
        assert!(parse("[agents.roles.reviewer]\nbogus = 1\n").is_err());
    }
}
