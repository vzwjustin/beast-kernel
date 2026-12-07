//! Orchestration kernel.
//!
//! The runtime schedules one agent unless a profile and budget explicitly allow
//! delegation. Verification is a separate step from the model's last message.

mod ssh_worker;
pub use ssh_worker::{classify_ssh_result, plan_ssh_worker, run_ssh_worker, SshPlan};
mod dap;
pub use dap::handle_dap_request;
mod acp;
mod engine;
mod experiment;
mod mcp;
mod mcp_server;
mod report;
pub use experiment::{commit_experiment_result, run_checked_experiment};
mod lsp;
pub use lsp::handle_lsp_request;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use beast_filters::{apply, FilterMode};
use beast_index::{check_workspace_boundaries, index_path, Boundary};
use beast_kernel::{
    authorize, now_rfc3339, redact, resolve_in_workspace, self_improvement_block_reason,
    sha256_hex, AuthRequest, BeastError, Capability, Decision, ExecutionProfile, Policy, Result,
    TaskStatus, Verdict,
};
use beast_provider::provider_presets;
use beast_store::{db_path, Lesson, SessionRow, Store};
use beast_verify::Contract;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use beast_provider::{ModelCard, RouteDecision, ScriptStep};
pub use engine::{
    execute, explain_session, visible_tool_names, RunReport, RunRequest, StagnationDetector,
};
pub use mcp::{mcp_call_tool, McpCall};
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
        }
    }

    #[must_use]
    pub fn policy_for(&self, workspace: &Path) -> Policy {
        let mut policy = Policy::workspace_default(workspace.to_path_buf());
        policy.require_os_network_isolation = self.require_os_network_isolation;
        policy.fail_closed = self.fail_closed;
        policy
    }

    pub fn load(workspace: &Path) -> Result<Self> {
        let text = fs::read_to_string(workspace.join(".beast/config.toml"))?;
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
    pub fn init(workspace: &Path) -> Result<Self> {
        fs::create_dir_all(workspace.join(".beast/contracts"))?;
        let config = BeastConfig::for_workspace(workspace);
        config.save(workspace)?;
        fs::write(
            workspace.join(".beast/contracts/workspace.toml"),
            "id = \"workspace\"\nprotect_tests = true\n",
        )?;
        fs::write(
            workspace.join(".beast/architecture.toml"),
            "[[boundary]]\ncrate_name = \"beast-kernel\"\nforbidden_dependencies = [\"beast-cli\", \"beast-tui\", \"beast-runtime\"]\n",
        )?;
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
}

#[derive(Clone, Debug)]
pub struct WorkerReport {
    pub job_id: String,
    pub state: String,
    pub session_status: String,
}

#[derive(Clone, Debug)]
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

pub fn mcp_list_tools(program: &str, args: &[String]) -> Result<Vec<String>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin =
        child.stdin.take().ok_or_else(|| BeastError::Tool("mcp stdin missing".into()))?;
    let stdout =
        child.stdout.take().ok_or_else(|| BeastError::Tool("mcp stdout missing".into()))?;
    let mut reader = BufReader::new(stdout);
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#)?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#)?;
    line.clear();
    reader.read_line(&mut line)?;
    let value: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|error| BeastError::Tool(error.to_string()))?;
    let names = value
        .pointer("/result/tools")
        .and_then(|tools| tools.as_array())
        .map(|tools| {
            tools
                .iter()
                .filter_map(|tool| {
                    tool.get("name").and_then(|name| name.as_str()).map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let _ = child.wait();
    Ok(names)
}

pub fn apply_improvement(workspace: &Path, relative: &str, bytes: &[u8]) -> Result<()> {
    if let Some(reason) = self_improvement_block_reason(relative) {
        return Err(BeastError::Protected(reason.to_string()));
    }
    let path = resolve_in_workspace(workspace, Path::new(relative))?;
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
pub fn doctor(workspace: &Path) -> Vec<CapabilityReport> {
    let mut reports = vec![
        report("sqlite", true, "embedded rusqlite, no external database"),
        report("openai_chat_protocol", true, "streaming chat completions adapter"),
        report("anthropic_messages_protocol", true, "streaming messages adapter"),
        report(
            "os_network_isolation",
            beast_tools::network_isolation_available(),
            "unshare --net --map-root-user",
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
            "stdio documentSymbol subset. Hover, completion, and diagnostics are refused. No editor was attached",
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
    let _ = workspace;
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

pub fn check_architecture(workspace: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(workspace.join(".beast/architecture.toml"))
        .or_else(|_| fs::read_to_string(workspace.join("architecture.toml")))?;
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
    let rules = file
        .boundary
        .into_iter()
        .map(|rule| Boundary {
            crate_name: rule.crate_name,
            forbidden_dependencies: rule.forbidden_dependencies,
        })
        .collect::<Vec<_>>();
    Ok(check_workspace_boundaries(workspace, &rules))
}

pub fn index_workspace(workspace: &Path) -> Result<beast_index::CodeIndex> {
    index_path(workspace).map_err(BeastError::Invalid)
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
