//! BEAST command line.
//!
//! Commands here call the runtime. A command that is not implemented is not advertised.

mod mcp_serve;
mod mission;

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use beast_kernel::ExecutionProfile;
use beast_provider::{
    builtin_registry, probe_subscriptions, provider_presets, route, subscription_spec, RouteRequest,
};
use beast_runtime::{
    doctor, load_contract_file, run_benchmark, visible_tool_names, App, BeastConfig, RunRequest,
};
use beast_tui::cockpit_text;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};

#[derive(Parser)]
#[command(name = "beast", version, about = "Local engineering runtime for coding agents")]
struct Cli {
    /// Print machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Project directory. Defaults to the current directory.
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create .beast/ config, contract stub, and database.
    Init,
    /// Run one non-interactive task.
    Run {
        #[arg(long)]
        task: String,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long)]
        contract: Option<PathBuf>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Continue a stored session from its recorded events. This calls the model again.
    ///
    /// A verified session is refused. `session show` prints a session without running it.
    Resume {
        session: String,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long)]
        contract: Option<PathBuf>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        /// A new user message. It becomes a mandatory instruction and reopens a verified session.
        #[arg(long)]
        message: Option<String>,
    },
    /// Read one message per line from stdin and keep one session going.
    ///
    /// The first line starts a session, or continues `--session`. Each later
    /// line is a follow-up message. Stops at EOF.
    Chat {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        contract: Option<PathBuf>,
    },
    /// Show how a task would be run. No model is called and no session is created.
    Plan {
        #[arg(long)]
        task: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        contract: Option<PathBuf>,
    },
    /// List the tasks recorded in this workspace with their status.
    Tasks,
    /// List a session's memories with their class and verification state.
    Memory {
        session: String,
        /// Include invalidated memories.
        #[arg(long)]
        all: bool,
    },
    /// Show what the next request of a session would drop under the transcript budget.
    Compact { session: String },
    /// Show a session's token and cost figures, estimates apart from provider-reported numbers.
    Tokens { session: String },
    /// Show a session's certificate and re-check the event chain and the certificate hash.
    Inspect { session: String },
    /// Show two sessions side by side and name the fields that differ.
    Compare { left: String, right: String },
    /// List skills in .beast/skills and the capabilities the policy grants each one.
    Skills,
    /// List or show sessions.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// List models or ask the router for a decision.
    Model {
        #[command(subcommand)]
        action: ModelAction,
    },
    /// Show the single-agent fast path.
    Agents,
    /// Show visible tools for a profile.
    Tools {
        #[arg(long, default_value = "lightweight")]
        profile: String,
    },
    /// Print compiled context for a session.
    Context { session: String },
    /// Replay the event chain.
    Replay { session: String },
    /// Fork memories into a new session.
    Fork { session: String },
    /// Export a session as JSON.
    Export { session: String },
    /// Create, diff, or restore a file checkpoint.
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointAction,
    },
    /// Restore the named checkpoint.
    Rewind { session: String, checkpoint: String },
    /// Run a local worker command and record the outcome.
    Workers {
        session: String,
        #[arg(long)]
        command: String,
    },
    /// Check a contract file.
    Verify {
        #[arg(long)]
        contract: PathBuf,
    },
    /// Run the local filter benchmark.
    Benchmark,
    /// Report available and unavailable capabilities.
    Doctor,
    /// Probe official subscription CLIs on PATH.
    Subscriptions,
    /// Start the vendor's official login flow.
    Connect {
        /// Subscription id: claude, codex, gemini, or cursor.
        id: String,
    },
    /// Print the active config.
    Config,
    /// Render mission control from a stored session.
    Mission {
        session: String,
        /// Replay `j`, `k`, `q`, and the word `tab`. Other characters are ignored.
        #[arg(long, conflicts_with = "interactive")]
        keys: Option<String>,
        /// Run the key loop when stdin is a terminal.
        #[arg(long)]
        interactive: bool,
    },
    /// Index the workspace and print symbol counts.
    Graph {
        /// Print files whose inferred imports reference this path.
        #[arg(long)]
        importers: Option<String>,
    },
    /// Print source lines that contain a literal query.
    Search {
        /// Literal text to find. An empty string is rejected.
        query: String,
    },
    /// Print recorded call sites for a name.
    Callers {
        /// Symbol name. An empty string is rejected.
        name: String,
    },
    /// Reduce stdin lines to a subsequence that still contains the needle.
    Reduce {
        /// Text the remaining lines must contain. An empty string is rejected.
        #[arg(long)]
        needle: String,
    },
    /// Print test functions that contain no assertion.
    Gaps {
        /// Source file inside the workspace.
        file: PathBuf,
    },
    /// Check declared crate boundaries.
    Contracts,
    /// Propose a file outside protected policy paths.
    Evolve {
        #[arg(long)]
        path: String,
        #[arg(long)]
        content: String,
    },
    /// Serve a local status page.
    Serve {
        #[arg(long, default_value = "127.0.0.1:47321")]
        bind: String,
    },
    /// Read newline-delimited JSON-RPC from stdin and write one JSON line per request.
    Mcp,
    /// Record an experiment result when the primary checkout still matches.
    Experiment {
        #[command(subcommand)]
        action: ExperimentAction,
    },
    /// Read LSP JSON-RPC from stdin and write one response line per request.
    ///
    /// Stops at EOF. Does not open a socket.
    Lsp,
    /// Read DAP JSON-RPC from stdin and write one response line per request.
    ///
    /// Stops at EOF. Does not open a socket.
    Dap,
    /// Print shell completions.
    Completions { shell: String },
}

#[derive(Subcommand)]
enum SessionAction {
    List,
    Show { id: String },
}

#[derive(Subcommand)]
enum ModelAction {
    List,
    Route {
        #[arg(long, default_value = "standard")]
        profile: String,
    },
}

#[derive(Subcommand)]
enum CheckpointAction {
    Create {
        session: String,
        path: String,
    },
    Restore {
        session: String,
        checkpoint: String,
    },
    /// Paths stored on only one side.
    Diff {
        left: String,
        right: String,
    },
}

#[derive(Subcommand)]
enum ExperimentAction {
    /// Append an experiment result when the primary checkout still matches the revision.
    Commit {
        /// Session that stores the event.
        #[arg(long)]
        session: String,
        /// Primary git checkout.
        #[arg(long)]
        repo: PathBuf,
        /// Experiment worktree.
        #[arg(long)]
        worktree: PathBuf,
        /// Revision the primary checkout must still match.
        #[arg(long)]
        revision: String,
        /// Summary stored when the revision matches.
        #[arg(long)]
        summary: String,
    },
    /// Run one program in a detached worktree and store its exit when the base still matches.
    Run {
        /// Session that stores the event.
        #[arg(long)]
        session: String,
        /// Primary git checkout.
        #[arg(long)]
        repo: PathBuf,
        /// Experiment worktree name.
        #[arg(long)]
        name: String,
        /// Program file name. Shells are refused.
        #[arg(long)]
        program: String,
        /// Argument forwarded to the program. Repeat for each argument.
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            tracing::error!("{error}");
            eprintln!("beast: {error}");
            ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1))
        }
    }
}

async fn run(cli: Cli) -> beast_kernel::Result<u8> {
    let workspace = cli.workspace.canonicalize().unwrap_or(cli.workspace.clone());
    match cli.command {
        Commands::Init => {
            let application = App::init(&workspace)?;
            print_value(
                cli.json,
                &serde_json::json!({"workspace": workspace, "model": application.config.model}),
            );
            Ok(0)
        }
        Commands::Run { task, script, contract, provider, model, base_url, profile } => {
            let mut application = App::open(&workspace)?;
            apply_model_flags(&mut application, provider, model, base_url);
            let mut request = scripted_request(task, script, contract)?;
            request.profile = profile.as_deref().map(parse_profile).transpose()?;
            let report = application.run(request).await?;
            print_report(cli.json, &report);
            Ok(exit_for_verdict(&report.verdict))
        }
        Commands::Resume { session, script, contract, provider, model, base_url, message } => {
            let mut application = App::open(&workspace)?;
            apply_model_flags(&mut application, provider, model, base_url);
            // The stored objective replaces this placeholder task.
            let mut request = scripted_request(String::new(), script, contract)?;
            request.follow_up = message;
            let report = application.resume(&session, request).await?;
            print_report(cli.json, &report);
            Ok(exit_for_verdict(&report.verdict))
        }
        Commands::Chat { session, contract } => {
            let application = App::open(&workspace)?;
            chat(&application, session, contract, cli.json).await
        }
        Commands::Plan { task, profile, contract } => {
            let application = App::open(&workspace)?;
            let profile = profile.as_deref().map(parse_profile).transpose()?;
            let contract = contract.as_deref().map(load_contract_file).transpose()?;
            print_value(cli.json, &application.plan(&task, profile, contract.as_ref())?);
            Ok(0)
        }
        Commands::Tasks => {
            let application = App::open(&workspace)?;
            let tasks = application.store.tasks_in_workspace(&workspace.display().to_string())?;
            print_value(cli.json, &tasks);
            Ok(0)
        }
        Commands::Memory { session, all } => {
            let application = App::open(&workspace)?;
            application.store.session(&session)?;
            print_value(cli.json, &application.store.memories(&session, all)?);
            Ok(0)
        }
        Commands::Compact { session } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.compaction_preview(&session)?);
            Ok(0)
        }
        Commands::Tokens { session } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.token_report(&session)?);
            Ok(0)
        }
        Commands::Inspect { session } => {
            let application = App::open(&workspace)?;
            let report = application.inspect(&session)?;
            let intact = report["event_chain"]["intact"] == true
                && report["certificate"]["hash_matches_body"] != false;
            print_value(cli.json, &report);
            Ok(if intact { 0 } else { 5 })
        }
        Commands::Compare { left, right } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.compare(&left, &right)?);
            Ok(0)
        }
        Commands::Skills => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.skills(&workspace)?);
            Ok(0)
        }
        Commands::Session { action: SessionAction::Show { id: session } } => {
            let application = App::open(&workspace)?;
            let row = application.store.session(&session)?;
            print_value(cli.json, &row);
            Ok(0)
        }
        Commands::Session { action: SessionAction::List } => {
            let application = App::open(&workspace)?;
            // Sessions store this canonical `--workspace` path, the same string `App::init` records.
            let sessions =
                application.store.sessions_in_workspace(&workspace.display().to_string())?;
            if cli.json {
                print_value(true, &sessions);
            } else if sessions.is_empty() {
                println!("(none)");
            } else {
                for session in &sessions {
                    println!("{} {}", session.id, session.status);
                }
            }
            Ok(0)
        }
        Commands::Model { action: ModelAction::List } => {
            print_value(
                cli.json,
                &serde_json::json!({
                    "models": builtin_registry(),
                    "presets": provider_presets().iter().map(|preset| serde_json::json!({
                        "name": preset.name,
                        "protocol": preset.protocol,
                        "base_url": preset.default_base_url,
                        "implemented": preset.implemented,
                    })).collect::<Vec<_>>(),
                }),
            );
            Ok(0)
        }
        Commands::Model { action: ModelAction::Route { profile } } => {
            let decision = route(
                &builtin_registry(),
                &RouteRequest {
                    profile: parse_profile(&profile)?,
                    needs_tools: true,
                    estimated_tokens: 512,
                    stats: std::collections::HashMap::new(),
                    allow_parallel_premium: false,
                },
            )
            .map_err(beast_kernel::BeastError::Invalid)?;
            print_value(cli.json, &decision);
            Ok(0)
        }
        Commands::Agents => {
            print_value(
                cli.json,
                &serde_json::json!({
                    "fast_path": "single agent",
                    "delegations_on_lightweight": 0,
                    "note": "Critical profiles still use one primary model unless a budget explicitly allows delegation.",
                }),
            );
            Ok(0)
        }
        Commands::Tools { profile } => {
            let profile = parse_profile(&profile)?;
            print_value(cli.json, &visible_tool_names(&profile));
            Ok(0)
        }
        Commands::Context { session } => {
            let application = App::open(&workspace)?;
            let text = beast_runtime::explain_session(&application.store, &session)?;
            print_value(cli.json, &serde_json::json!({"context": text}));
            Ok(0)
        }
        Commands::Replay { session } => {
            let application = App::open(&workspace)?;
            let text = application.replay(&session)?;
            if cli.json {
                println!("{}", serde_json::json!({"replay": text}));
            } else {
                println!("{text}");
            }
            Ok(0)
        }
        Commands::Fork { session } => {
            let application = App::open(&workspace)?;
            let id = application.fork(&session)?;
            print_value(cli.json, &serde_json::json!({"session_id": id}));
            Ok(0)
        }
        Commands::Export { session } => {
            let application = App::open(&workspace)?;
            println!("{}", application.export_session(&session)?);
            Ok(0)
        }
        Commands::Checkpoint { action } => match action {
            CheckpointAction::Create { session, path } => {
                let application = App::open(&workspace)?;
                let id = application.checkpoint(&session, &workspace, &[path])?;
                print_value(cli.json, &serde_json::json!({"checkpoint": id}));
                Ok(0)
            }
            CheckpointAction::Restore { session, checkpoint } => {
                let application = App::open(&workspace)?;
                let files = application.restore(&session, &checkpoint, &workspace)?;
                print_value(cli.json, &files);
                Ok(0)
            }
            CheckpointAction::Diff { left, right } => checkpoint_diff(&workspace, &left, &right),
        },
        Commands::Rewind { session, checkpoint } => {
            let application = App::open(&workspace)?;
            let files = application.restore(&session, &checkpoint, &workspace)?;
            print_value(cli.json, &files);
            Ok(0)
        }
        Commands::Workers { session, command } => {
            let application = App::open(&workspace)?;
            let report = application.supervise_worker(&session, &command)?;
            print_value(
                cli.json,
                &serde_json::json!({
                    "job_id": report.job_id,
                    "state": report.state,
                    "session_status": report.session_status,
                }),
            );
            Ok(u8::from(report.state != "succeeded"))
        }
        Commands::Verify { contract } => {
            let loaded = load_contract_file(&contract)?;
            let outcome = beast_verify::verify(beast_verify::VerifyRequest {
                contract: &loaded,
                workspace: &workspace,
                baseline_failures: &[],
                current_failures: &[],
                diff: None,
            });
            print_value(
                cli.json,
                &serde_json::json!({
                    "verdict": outcome.verdict.to_string(),
                    "checks": outcome.checks,
                }),
            );
            Ok(exit_for_verdict(&outcome.verdict))
        }
        Commands::Benchmark => {
            let report = run_benchmark();
            print_value(cli.json, &report);
            Ok(0)
        }
        Commands::Doctor => {
            let reports = doctor(&workspace);
            print_value(cli.json, &reports);
            Ok(0)
        }
        Commands::Subscriptions => {
            let path = std::env::var("PATH").unwrap_or_default();
            print_value(cli.json, &probe_subscriptions(&path));
            Ok(0)
        }
        Commands::Connect { id } => connect_subscription(&workspace, &id, cli.json),
        Commands::Config => {
            let config = BeastConfig::load(&workspace)?;
            print_value(cli.json, &config);
            Ok(0)
        }
        Commands::Mission { session, keys, interactive } => {
            let application = App::open(&workspace)?;
            let cockpit = application.cockpit(&session)?;
            if interactive {
                return mission::run_interactive(&cockpit);
            }
            if let Some(encoded) = keys {
                let frame = mission::replay_keys(&cockpit, &mission::parse_keys(&encoded));
                println!("{}", frame.text);
                return Ok(0);
            }
            println!("{}", cockpit_text(&cockpit));
            Ok(0)
        }
        Commands::Graph { importers } => {
            let index =
                beast_index::index_path(&workspace).map_err(beast_kernel::BeastError::Invalid)?;
            if let Some(target) = importers {
                print_value(cli.json, &beast_index::importers_of(&index, &target));
            } else {
                print_value(
                    cli.json,
                    &serde_json::json!({
                        "symbols": index.symbols.len(),
                        "imports": index.imports.len(),
                        "relationships": "symbols are parsed; imports are inferred",
                    }),
                );
            }
            Ok(0)
        }
        Commands::Search { query } => search_workspace(&workspace, &query),
        Commands::Callers { name } => callers_command(&workspace, &name),
        Commands::Reduce { needle } => reduce_command(&needle),
        Commands::Gaps { file } => gaps_command(&workspace, &file),
        Commands::Contracts => {
            let violations = beast_runtime::check_architecture(&workspace)?;
            print_value(cli.json, &violations);
            Ok(u8::from(!violations.is_empty()))
        }
        Commands::Evolve { path, content } => {
            beast_runtime::apply_improvement(&workspace, &path, content.as_bytes())?;
            print_value(cli.json, &serde_json::json!({"wrote": path}));
            Ok(0)
        }
        Commands::Serve { bind } => {
            serve(&bind, &workspace)?;
            Ok(0)
        }
        Commands::Mcp => {
            let policy = mcp_serve::load_policy(&workspace)?;
            mcp_serve::serve_stdio(&policy)
        }
        Commands::Experiment { action } => experiment_command(&workspace, cli.json, action),
        Commands::Lsp => {
            serve_stdio_lines(|line| beast_runtime::handle_lsp_request(line, &workspace))
        }
        Commands::Dap => serve_stdio_lines(beast_runtime::handle_dap_request),
        Commands::Completions { shell } => {
            let shell = match shell.as_str() {
                "bash" => Shell::Bash,
                "zsh" => Shell::Zsh,
                "fish" => Shell::Fish,
                other => {
                    return Err(beast_kernel::BeastError::Invalid(format!(
                        "unsupported shell {other}"
                    )))
                }
            };
            let mut command = Cli::command();
            generate(shell, &mut command, "beast", &mut io::stdout());
            Ok(0)
        }
    }
}

/// Print `search_content` hits as `path:line:text`.
///
/// An empty query is rejected before any file is read.
/// A query that matches nothing prints `(none)`.
fn search_workspace(workspace: &Path, query: &str) -> beast_kernel::Result<u8> {
    if query.is_empty() {
        return Err(beast_kernel::BeastError::Invalid("search query must not be empty".into()));
    }
    let hits =
        beast_index::search_content(workspace, query).map_err(beast_kernel::BeastError::Invalid)?;
    if hits.is_empty() {
        println!("(none)");
        return Ok(0);
    }
    for hit in hits {
        let path = hit.path;
        let line = hit.line;
        let text = hit.text;
        println!("{path}:{line}:{text}");
    }
    Ok(0)
}

/// Print `callers_of` hits, one per line.
///
/// An empty name is rejected before the workspace is indexed.
/// A name with no recorded call site prints `(none)`.
fn callers_command(workspace: &Path, name: &str) -> beast_kernel::Result<u8> {
    if name.is_empty() {
        return Err(beast_kernel::BeastError::Invalid("callers name must not be empty".into()));
    }
    let index = beast_index::index_path(workspace).map_err(beast_kernel::BeastError::Invalid)?;
    let hits = beast_index::callers_of(&index, name);
    if hits.is_empty() {
        println!("(none)");
        return Ok(0);
    }
    for hit in hits {
        println!("{hit}");
    }
    Ok(0)
}

/// Print `tests_without_assertions` names, one per line.
///
/// A path that contains `..`, or an absolute path outside the workspace, is
/// refused before the file is read. No gaps prints `(none)`.
fn gaps_command(workspace: &Path, file: &Path) -> beast_kernel::Result<u8> {
    let path = file_in_workspace(workspace, file)?;
    let source = fs::read_to_string(path)?;
    let names = beast_verify::tests_without_assertions(&source);
    if names.is_empty() {
        println!("(none)");
        return Ok(0);
    }
    for name in names {
        println!("{name}");
    }
    Ok(0)
}

/// Jail `file` to `workspace` before it is read.
///
/// A `..` component is refused with no filesystem access to that path. An
/// absolute path outside the workspace is refused the same way.
fn file_in_workspace(workspace: &Path, file: &Path) -> beast_kernel::Result<PathBuf> {
    if path_has_parent(file) || (file.is_absolute() && !file.starts_with(workspace)) {
        return Err(outside_workspace());
    }
    let candidate = if file.is_absolute() { file.to_path_buf() } else { workspace.join(file) };
    let resolved = canonicalize_existing(&candidate)?;
    if resolved.starts_with(workspace) {
        Ok(resolved)
    } else {
        Err(outside_workspace())
    }
}

fn path_has_parent(path: &Path) -> bool {
    path.components().any(|component| matches!(component, Component::ParentDir))
}

fn canonicalize_existing(path: &Path) -> beast_kernel::Result<PathBuf> {
    match path.canonicalize() {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(error) => Err(error.into()),
    }
}

fn outside_workspace() -> beast_kernel::BeastError {
    beast_kernel::BeastError::Invalid("path is outside the workspace".into())
}

/// Print paths stored on only one checkpoint.
///
/// The database is opened with [`App::open`], the same way as the other session
/// commands. A missing id is an error. This does not restore files.
fn checkpoint_diff(workspace: &Path, left: &str, right: &str) -> beast_kernel::Result<u8> {
    let application = App::open(workspace)?;
    let (only_left, only_right) = application.store.checkpoint_path_diff(left, right)?;
    for path in only_left {
        println!("only left: {path}");
    }
    for path in only_right {
        println!("only right: {path}");
    }
    Ok(0)
}

/// Print a minimal subsequence of stdin lines that still contains `needle`.
///
/// An empty needle is rejected before stdin is read. The predicate passed to
/// `ddmin` is true when the joined lines contain `needle`.
fn reduce_command(needle: &str) -> beast_kernel::Result<u8> {
    if needle.is_empty() {
        return Err(beast_kernel::BeastError::Invalid("reduce needle must not be empty".into()));
    }
    let stdin = io::stdin();
    let lines = stdin.lock().lines().collect::<io::Result<Vec<_>>>()?;
    let kept = beast_verify::ddmin(&lines, |subset| subset.join("\n").contains(needle));
    for line in kept {
        println!("{line}");
    }
    Ok(0)
}

fn experiment_command(
    workspace: &Path,
    json: bool,
    action: ExperimentAction,
) -> beast_kernel::Result<u8> {
    let application = App::open(workspace)?;
    match action {
        ExperimentAction::Commit { session, repo, worktree, revision, summary } => {
            beast_runtime::commit_experiment_result(
                &application.store,
                &session,
                &repo,
                &worktree,
                &revision,
                &summary,
            )?;
            print_value(
                json,
                &serde_json::json!({
                    "session": session,
                    "revision": revision,
                    "summary": summary,
                }),
            );
            Ok(0)
        }
        ExperimentAction::Run { session, repo, name, program, args } => {
            let forwarded: Vec<&str> = args.iter().map(String::as_str).collect();
            beast_runtime::run_checked_experiment(
                &application.store,
                &session,
                &repo,
                &name,
                &program,
                &forwarded,
            )?;
            print_value(
                json,
                &serde_json::json!({
                    "session": session,
                    "name": name,
                    "program": program,
                }),
            );
            Ok(0)
        }
    }
}

/// Read one JSON-RPC request per line and write that request's response line.
///
/// Reading stops at EOF. This does not open a socket.
fn serve_stdio_lines(mut respond: impl FnMut(&str) -> String) -> beast_kernel::Result<u8> {
    let stdin = io::stdin();
    let mut output = io::stdout().lock();
    for line in stdin.lock().lines() {
        let response = respond(&line?);
        writeln!(output, "{response}")?;
        output.flush()?;
    }
    Ok(0)
}

fn serve(bind: &str, workspace: &std::path::Path) -> beast_kernel::Result<()> {
    let listener = TcpListener::bind(bind)?;
    eprintln!("beast serve {bind}");
    for stream in listener.incoming() {
        let mut stream = stream?;
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        let request = String::from_utf8_lossy(&buffer);
        let path = request.split_whitespace().nth(1).unwrap_or("/");
        let body = status_body(path, workspace);
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            if path.starts_with("/api/") { "application/json" } else { "text/html; charset=utf-8" },
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body.as_bytes());
    }
    Ok(())
}

/// Body bytes for one status-page request. This does not bind a port.
#[must_use]
fn status_body(path: &str, workspace: &std::path::Path) -> String {
    if path.starts_with("/api/doctor") {
        serde_json::to_string_pretty(&doctor(workspace)).unwrap_or_else(|_| "[]".into())
    } else if path.starts_with("/api/benchmark") {
        serde_json::to_string_pretty(&run_benchmark()).unwrap_or_else(|_| "{}".into())
    } else {
        let doctor_json = serde_json::to_string(&doctor(workspace)).unwrap_or_else(|_| "[]".into());
        format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>BEAST</title>\
<style>body{{margin:0;background:#12140f;color:#e6e2d3;font:14px/1.45 ui-monospace,monospace}}\
main{{max-width:880px;margin:32px auto;padding:0 16px}}h1{{font-size:20px;letter-spacing:.08em}}\
table{{border-collapse:collapse;width:100%}}td{{border-top:1px solid #2c3124;padding:6px 8px}}\
.ok{{color:#b6d18a}}.no{{color:#e0a18a}}</style></head><body><main>\
<h1>BEAST MISSION CONTROL</h1>\
<p>Local status for this workspace. Unavailable capabilities stay unavailable.</p>\
<div id=\"rows\"></div><script>const rows={doctor_json};\
document.getElementById('rows').innerHTML='<table>'+rows.map(r=>'<tr><td class=\"'+(r.available?'ok':'no')+'\">'+r.name+'</td><td>'+r.detail+'</td></tr>').join('')+'</table>';</script>\
</main></body></html>"
        )
    }
}

fn connect_subscription(workspace: &Path, id: &str, json: bool) -> beast_kernel::Result<u8> {
    let spec = subscription_spec(id)
        .ok_or_else(|| beast_kernel::BeastError::Invalid(format!("unknown subscription {id}")))?;
    let path = std::env::var("PATH").unwrap_or_default();
    let report = probe_subscriptions(&path)
        .into_iter()
        .find(|item| item.id == id)
        .ok_or_else(|| beast_kernel::BeastError::Invalid(format!("unknown subscription {id}")))?;
    if !report.installed {
        return Err(beast_kernel::BeastError::Unavailable(format!(
            "{} CLI is not on PATH. {}",
            spec.name, spec.note
        )));
    }
    let Some((program, args)) = report.login_command.split_first() else {
        return Err(beast_kernel::BeastError::Invalid(spec.note.to_string()));
    };
    let log_dir = workspace.join(".beast");
    fs::create_dir_all(&log_dir)?;
    let log_path = log_dir.join(format!("connect-{}.log", spec.id));
    let stdout_log = open_connect_log(&log_path)?;
    let stderr_log = stdout_log.try_clone()?;
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(stdout_log).stderr(stderr_log);
    for key in spec.env_remove {
        command.env_remove(key);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // Detached: dropping the handle does not kill the login CLI, and its output stays in the log.
    drop(command.spawn()?);
    print_value(
        json,
        &serde_json::json!({
            "started": true,
            "command": report.login_command,
            "note": spec.note,
        }),
    );
    Ok(0)
}

fn open_connect_log(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn parse_profile(value: &str) -> beast_kernel::Result<ExecutionProfile> {
    match value {
        "lightweight" => Ok(ExecutionProfile::Lightweight),
        "standard" => Ok(ExecutionProfile::Standard),
        "deep" => Ok(ExecutionProfile::Deep),
        "critical" => Ok(ExecutionProfile::Critical),
        other => Err(beast_kernel::BeastError::Invalid(format!("unknown profile {other}"))),
    }
}

fn exit_for_verdict(verdict: &beast_kernel::Verdict) -> u8 {
    match verdict {
        beast_kernel::Verdict::Verified => 0,
        beast_kernel::Verdict::Rejected => 5,
        beast_kernel::Verdict::BudgetExhausted => 4,
        beast_kernel::Verdict::Blocked => 1,
        beast_kernel::Verdict::Incomplete => 1,
    }
}

fn print_value(json: bool, value: &impl serde::Serialize) {
    let rendered = if json {
        serde_json::to_string(value).unwrap_or_else(|_| "{}".into())
    } else {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    };
    println!("{rendered}");
}

/// One message per stdin line. The exit code is the verdict of the last turn.
async fn chat(
    application: &App,
    session: Option<String>,
    contract: Option<PathBuf>,
    json: bool,
) -> beast_kernel::Result<u8> {
    use std::io::BufRead;
    let mut session = session;
    let mut code = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let report = match &session {
            None => {
                let request = scripted_request(line, None, contract.clone())?;
                application.run(request).await?
            }
            Some(id) => {
                // The session keeps the contract it was bound to.
                let mut request = RunRequest::task(String::new());
                request.follow_up = Some(line);
                application.resume(id, request).await?
            }
        };
        session = Some(report.session_id.clone());
        code = exit_for_verdict(&report.verdict);
        print_report(json, &report);
    }
    Ok(code)
}

fn apply_model_flags(
    application: &mut App,
    provider: Option<String>,
    model: Option<String>,
    base_url: Option<String>,
) {
    if let Some(provider) = provider {
        application.config.provider = provider;
    }
    if let Some(model) = model {
        application.config.model = model;
    }
    if let Some(base_url) = base_url {
        application.config.base_url = Some(base_url);
    }
}

fn scripted_request(
    task: String,
    script: Option<PathBuf>,
    contract: Option<PathBuf>,
) -> beast_kernel::Result<RunRequest> {
    let mut request = RunRequest::task(task);
    if let Some(path) = script {
        let text = fs::read_to_string(path)?;
        request.script = Some(
            serde_json::from_str(&text)
                .map_err(|error| beast_kernel::BeastError::Invalid(error.to_string()))?,
        );
    }
    if let Some(path) = contract {
        request.contract = Some(load_contract_file(&path)?);
    }
    Ok(request)
}

fn print_report(json: bool, report: &beast_runtime::RunReport) {
    print_value(
        json,
        &serde_json::json!({
            "session_id": report.session_id,
            "task_id": report.task_id,
            "status": format!("{:?}", report.status),
            "verdict": report.verdict.to_string(),
            "assistant": report.assistant_text,
            "delegations": report.delegations,
            "provider_error": report.provider_error,
            "limitations": report.limitations,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::status_body;

    #[test]
    fn doctor_api_body_contains_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let body = status_body("/api/doctor", dir.path());
        assert!(body.contains("sqlite"), "{body}");
    }
}
