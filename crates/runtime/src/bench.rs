//! Local benchmark suites with ablations.
//!
//! A suite is a TOML file that lists tasks. Each task names a fixture
//! directory, the task text, a contract, and how the model is supplied: a
//! recorded script (offline, deterministic) or the configured provider (live,
//! which spends money and is refused unless the caller asks for it).
//!
//! Every run goes through [`crate::App::run`] in a fresh temporary workspace
//! copied from the fixture. A run passes only when the contract check gives
//! the verified verdict.
//!
//! These are local suites. They are not SWE-bench or Terminal-Bench, no
//! dataset is downloaded, and no external score is produced or implied.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use beast_kernel::{now_rfc3339, sha256_hex, BeastError, Result};
use beast_provider::ScriptStep;
use beast_verify::Contract;
use serde::{Deserialize, Serialize};

use crate::{status_name, verdict_is_success, App, BeastConfig, RunRequest};

/// Written into every results file; a reader refuses any other value.
pub const RESULT_SCHEMA: &str = "beast-bench-results/1";

/// Printed with every summary and stored in every results file.
pub const NOT_EXTERNAL: &str =
    "local suite: not SWE-bench or Terminal-Bench, and no external score is claimed";

/// How a task gets its model replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderMode {
    /// A scripted list of replies recorded in the task. Offline and deterministic.
    Script,
    /// The provider in the invoking workspace's `.beast/config.toml`. May spend money.
    Live,
}

/// One task of a suite, as written in the suite file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub id: String,
    /// Directory under the suite file's directory. Its files are copied into a
    /// fresh workspace for every run.
    pub fixture: String,
    /// The task text the run starts with.
    pub task: String,
    pub mode: ProviderMode,
    /// The contract the run is verified with: the same format as a
    /// `.beast/contracts/*.toml` file. It needs at least one requirement.
    pub contract: Contract,
    /// Replies for `mode = "script"`, in the format of `beast run --script`.
    #[serde(default)]
    pub script: Vec<ScriptStep>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuiteFile {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    tasks: Vec<TaskSpec>,
}

/// A suite that passed [`load_suite`]'s checks.
#[derive(Clone, Debug)]
pub struct Suite {
    pub id: String,
    pub description: String,
    pub tasks: Vec<TaskSpec>,
    /// The suite file's own path, as given.
    pub path: PathBuf,
    /// Directory fixtures are resolved against.
    pub(crate) dir: PathBuf,
    /// SHA-256 over the suite file and every fixture file, so two results
    /// files are comparable only when the same tasks and files produced them.
    pub content_sha256: String,
}

impl Suite {
    /// Whether any task needs the configured provider.
    #[must_use]
    pub fn has_live_tasks(&self) -> bool {
        self.tasks.iter().any(|task| task.mode == ProviderMode::Live)
    }
}

fn invalid(message: impl Into<String>) -> BeastError {
    BeastError::Invalid(message.into())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !id.starts_with('.')
}

/// Every file and directory under `root`, as paths relative to it, sorted.
/// A link or any other special entry is an error: a fixture is plain files.
fn fixture_entries(root: &Path) -> Result<Vec<(PathBuf, bool)>> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, bool)>) -> Result<()> {
        let mut names: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;
        names.sort();
        for path in names {
            let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let kind = fs::symlink_metadata(&path)?.file_type();
            if kind.is_dir() {
                out.push((relative, true));
                walk(root, &path, out)?;
            } else if kind.is_file() {
                out.push((relative, false));
            } else {
                return Err(invalid(format!(
                    "fixture entry {} is a link or special file; fixtures are plain files",
                    path.display()
                )));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

/// Read and check a suite file. Nothing is run.
///
/// Refused: a repeated or malformed task id, a task with an empty contract
/// (an empty contract can only end incomplete), a script task with no script,
/// a live task that carries a script, a contract that sets `standing` or
/// `paths` (standing contracts come from the workspace, not from a suite), a
/// fixture outside the suite's directory, and a fixture that carries `.beast/`
/// or `.git/` (it could bring its own policy or history).
pub fn load_suite(path: &Path) -> Result<Suite> {
    let text = fs::read_to_string(path)
        .map_err(|error| invalid(format!("suite {}: {error}", path.display())))?;
    let file: SuiteFile = toml::from_str(&text)
        .map_err(|error| invalid(format!("suite {}: {error}", path.display())))?;
    if !valid_id(&file.id) {
        return Err(invalid(format!(
            "suite id {:?} must be 1-64 letters, digits, '-', '_' or '.'",
            file.id
        )));
    }
    if file.tasks.is_empty() {
        return Err(invalid(format!("suite {} lists no tasks", file.id)));
    }
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut hashed = text.clone().into_bytes();
    for task in &file.tasks {
        let name = &task.id;
        if !valid_id(name) {
            return Err(invalid(format!(
                "task id {name:?} must be 1-64 letters, digits, '-', '_' or '.'"
            )));
        }
        if !seen.insert(name.clone()) {
            return Err(invalid(format!("task id {name} appears twice")));
        }
        if task.task.trim().is_empty() {
            return Err(invalid(format!("task {name}: the task text is empty")));
        }
        if task.contract.requirements.is_empty() {
            return Err(invalid(format!(
                "task {name}: the contract has no requirement; an empty contract is incomplete, not verified"
            )));
        }
        if !task.contract.standing.is_empty() || !task.contract.paths.is_empty() {
            return Err(invalid(format!(
                "task {name}: a suite contract may not set `standing` or `paths`"
            )));
        }
        match task.mode {
            ProviderMode::Script if task.script.is_empty() => {
                return Err(invalid(format!("task {name}: mode script needs a non-empty script")))
            }
            ProviderMode::Live if !task.script.is_empty() => {
                return Err(invalid(format!("task {name}: mode live takes no script")))
            }
            _ => {}
        }
        let fixture = Path::new(&task.fixture);
        if task.fixture.is_empty()
            || !fixture.components().all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(invalid(format!(
                "task {name}: fixture {:?} must be a relative path inside the suite's directory",
                task.fixture
            )));
        }
        let root = dir.join(fixture);
        if !root.is_dir() {
            return Err(invalid(format!(
                "task {name}: fixture {} is not a directory",
                root.display()
            )));
        }
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let top = entry.file_name();
            if top == ".beast" || top == ".git" {
                return Err(invalid(format!(
                    "task {name}: a fixture may not contain {}",
                    top.to_string_lossy()
                )));
            }
        }
        hashed.extend_from_slice(format!("\0task:{name}:{}\0", task.fixture).as_bytes());
        for (relative, is_dir) in fixture_entries(&root)? {
            hashed.extend_from_slice(relative.to_string_lossy().as_bytes());
            if is_dir {
                hashed.extend_from_slice(b"/\0");
            } else {
                hashed.push(0);
                hashed.extend_from_slice(&fs::read(root.join(&relative))?);
                hashed.push(0);
            }
        }
    }
    Ok(Suite {
        id: file.id,
        description: file.description,
        tasks: file.tasks,
        path: path.to_path_buf(),
        dir,
        content_sha256: sha256_hex(&hashed),
    })
}

// ---------------------------------------------------------------- ablations

#[derive(Clone, Copy)]
enum Kind {
    U32,
    U64,
    Bool,
    Name,
}

/// The settings an ablation may change. Anything else is refused.
const ABLATABLE: &[(&str, Kind)] = &[
    ("budget.max_input_tokens", Kind::U64),
    ("budget.max_output_tokens", Kind::U64),
    ("budget.max_requests", Kind::U32),
    ("budget.max_cost_micros", Kind::U64),
    ("budget.max_tool_calls", Kind::U32),
    ("budget.max_wall_ms", Kind::U64),
    ("budget.max_loop_turns", Kind::U32),
    ("max_escalations", Kind::U32),
    ("transcript_token_budget", Kind::U32),
    ("max_output_tokens", Kind::U32),
    ("raw_output_bytes", Kind::U64),
    ("model", Kind::Name),
    ("contract.protect_tests", Kind::Bool),
];

/// Words that mark a key as touching policy, security paths, evaluation
/// criteria, the network, or credentials. Such a key gets a specific refusal.
const FORBIDDEN_WORDS: &[&str] = &[
    "policy",
    "security",
    "eval",
    "holdout",
    "protected",
    "allow",
    "deny",
    "capabilit",
    "network",
    "sandbox",
    "fail_closed",
    "isolation",
    "secret",
    "api_key",
    "base_url",
    "provider",
    "workspace",
    "agents",
    "delegation",
    "standing",
];

/// One `key=value` override applied to every run of a suite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ablation {
    pub key: String,
    pub value: String,
}

impl std::fmt::Display for Ablation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}={}", self.key, self.value)
    }
}

/// The keys an ablation may set, for help text and errors.
#[must_use]
pub fn ablatable_keys() -> Vec<&'static str> {
    ABLATABLE.iter().map(|(key, _)| *key).collect()
}

/// Parse and check one `--ablate key=value`. The key must be on the
/// allow-list and the value must parse for it, so a bad ablation is refused
/// before any run starts.
pub fn parse_ablation(argument: &str) -> Result<Ablation> {
    let (key, value) = argument
        .split_once('=')
        .ok_or_else(|| invalid(format!("ablation {argument:?} must look like key=value")))?;
    let (key, value) = (key.trim(), value.trim());
    let lowered = key.to_lowercase();
    if let Some(word) = FORBIDDEN_WORDS.iter().find(|word| lowered.contains(*word)) {
        return Err(BeastError::Protected(format!(
            "ablation key {key:?} is refused: it touches policy, security paths, evaluation criteria, the network or credentials ({word}). Allowed keys: {}",
            ablatable_keys().join(", ")
        )));
    }
    let Some((_, kind)) = ABLATABLE.iter().find(|(name, _)| *name == key) else {
        return Err(invalid(format!(
            "ablation key {key:?} is not ablatable. Allowed keys: {}",
            ablatable_keys().join(", ")
        )));
    };
    let ok = match kind {
        Kind::U32 => value.parse::<u32>().is_ok(),
        Kind::U64 => value.parse::<u64>().is_ok(),
        Kind::Bool => matches!(value, "true" | "false"),
        Kind::Name => {
            !value.is_empty()
                && value.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/".contains(c))
        }
    };
    if !ok {
        return Err(invalid(format!("ablation {key}: value {value:?} does not fit this setting")));
    }
    Ok(Ablation { key: key.to_string(), value: value.to_string() })
}

/// Parse every `--ablate` argument; a key given twice is refused.
pub fn parse_ablations(arguments: &[String]) -> Result<Vec<Ablation>> {
    let mut out: Vec<Ablation> = Vec::new();
    for argument in arguments {
        let ablation = parse_ablation(argument)?;
        if out.iter().any(|seen| seen.key == ablation.key) {
            return Err(invalid(format!("ablation key {} is given twice", ablation.key)));
        }
        out.push(ablation);
    }
    Ok(out)
}

/// Apply checked ablations to one run's configuration and contract. Only the
/// fields on the allow-list are touched.
fn apply_ablations(config: &mut BeastConfig, contract: &mut Contract, ablations: &[Ablation]) {
    for Ablation { key, value } in ablations {
        let number = || value.parse::<u64>().unwrap_or(0);
        let small = || value.parse::<u32>().unwrap_or(0);
        match key.as_str() {
            "budget.max_input_tokens" => config.budget.max_input_tokens = number(),
            "budget.max_output_tokens" => config.budget.max_output_tokens = number(),
            "budget.max_requests" => config.budget.max_requests = small(),
            "budget.max_cost_micros" => config.budget.max_cost_micros = number(),
            "budget.max_tool_calls" => config.budget.max_tool_calls = small(),
            "budget.max_wall_ms" => config.budget.max_wall_ms = number(),
            "budget.max_loop_turns" => config.budget.max_loop_turns = small(),
            "max_escalations" => config.max_escalations = small(),
            "transcript_token_budget" => config.transcript_token_budget = small(),
            "max_output_tokens" => config.max_output_tokens = small(),
            "raw_output_bytes" => config.raw_output_bytes = number(),
            "model" => config.model = value.clone(),
            "contract.protect_tests" => contract.protect_tests = value == "true",
            _ => {}
        }
    }
}

// ------------------------------------------------------------------ results

/// What one run of one task recorded. Fields ending in `_ms` are times: they
/// are kept for the reader and left out of every comparison.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunRecord {
    pub task: String,
    pub repeat: u32,
    pub tags: Vec<String>,
    pub mode: ProviderMode,
    /// True only when the contract check gave the verified verdict.
    pub passed: bool,
    /// The run's verdict, or `error` when the run could not complete.
    pub verdict: String,
    pub status: String,
    /// Model requests the run sent.
    pub turns: u32,
    pub tool_calls: u32,
    pub input_tokens_estimate: u64,
    pub output_tokens_estimate: u64,
    /// What the provider reported. Always null for a scripted task.
    pub input_tokens_reported: Option<u64>,
    pub output_tokens_reported: Option<u64>,
    /// Estimated from the model card price; not an invoice.
    pub cost_micros_estimate: u64,
    pub cost_micros_reported: Option<u64>,
    /// Events the session stored, in total and by kind.
    pub events: u64,
    pub event_counts: BTreeMap<String, u64>,
    pub wall_ms: u64,
    pub session_id: Option<String>,
    /// Where the workspace was left, only with `keep_workspaces`.
    pub workspace: Option<String>,
    /// Why the run could not complete. A recorded failure, not a crash.
    pub error: Option<String>,
    pub provider_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuiteInfo {
    pub id: String,
    pub description: String,
    pub path: String,
    pub content_sha256: String,
    pub tasks: usize,
}

/// Aggregates over the runs that produced a session. Errors count as failures
/// in `pass_rate` but not in the means.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Summary {
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub pass_rate: f64,
    pub mean_turns: f64,
    pub mean_tool_calls: f64,
    pub mean_input_tokens_estimate: f64,
    pub mean_output_tokens_estimate: f64,
    pub mean_cost_micros_estimate: f64,
    pub total_cost_micros_estimate: u64,
    pub total_wall_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchResults {
    pub schema: String,
    pub note: String,
    pub suite: SuiteInfo,
    pub live: bool,
    pub repeat: u32,
    pub ablations: Vec<Ablation>,
    pub created_at: String,
    pub runs: Vec<RunRecord>,
    pub summary: Summary,
}

fn mean(total: u64, count: usize) -> f64 {
    if count == 0 {
        0.0
    } else {
        total as f64 / count as f64
    }
}

fn summarize(runs: &[RunRecord]) -> Summary {
    let completed: Vec<&RunRecord> = runs.iter().filter(|run| run.error.is_none()).collect();
    let passed = runs.iter().filter(|run| run.passed).count();
    let errored = runs.len() - completed.len();
    let sum = |field: fn(&RunRecord) -> u64| completed.iter().map(|run| field(run)).sum::<u64>();
    Summary {
        runs: runs.len(),
        passed,
        failed: runs.len() - passed - errored,
        errored,
        pass_rate: if runs.is_empty() { 0.0 } else { passed as f64 / runs.len() as f64 },
        mean_turns: mean(sum(|run| u64::from(run.turns)), completed.len()),
        mean_tool_calls: mean(sum(|run| u64::from(run.tool_calls)), completed.len()),
        mean_input_tokens_estimate: mean(sum(|run| run.input_tokens_estimate), completed.len()),
        mean_output_tokens_estimate: mean(sum(|run| run.output_tokens_estimate), completed.len()),
        mean_cost_micros_estimate: mean(sum(|run| run.cost_micros_estimate), completed.len()),
        total_cost_micros_estimate: sum(|run| run.cost_micros_estimate),
        total_wall_ms: runs.iter().map(|run| run.wall_ms).sum(),
    }
}

// ------------------------------------------------------------------- runner

/// What to run and how.
#[derive(Clone, Debug)]
pub struct BenchOptions {
    /// Allow tasks with `mode = "live"`. They call the configured provider and may spend money.
    pub live: bool,
    /// Runs per task, at least 1.
    pub repeat: u32,
    pub ablations: Vec<Ablation>,
    /// Leave each run's workspace on disk and record its path, so
    /// `beast --workspace <path> debug <session>` can read the session.
    pub keep_workspaces: bool,
}

/// A temporary workspace, removed when dropped unless it is kept.
struct TempWorkspace {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn copy_fixture(from: &Path, to: &Path) -> Result<()> {
    for (relative, is_dir) in fixture_entries(from)? {
        if is_dir {
            fs::create_dir_all(to.join(&relative))?;
        } else {
            let target = to.join(&relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(from.join(&relative), target)?;
        }
    }
    Ok(())
}

/// Make the fixture a git repository with one commit, so the run sees a clean
/// tree at its start and the verifier gets the run's change as a diff, as it
/// does in a real checkout. Returns false when git is unavailable; the run
/// then goes on without a diff.
fn init_git(workspace: &Path) -> bool {
    let git = |args: &[&str]| {
        beast_tools::git_in(workspace)
            .args(["-c", "user.name=bench", "-c", "user.email=bench@localhost"])
            .args(args)
            .output()
            .is_ok_and(|output| output.status.success())
    };
    git(&["init", "-q"])
        && git(&["add", "-A"])
        && git(&["-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "fixture"])
}

/// The configuration a live task starts from: the provider settings of the
/// invoking workspace. Policy, budget and sandbox settings stay at defaults.
fn live_config(origin: &Path, workspace: &Path) -> Result<BeastConfig> {
    let source = BeastConfig::load(origin)?;
    let mut config = BeastConfig::for_workspace(workspace);
    config.provider = source.provider;
    config.model = source.model;
    config.base_url = source.base_url;
    config.api_key_env = source.api_key_env;
    Ok(config)
}

async fn run_once(
    suite: &Suite,
    task: &TaskSpec,
    repeat: u32,
    options: &BenchOptions,
    origin: &Path,
) -> Result<RunRecord> {
    let root = std::env::temp_dir().join(format!(
        "beast-bench-{}-{}-{repeat}-{}",
        suite.id,
        task.id,
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root)?;
    let guard = TempWorkspace { path: root.canonicalize()?, keep: options.keep_workspaces };
    let workspace = guard.path.clone();
    copy_fixture(&suite.dir.join(&task.fixture), &workspace)?;
    init_git(&workspace);
    let mut app = App::init(&workspace)?;
    if task.mode == ProviderMode::Live {
        app.config = live_config(origin, &workspace)?;
    }
    let mut contract = task.contract.clone();
    apply_ablations(&mut app.config, &mut contract, &options.ablations);
    let mut request = RunRequest::task(task.task.clone());
    request.contract = Some(contract);
    if task.mode == ProviderMode::Script {
        request.script = Some(task.script.clone());
    }
    let started = Instant::now();
    let report = app.run(request).await?;
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let counts = app.store.event_kind_counts(&report.session_id)?;
    let usage = &report.usage;
    // A scripted provider reports placeholder token counts (one each), which
    // are not measurements, so they are not recorded as reported figures.
    let scripted = task.mode == ProviderMode::Script;
    Ok(RunRecord {
        task: task.id.clone(),
        repeat,
        tags: task.tags.clone(),
        mode: task.mode,
        passed: verdict_is_success(&report.verdict),
        verdict: report.verdict.to_string(),
        status: status_name(&report.status).to_string(),
        turns: usage.requests,
        tool_calls: usage.tool_calls,
        input_tokens_estimate: usage.input_tokens_estimate,
        output_tokens_estimate: usage.output_tokens_estimate,
        input_tokens_reported: usage.actual_input_tokens.filter(|_| !scripted),
        output_tokens_reported: usage.actual_output_tokens.filter(|_| !scripted),
        cost_micros_estimate: usage.estimated_cost_micros,
        cost_micros_reported: usage.actual_cost_micros.filter(|_| !scripted),
        events: counts.iter().map(|(_, count)| *count).sum(),
        event_counts: counts.into_iter().collect(),
        wall_ms,
        session_id: Some(report.session_id.clone()),
        workspace: options.keep_workspaces.then(|| workspace.display().to_string()),
        error: None,
        provider_error: report.provider_error.clone(),
    })
}

fn error_record(task: &TaskSpec, repeat: u32, error: &BeastError) -> RunRecord {
    RunRecord {
        task: task.id.clone(),
        repeat,
        tags: task.tags.clone(),
        mode: task.mode,
        passed: false,
        verdict: "error".into(),
        status: "error".into(),
        turns: 0,
        tool_calls: 0,
        input_tokens_estimate: 0,
        output_tokens_estimate: 0,
        input_tokens_reported: None,
        output_tokens_reported: None,
        cost_micros_estimate: 0,
        cost_micros_reported: None,
        events: 0,
        event_counts: BTreeMap::new(),
        wall_ms: 0,
        session_id: None,
        workspace: None,
        error: Some(error.to_string()),
        provider_error: None,
    }
}

/// Run every task of `suite`, `options.repeat` times each, in order.
///
/// Refused before anything runs: a live task without `options.live`, and a
/// repeat of zero. A task that errors (a fixture that cannot be copied, a
/// store that cannot open, a run that returns an error) is recorded as a
/// failure and the suite goes on. `origin` is the invoking workspace, read
/// only for the provider settings of live tasks.
pub async fn run_suite(
    suite: &Suite,
    options: &BenchOptions,
    origin: &Path,
) -> Result<BenchResults> {
    if options.repeat == 0 {
        return Err(invalid("--repeat must be at least 1"));
    }
    if !options.live {
        let live: Vec<&str> = suite
            .tasks
            .iter()
            .filter(|task| task.mode == ProviderMode::Live)
            .map(|task| task.id.as_str())
            .collect();
        if !live.is_empty() {
            return Err(BeastError::Protected(format!(
                "tasks {} use mode live, which calls the configured provider and may spend money. Pass --live to run them",
                live.join(", ")
            )));
        }
    }
    let mut runs = Vec::new();
    for task in &suite.tasks {
        for repeat in 1..=options.repeat {
            let record = match run_once(suite, task, repeat, options, origin).await {
                Ok(record) => record,
                Err(error) => error_record(task, repeat, &error),
            };
            runs.push(record);
        }
    }
    let summary = summarize(&runs);
    Ok(BenchResults {
        schema: RESULT_SCHEMA.into(),
        note: NOT_EXTERNAL.into(),
        suite: SuiteInfo {
            id: suite.id.clone(),
            description: suite.description.clone(),
            path: suite.path.display().to_string(),
            content_sha256: suite.content_sha256.clone(),
            tasks: suite.tasks.len(),
        },
        live: options.live && suite.has_live_tasks(),
        repeat: options.repeat,
        ablations: options.ablations.clone(),
        created_at: now_rfc3339(),
        runs,
        summary,
    })
}

/// Why `path` may not receive a results file, if it may not: the protected
/// paths of the self-improvement rules (`security/`, `eval/holdout`,
/// `contracts/protected`). The path is normalised first, so `a/../security`
/// cannot hide.
///
/// The check runs twice: on the name as written, and on where the path leads
/// once every link in it is followed, so a symlink into a protected directory
/// (`alias/report.json` with `alias -> security/`, or `link/../report.json`)
/// is refused too. A path inside the current directory is judged by its
/// position below it, so a checkout that itself sits under a directory called
/// `security` is not refused for that.
pub fn results_path_refusal(path: &Path) -> Option<&'static str> {
    lexical_refusal(path).or_else(|| {
        let resolved = resolve_for_write(path);
        let below = std::env::current_dir()
            .and_then(|cwd| cwd.canonicalize())
            .ok()
            .and_then(|cwd| resolved.strip_prefix(&cwd).ok().map(Path::to_path_buf));
        lexical_refusal(below.as_deref().unwrap_or(&resolved))
    })
}

fn lexical_refusal(path: &Path) -> Option<&'static str> {
    let mut normal: Vec<String> = Vec::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => normal.push(name.to_string_lossy().into_owned()),
            Component::ParentDir => {
                normal.pop();
            }
            _ => {}
        }
    }
    beast_kernel::self_improvement_block_reason(&normal.join("/"))
}

/// Where a write to `path` would land: made absolute, and walked one component
/// at a time with every link followed, so `link/..` is the parent of the link's
/// target and not of the link. A link whose target does not exist yet is
/// followed too, by reading it: a write through it creates the target. The part
/// of the path that does not exist yet is kept as written.
pub(crate) fn resolve_for_write(path: &Path) -> PathBuf {
    /// Links followed before giving up, so a loop of links ends the walk.
    const MAX_LINKS: usize = 40;
    // Parts are taken from the back, so a path is pushed in reverse.
    fn push_parts(pending: &mut Vec<OsString>, path: &Path) {
        let parts: Vec<OsString> = path
            .components()
            .map(|part| match part {
                Component::ParentDir => OsString::from(".."),
                Component::CurDir => OsString::from("."),
                other => other.as_os_str().to_os_string(),
            })
            .collect();
        pending.extend(parts.into_iter().rev());
    }

    let mut resolved = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir().and_then(|cwd| cwd.canonicalize()).unwrap_or_default()
    };
    let mut pending = Vec::new();
    push_parts(&mut pending, path);
    let mut links = 0;
    while let Some(part) = pending.pop() {
        if part == ".." {
            resolved.pop();
        } else if part != "." {
            resolved.push(&part);
            if let Ok(real) = resolved.canonicalize() {
                resolved = real;
            } else if links < MAX_LINKS {
                if let Ok(target) = fs::read_link(&resolved) {
                    links += 1;
                    resolved.pop();
                    if target.is_absolute() {
                        resolved = PathBuf::new();
                    }
                    push_parts(&mut pending, &target);
                }
            }
        }
    }
    resolved
}

/// Write `results` as pretty JSON, creating parent directories. A path under a
/// protected directory is refused.
pub fn write_results(path: &Path, results: &BenchResults) -> Result<()> {
    if let Some(reason) = results_path_refusal(path) {
        return Err(BeastError::Protected(format!("{}: {reason}", path.display())));
    }
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(results)
        .map_err(|error| invalid(format!("results: {error}")))?;
    fs::write(path, text + "\n")?;
    Ok(())
}

/// Read a results file and check its schema.
pub fn read_results(path: &Path) -> Result<BenchResults> {
    let text = fs::read_to_string(path)
        .map_err(|error| invalid(format!("results {}: {error}", path.display())))?;
    let results: BenchResults = serde_json::from_str(&text)
        .map_err(|error| invalid(format!("results {}: {error}", path.display())))?;
    if results.schema != RESULT_SCHEMA {
        return Err(invalid(format!(
            "results {}: schema {:?} is not {RESULT_SCHEMA}",
            path.display(),
            results.schema
        )));
    }
    Ok(results)
}

fn dollars(micros: f64) -> String {
    format!("${:.6}", micros / 1_000_000.0)
}

fn ablation_text(ablations: &[Ablation]) -> String {
    if ablations.is_empty() {
        "none".into()
    } else {
        ablations.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    }
}

/// A one-screen text summary: pass rate, mean cost and turns, one row per task.
#[must_use]
pub fn render_summary(results: &BenchResults) -> String {
    let summary = &results.summary;
    let mut lines = vec![
        format!("suite {} ({} tasks x {} run(s))", results.suite.id, results.suite.tasks, results.repeat),
        format!("NOTE: {}", results.note),
        if results.live {
            "LIVE: tasks in mode live called the configured provider and may have spent money; cost below is an estimate from token counts, not an invoice".into()
        } else {
            "mode: script (offline, no provider was called, no money was spent)".into()
        },
        format!("ablations: {}", ablation_text(&results.ablations)),
        format!(
            "pass rate {:.1}% ({} passed, {} failed, {} errored of {}); a pass is the verified verdict only",
            summary.pass_rate * 100.0,
            summary.passed,
            summary.failed,
            summary.errored,
            summary.runs
        ),
        format!(
            "mean turns {:.2}, mean tool calls {:.2}, mean est. cost {} (total {})",
            summary.mean_turns,
            summary.mean_tool_calls,
            dollars(summary.mean_cost_micros_estimate),
            dollars(summary.total_cost_micros_estimate as f64)
        ),
        String::new(),
        format!(
            "{:<24} {:<4} {:<6} {:<16} {:>5} {:>5} {:>9} {:>8}",
            "task", "run", "result", "verdict", "turns", "tools", "est.cost", "wall ms"
        ),
    ];
    for run in &results.runs {
        lines.push(format!(
            "{:<24} {:<4} {:<6} {:<16} {:>5} {:>5} {:>9} {:>8}",
            run.task,
            run.repeat,
            if run.passed { "PASS" } else { "FAIL" },
            run.verdict,
            run.turns,
            run.tool_calls,
            dollars(run.cost_micros_estimate as f64),
            run.wall_ms
        ));
        if let Some(error) = &run.error {
            lines.push(format!("    error: {error}"));
        }
    }
    lines.join("\n")
}

// ------------------------------------------------------------------ compare

/// One task's runs on one side of a comparison. Times are not carried.
#[derive(Clone, Debug, Default, Serialize)]
pub struct TaskAggregate {
    pub runs: u64,
    pub passed: u64,
    pub verdicts: BTreeMap<String, u64>,
    pub turns_total: u64,
    pub tool_calls_total: u64,
    pub tokens_estimate_total: u64,
    pub cost_micros_estimate_total: u64,
}

impl TaskAggregate {
    fn add(&mut self, run: &RunRecord) {
        self.runs += 1;
        self.passed += u64::from(run.passed);
        *self.verdicts.entry(run.verdict.clone()).or_default() += 1;
        self.turns_total += u64::from(run.turns);
        self.tool_calls_total += u64::from(run.tool_calls);
        self.tokens_estimate_total += run.input_tokens_estimate + run.output_tokens_estimate;
        self.cost_micros_estimate_total += run.cost_micros_estimate;
    }
}

/// Whether `a / a_den` and `b / b_den` are different fractions.
fn ratio_differs(a: u64, a_den: u64, b: u64, b_den: u64) -> bool {
    u128::from(a) * u128::from(b_den) != u128::from(b) * u128::from(a_den)
}

#[derive(Clone, Debug, Serialize)]
pub struct TaskDelta {
    pub task: String,
    pub left: Option<TaskAggregate>,
    pub right: Option<TaskAggregate>,
    /// The pass rate, the verdicts, or a count of turns, tool calls, tokens or
    /// cost differ. Wall time never counts.
    pub changed: bool,
    /// The pass rate moved: one side passes where the other does not.
    pub outcome_changed: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Comparison {
    pub suite: String,
    pub content_sha256: String,
    pub left_ablations: Vec<Ablation>,
    pub right_ablations: Vec<Ablation>,
    pub left_summary: Summary,
    pub right_summary: Summary,
    pub tasks: Vec<TaskDelta>,
    pub tasks_changed: usize,
    pub outcomes_changed: usize,
    pub identical: bool,
    pub note: String,
}

fn aggregate(results: &BenchResults) -> BTreeMap<String, TaskAggregate> {
    let mut map: BTreeMap<String, TaskAggregate> = BTreeMap::new();
    for run in &results.runs {
        map.entry(run.task.clone()).or_default().add(run);
    }
    map
}

fn aggregates_differ(left: &TaskAggregate, right: &TaskAggregate) -> bool {
    let (l, r) = (left.runs, right.runs);
    let verdicts: BTreeSet<&String> = left.verdicts.keys().chain(right.verdicts.keys()).collect();
    ratio_differs(left.passed, l, right.passed, r)
        || verdicts.iter().any(|name| {
            ratio_differs(
                left.verdicts.get(*name).copied().unwrap_or(0),
                l,
                right.verdicts.get(*name).copied().unwrap_or(0),
                r,
            )
        })
        || ratio_differs(left.turns_total, l, right.turns_total, r)
        || ratio_differs(left.tool_calls_total, l, right.tool_calls_total, r)
        || ratio_differs(left.tokens_estimate_total, l, right.tokens_estimate_total, r)
        || ratio_differs(left.cost_micros_estimate_total, l, right.cost_micros_estimate_total, r)
}

/// Compare two results files of the same suite: the same suite id and the
/// same suite and fixture content. Different suites are refused, because a
/// difference between them says nothing about the change under test.
pub fn compare_results(left: &BenchResults, right: &BenchResults) -> Result<Comparison> {
    if left.suite.id != right.suite.id {
        return Err(invalid(format!(
            "these results come from different suites ({} and {}); only results of one suite can be compared",
            left.suite.id, right.suite.id
        )));
    }
    if left.suite.content_sha256 != right.suite.content_sha256 {
        return Err(invalid(format!(
            "suite {} changed between the two runs (content hash {} and {}); only results of the same tasks and fixtures can be compared",
            left.suite.id,
            &left.suite.content_sha256[..12.min(left.suite.content_sha256.len())],
            &right.suite.content_sha256[..12.min(right.suite.content_sha256.len())]
        )));
    }
    let (a, b) = (aggregate(left), aggregate(right));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let tasks: Vec<TaskDelta> = names
        .into_iter()
        .map(|name| {
            let (l, r) = (a.get(name), b.get(name));
            let (changed, outcome_changed) = match (l, r) {
                (Some(l), Some(r)) => {
                    (aggregates_differ(l, r), ratio_differs(l.passed, l.runs, r.passed, r.runs))
                }
                _ => (true, true),
            };
            TaskDelta {
                task: name.clone(),
                left: l.cloned(),
                right: r.cloned(),
                changed,
                outcome_changed,
            }
        })
        .collect();
    let tasks_changed = tasks.iter().filter(|task| task.changed).count();
    let outcomes_changed = tasks.iter().filter(|task| task.outcome_changed).count();
    Ok(Comparison {
        suite: left.suite.id.clone(),
        content_sha256: left.suite.content_sha256.clone(),
        left_ablations: left.ablations.clone(),
        right_ablations: right.ablations.clone(),
        left_summary: left.summary.clone(),
        right_summary: right.summary.clone(),
        identical: tasks_changed == 0,
        tasks,
        tasks_changed,
        outcomes_changed,
        note: format!("{NOT_EXTERNAL}; wall time is recorded in each file but not compared"),
    })
}

fn pass_text(aggregate: &Option<TaskAggregate>) -> String {
    aggregate.as_ref().map_or("-".into(), |item| format!("{}/{}", item.passed, item.runs))
}

fn mean_text(aggregate: &Option<TaskAggregate>, total: fn(&TaskAggregate) -> u64) -> String {
    aggregate
        .as_ref()
        .map_or("-".into(), |item| format!("{:.2}", mean(total(item), item.runs as usize)))
}

/// Per-task and aggregate differences as text.
#[must_use]
pub fn render_comparison(comparison: &Comparison) -> String {
    let (l, r) = (&comparison.left_summary, &comparison.right_summary);
    let mut lines = vec![
        format!(
            "compare suite {} (content {})",
            comparison.suite,
            &comparison.content_sha256[..12.min(comparison.content_sha256.len())]
        ),
        format!("NOTE: {}", comparison.note),
        format!("A ablations: {}", ablation_text(&comparison.left_ablations)),
        format!("B ablations: {}", ablation_text(&comparison.right_ablations)),
        String::new(),
        format!(
            "{:<24} {:>7} {:>7} {:>13} {:>13} {:>19}  {}",
            "task", "A pass", "B pass", "turns A->B", "tools A->B", "est.cost A->B", "diff"
        ),
    ];
    for task in &comparison.tasks {
        let turns = |item: &Option<TaskAggregate>| mean_text(item, |a| a.turns_total);
        let tools = |item: &Option<TaskAggregate>| mean_text(item, |a| a.tool_calls_total);
        let cost = |item: &Option<TaskAggregate>| {
            item.as_ref().map_or("-".into(), |a| {
                dollars(mean(a.cost_micros_estimate_total, a.runs as usize) * 1.0)
            })
        };
        lines.push(format!(
            "{:<24} {:>7} {:>7} {:>13} {:>13} {:>19}  {}",
            task.task,
            pass_text(&task.left),
            pass_text(&task.right),
            format!("{} -> {}", turns(&task.left), turns(&task.right)),
            format!("{} -> {}", tools(&task.left), tools(&task.right)),
            format!("{} -> {}", cost(&task.left), cost(&task.right)),
            match (task.changed, task.outcome_changed) {
                (_, true) => "OUTCOME CHANGED",
                (true, false) => "changed",
                (false, false) => "same",
            }
        ));
    }
    lines.push(String::new());
    lines.push(format!(
        "pass rate {:.1}% -> {:.1}% ({:+.1} points)",
        l.pass_rate * 100.0,
        r.pass_rate * 100.0,
        (r.pass_rate - l.pass_rate) * 100.0
    ));
    lines.push(format!(
        "mean turns {:.2} -> {:.2}; mean tool calls {:.2} -> {:.2}; mean est. cost {} -> {}",
        l.mean_turns,
        r.mean_turns,
        l.mean_tool_calls,
        r.mean_tool_calls,
        dollars(l.mean_cost_micros_estimate),
        dollars(r.mean_cost_micros_estimate)
    ));
    lines.push(if comparison.identical {
        "no difference in outcomes, turns, tool calls, tokens or cost".to_string()
    } else {
        format!(
            "{} task(s) differ, {} with a different pass rate",
            comparison.tasks_changed, comparison.outcomes_changed
        )
    });
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_link_into_a_protected_directory_does_not_hide_it() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("security/sub")).unwrap();
        fs::create_dir_all(root.join("eval/holdout")).unwrap();
        fs::create_dir_all(root.join("open")).unwrap();
        symlink(root.join("security"), root.join("alias")).unwrap();
        symlink(root.join("security/sub"), root.join("deep")).unwrap();
        symlink(root.join("eval/holdout"), root.join("open/h")).unwrap();
        // The name looks harmless; where it leads is not.
        for path in [
            "alias/report.json",
            "deep/../report.json",
            "open/h/report.json",
            "alias/new-dir/report.json",
        ] {
            let full = root.join(path);
            assert!(results_path_refusal(&full).is_some(), "{path}");
            let results = results("t", "h", Vec::new());
            assert!(write_results(&full, &results).is_err(), "{path}");
        }
        assert!(!root.join("security/report.json").exists());
        assert!(!root.join("security/sub/report.json").exists());
        assert!(!root.join("eval/holdout/report.json").exists());
        // An ordinary path next to them is still open.
        assert!(results_path_refusal(&root.join("open/report.json")).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_into_a_protected_directory_does_not_hide_it() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("security")).unwrap();
        fs::create_dir_all(root.join("eval/holdout")).unwrap();
        fs::create_dir_all(root.join("open")).unwrap();
        // Targets that do not exist yet: a write through the link creates them.
        symlink("security/new.json", root.join("rel")).unwrap();
        symlink(root.join("security/made-later"), root.join("abs")).unwrap();
        symlink("../eval/holdout/new.json", root.join("open/up")).unwrap();
        // A chain of two dangling links ends in the protected directory.
        symlink("security/chain.json", root.join("second")).unwrap();
        symlink("second", root.join("first")).unwrap();
        for path in ["rel", "abs", "open/up", "first"] {
            let full = root.join(path);
            assert!(results_path_refusal(&full).is_some(), "{path}");
            let results = results("t", "h", Vec::new());
            assert!(write_results(&full, &results).is_err(), "{path}");
        }
        assert_eq!(fs::read_dir(root.join("security")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.join("eval/holdout")).unwrap().count(), 0);
        // A dangling link to an ordinary place is still open, and a link loop
        // does not hang the check.
        symlink("open/fresh.json", root.join("fine")).unwrap();
        assert!(results_path_refusal(&root.join("fine")).is_none());
        symlink("loop-b", root.join("loop-a")).unwrap();
        symlink("loop-a", root.join("loop-b")).unwrap();
        let _ = results_path_refusal(&root.join("loop-a"));
    }

    #[test]
    fn ablations_accept_the_allow_list_and_refuse_everything_else() {
        for ok in [
            "budget.max_requests=3",
            "max_escalations=0",
            "contract.protect_tests=true",
            "model=mock-premium",
            "budget.max_cost_micros=100",
        ] {
            parse_ablation(ok).unwrap_or_else(|error| panic!("{ok}: {error}"));
        }
        for refused in [
            "policy.allow=network",
            "policy=x",
            "security.paths=none",
            "eval.holdout=1",
            "contracts.protected=off",
            "require_os_network_isolation=false",
            "fail_closed=false",
            "filesystem_sandbox=true",
            "agents.max_parallel=9",
            "budget.max_delegations=5",
            "base_url=http://x",
            "provider=anthropic",
            "api_key_env=KEY",
            "workspace=/",
        ] {
            let error = parse_ablation(refused).unwrap_err();
            assert!(matches!(error, BeastError::Protected(_)), "{refused}: {error}");
        }
        // Not forbidden by name, but not on the list; or a value that does not fit.
        for bad in ["nonsense=1", "budget.max_requests=many", "contract.protect_tests=maybe", "x"] {
            assert!(parse_ablation(bad).is_err(), "{bad}");
        }
        assert!(parse_ablations(&["model=a".into(), "model=b".into()]).is_err());
    }

    #[test]
    fn a_results_path_under_a_protected_directory_is_refused() {
        for path in [
            "eval/holdout/r.json",
            "a/../eval/holdout/r.json",
            "security/r.json",
            "contracts/protected/r.json",
        ] {
            assert!(results_path_refusal(Path::new(path)).is_some(), "{path}");
        }
        assert!(results_path_refusal(Path::new(".beast/bench/r.json")).is_none());
        assert!(results_path_refusal(Path::new("/tmp/x/r.json")).is_none());
    }

    fn record(task: &str, passed: bool, turns: u32) -> RunRecord {
        let mut run = error_record(
            &TaskSpec {
                id: task.into(),
                fixture: "f".into(),
                task: "t".into(),
                mode: ProviderMode::Script,
                contract: Contract {
                    id: "c".into(),
                    protect_tests: false,
                    requirements: Vec::new(),
                    paths: Vec::new(),
                    budget: Default::default(),
                    standing: Vec::new(),
                },
                script: Vec::new(),
                tags: Vec::new(),
            },
            1,
            &BeastError::Invalid("x".into()),
        );
        run.error = None;
        run.passed = passed;
        run.verdict = if passed { "verified" } else { "rejected" }.into();
        run.turns = turns;
        run.wall_ms = 5;
        run
    }

    fn results(id: &str, hash: &str, runs: Vec<RunRecord>) -> BenchResults {
        BenchResults {
            schema: RESULT_SCHEMA.into(),
            note: NOT_EXTERNAL.into(),
            suite: SuiteInfo {
                id: id.into(),
                description: String::new(),
                path: "s.toml".into(),
                content_sha256: hash.into(),
                tasks: 1,
            },
            live: false,
            repeat: 1,
            ablations: Vec::new(),
            created_at: String::new(),
            summary: summarize(&runs),
            runs,
        }
    }

    #[test]
    fn compare_ignores_time_flags_outcomes_and_refuses_other_suites() {
        let a = results("s", "aaaaaaaaaaaaaaaa", vec![record("t", true, 2)]);
        let mut slower = record("t", true, 2);
        slower.wall_ms = 9_999;
        let same = compare_results(&a, &results("s", "aaaaaaaaaaaaaaaa", vec![slower])).unwrap();
        assert!(same.identical && same.outcomes_changed == 0);

        let worse = results("s", "aaaaaaaaaaaaaaaa", vec![record("t", false, 1)]);
        let delta = compare_results(&a, &worse).unwrap();
        assert!(!delta.identical);
        assert_eq!((delta.tasks_changed, delta.outcomes_changed), (1, 1));
        assert!(render_comparison(&delta).contains("OUTCOME CHANGED"));

        assert!(compare_results(&a, &results("other", "aaaaaaaaaaaaaaaa", Vec::new())).is_err());
        assert!(compare_results(&a, &results("s", "bbbbbbbbbbbbbbbb", Vec::new())).is_err());
    }
}
