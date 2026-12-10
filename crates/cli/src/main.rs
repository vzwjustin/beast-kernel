//! BEAST command line.
//!
//! Commands here call the runtime. A command that is not implemented is not advertised.

/// Print a line to stdout. When the reader has gone away (`beast agents |
/// head`), stop quietly with the status a shell gives a process ended by
/// SIGPIPE, instead of the panic `std::println!` raises.
macro_rules! println {
    () => {
        $crate::emit(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::emit(format_args!($($arg)*))
    };
}

fn emit(line: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if let Err(error) = writeln!(out, "{line}") {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(141);
        }
        panic!("failed printing to stdout: {error}");
    }
}

mod app_launch;
mod bisect;
mod chat_tui;
mod debug_script;
mod mcp_serve;
mod merge;
mod mission;
mod mutate;
mod worker;

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use beast_kernel::ExecutionProfile;
use beast_provider::{builtin_registry, probe_subscriptions, provider_presets, subscription_spec};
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
    Init {
        /// Also write `.beast/contracts/<name>.toml` from a built-in example: `library` or `service`.
        #[arg(long)]
        contract: Option<String>,
        /// Provider to write into the config instead of the default `mock`, such as
        /// `openai`, `anthropic` or `ollama`. Needs `--model`.
        #[arg(long, requires = "model")]
        provider: Option<String>,
        /// Model id to write into the config. Needs `--provider`.
        #[arg(long, requires = "provider")]
        model: Option<String>,
        /// Turn the mock provider off for this workspace (`allow_mock = false`).
        /// Needs a real `--provider` and `--model`, since nothing else would run.
        #[arg(long, requires = "provider")]
        disable_mock: bool,
    },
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
        /// Ignore `.beast/config.toml` and run with the built-in defaults.
        #[arg(long, conflicts_with_all = ["provider", "model", "base_url"])]
        isolated: bool,
        /// Run this test command before and after the run, with `sh -c` and
        /// your own permissions. The failing tests become the baseline and the
        /// current failure sets the contract is verified with.
        #[arg(long)]
        test_command: Option<String>,
        /// An image file inside the workspace to send with the task. May be
        /// repeated. Sent only to a model whose card declares vision; a card
        /// that does not refuses the request.
        #[arg(long)]
        image: Vec<PathBuf>,
        /// A JSON Schema file the final answer must match. It is sent natively
        /// when the card declares that works, and as system text otherwise.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// The name the provider is told for the schema.
        #[arg(long, default_value = "response", requires = "schema")]
        schema_name: String,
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
    /// Chat with the agent in a terminal UI: transcript, prompt box, status line.
    ///
    /// Needs a terminal. Each prompt runs the same loop as `run`, or `resume`
    /// once a session exists. Type /help inside for commands.
    Tui {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        contract: Option<PathBuf>,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
    },
    /// Send one request to the configured model: no tools, no session.
    ///
    /// An image is read from inside the workspace and sent only when the
    /// model's card declares vision. A schema makes the reply a checked JSON
    /// value, repaired once. A request the card cannot take is refused before
    /// anything is sent. This calls the provider's endpoint.
    Ask {
        prompt: String,
        /// An image file inside the workspace. May be repeated.
        #[arg(long)]
        image: Vec<PathBuf>,
        /// A JSON Schema file the reply must match.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// The name the provider is told for the schema.
        #[arg(long, default_value = "response", requires = "schema")]
        schema_name: String,
        /// Ask the provider for its strict schema mode where it has one.
        #[arg(long, requires = "schema")]
        strict: bool,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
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
    /// List the tasks recorded in this workspace with their status, or plan, run and read a task graph of sub-agents.
    Tasks {
        #[command(subcommand)]
        action: Option<TasksAction>,
    },
    /// List a session's memories with their class and verification state.
    Memory {
        session: String,
        /// Include invalidated memories.
        #[arg(long)]
        all: bool,
    },
    /// List a session's hypotheses with their status and evidence.
    Hypotheses { session: String },
    /// Print the full output of a shell call whose result a filter shortened.
    Output { session: String, call: String },
    /// Show what the next request of a session would drop under the transcript budget.
    Compact { session: String },
    /// Show a session's token and cost figures, estimates apart from provider-reported numbers.
    Tokens { session: String },
    /// Show a session's certificate and re-check the event chain and the certificate hash.
    Inspect { session: String },
    /// Explain how a session ended: the events that stopped or redirected it, the unmet checks, the last tool errors.
    Debug { session: String },
    /// Run a debug script under gdb with no model: launch, break (with `if COND`), watch,
    /// continue, next, step, finish, stack, locals, print, expect, stop; one command per line.
    ///
    /// Each line is one call of the `debug` tool, under the workspace policy (it needs the
    /// exec capability) and the same confinement as `shell`. The program must be a compiled
    /// build with debug info. The first failing line, or an `expect TEXT` that the last
    /// output does not contain, ends the run with exit 1; the debugger is always ended.
    DebugScript {
        /// Script file, one command per line; `#` starts a comment.
        file: PathBuf,
    },
    /// List a session's requirement versions (the task and each follow-up) and the files changed that no instruction points at. Advisory; text only.
    #[command(args_conflicts_with_subcommands = true)]
    Intent {
        session: Option<String>,
        #[command(subcommand)]
        action: Option<IntentAction>,
    },
    /// Show two sessions side by side and name the fields that differ.
    Compare { left: String, right: String },
    /// Open the desktop app (`beast-gui`) on the workspace. It drives this same `beast` binary.
    App,
    /// List skills in .beast/skills and the capabilities the policy grants each one.
    Skills,
    /// List manifests in .beast/plugins and the capabilities each would be granted. No plugin is run.
    Plugins,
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
    /// Show sub-agent settings, roles, and the agents recorded in this workspace.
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
    /// Restore a checkpoint. Without an id, the session's latest checkpoint is used.
    Rewind { session: String, checkpoint: Option<String> },
    /// Mark a memory contradicted by an observation, so it leaves the compiled context.
    Contradict {
        /// Memory id, as printed by `beast memory`.
        memory: String,
        #[arg(long)]
        observation: String,
    },
    /// Record, find, or import lessons. A lesson whose signature matches a task word is added to the context.
    Lessons {
        #[command(subcommand)]
        action: LessonAction,
    },
    /// Run a local worker command and record the outcome, or work with workers over TCP.
    ///
    /// `beast workers <session> --command <cmd>` runs one shell command and records it on the
    /// session. `beast workers serve|register|list|remove|submit|jobs|cancel|apply` starts a
    /// worker, keeps a registry of them, sends a job to one, stops it, and applies its diff. Remote workers use a shared secret and no
    /// TLS: loopback or a trusted network only.
    #[command(visible_alias = "worker", args_conflicts_with_subcommands = true)]
    Workers {
        /// The session to record a local command on.
        session: Option<String>,
        #[arg(long, requires = "session")]
        command: Option<String>,
        #[command(subcommand)]
        action: Option<worker::WorkerAction>,
    },
    /// Check a contract file.
    ///
    /// With `--session <id>` the check is run on a stored session's final change: the contract
    /// the session was bound to (or `--contract`), the failure sets and the change it was
    /// verified with, and its intent record, so an `intent` requirement can be judged outside
    /// the run. The change is the workspace against the revision the run started at, read now.
    /// Nothing is written to the session. Contract commands run through the same guarded shell
    /// as the `shell` tool (the Exec check under `.beast/config.toml`, network isolation, limits,
    /// sandbox): a policy that denies Exec makes them blocked. With an `intent` requirement and
    /// an instruction that names a backticked identifier or `name()`, a diff hunk whose header
    /// names another definition is flagged as `file::symbol`.
    Verify {
        /// The contract file. Required unless `--session` names a session bound to a contract.
        #[arg(long, required_unless_present = "session")]
        contract: Option<PathBuf>,
        /// Check this stored session's change, with its recorded intent.
        #[arg(long)]
        session: Option<String>,
        /// Unified diff of the change. Enables the test-weakening and not-a-fix checks.
        #[arg(long)]
        diff: Option<PathBuf>,
        /// A test that failed before the change. Repeat for each one.
        #[arg(long = "baseline-failure")]
        baseline_failures: Vec<String>,
        /// A test that fails after the change. Repeat for each one.
        #[arg(long = "current-failure")]
        current_failures: Vec<String>,
    },
    /// Run the workspace's tests and name the failures that are not in the baseline.
    Test {
        /// The test command, run with `sh -c` in the workspace through the guarded
        /// shell (the policy's Exec check applies). Without it the command is
        /// chosen from the manifest found there.
        #[arg(long)]
        command: Option<String>,
        /// A file with one known failing test per line.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write this run's failing tests to a file, one per line.
        #[arg(long)]
        write_baseline: Option<PathBuf>,
    },
    /// Check a change for protected paths, weakened tests, and broken crate boundaries. No model is called.
    Review {
        /// Review `git diff <base>`. The default is HEAD, the uncommitted change.
        #[arg(long, conflicts_with = "diff")]
        base: Option<String>,
        /// Review a unified diff file instead of asking git.
        #[arg(long)]
        diff: Option<PathBuf>,
    },
    /// Check whether a dataset run can be recorded. Official datasets are never downloaded or scored.
    Eval {
        /// `local-fixture`, `swe-bench`, or `terminal-bench`.
        #[arg(long)]
        dataset: String,
        #[arg(long, default_value = "")]
        version: String,
        #[arg(long, default_value = "")]
        license: String,
        /// Program run for `local-fixture`.
        #[arg(long, default_value = "true")]
        program: String,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the local filter benchmark.
    Benchmark,
    /// Run local benchmark suites and compare their results. These are not SWE-bench or
    /// Terminal-Bench, and no external score is produced.
    Bench {
        #[command(subcommand)]
        action: BenchAction,
    },
    /// Self-improvement by parameter sweep: try values of a few allow-listed settings on a
    /// train suite, check the best on a separate validate suite, and optionally write the winner
    /// to `.beast/config.toml`. Grid search only; no model writes any change.
    Improve {
        #[command(subcommand)]
        action: ImproveAction,
    },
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
        /// Render the events that contain this text instead of the mission view.
        #[arg(long, conflicts_with_all = ["interactive", "keys", "timeline"])]
        find: Option<String>,
        /// Render the event timeline with this row selected. With `--keys`, `j` and `k` move the selection first.
        #[arg(long, conflicts_with = "interactive")]
        timeline: Option<usize>,
    },
    /// Follow a running session live, read-only, until it ends.
    ///
    /// Polls the session database from a second connection, so the run does not
    /// need to cooperate. Without a session id it follows the next session that
    /// starts. Without `--plain` or `--json-lines` it draws a Ratatui view and
    /// needs a terminal; `q` leaves without touching the run.
    Watch {
        session: Option<String>,
        /// Print one text line per event instead of drawing the view.
        #[arg(long, conflicts_with = "json_lines")]
        plain: bool,
        /// Print one JSON event per line instead of drawing the view.
        #[arg(long)]
        json_lines: bool,
        /// Milliseconds between polls of the database.
        #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(10..))]
        interval_ms: u64,
        /// Give up after this many seconds. Without it a run that never writes a final status is followed until you stop it.
        #[arg(long)]
        timeout_secs: Option<u64>,
    },
    /// Index the workspace and print symbol counts.
    Graph {
        /// Print files whose inferred imports reference this path.
        #[arg(long)]
        importers: Option<String>,
        /// Print files a change to this file can affect.
        #[arg(long)]
        impact: Option<String>,
        /// Print import cycles.
        #[arg(long)]
        cycles: bool,
        /// Print where a symbol with this name is defined.
        #[arg(long)]
        definitions: Option<String>,
    },
    /// Print a CycloneDX bill of materials: the packages the beast binary links, from Cargo.lock and `cargo tree`.
    Sbom {
        /// Add each package's declared license, read with `cargo metadata --locked --offline`.
        #[arg(long)]
        licenses: bool,
        /// List every package in Cargo.lock, not only the ones the beast binary links.
        #[arg(long)]
        all: bool,
    },
    /// Write a reproducible release archive, its SBOM and a SHA256SUMS file; or check them with --verify.
    Package {
        /// Directory to write the archive, `sbom.cdx.json` and `SHA256SUMS` into. Created if missing.
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// Executable to pack. Default: this executable, so run a release build of beast.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Target name in the archive name. Default: the target triple this beast was built for.
        #[arg(long)]
        target: Option<String>,
        /// Add each package's declared license to the SBOM, as `beast sbom --licenses` does.
        #[arg(long)]
        licenses: bool,
        /// List every package in Cargo.lock in the SBOM, not only the ones the beast binary links.
        #[arg(long)]
        all: bool,
        /// Instead of packaging, check every file listed in DIR/SHA256SUMS, and that the archive holds beast, README.md and the SBOM beside it. Exits non-zero on a mismatch.
        #[arg(long, value_name = "DIR", conflicts_with_all = ["out", "binary", "target", "licenses", "all"])]
        verify: Option<PathBuf>,
    },
    /// Print source lines that contain a literal query.
    Search {
        /// Literal text to find. An empty string is rejected.
        query: String,
    },
    /// Print the tests a change to these files can affect, from the symbol index.
    TestsFor {
        /// Changed files. With none, the files `git status` lists as changed.
        files: Vec<PathBuf>,
    },
    /// Print recorded call sites for a name.
    Callers {
        /// Symbol name. An empty string is rejected.
        name: String,
    },
    /// Rank indexed definitions against a task description by word match (lexical, not semantic).
    CodeSearch {
        /// The task description, such as "retry failed provider requests with backoff".
        /// It must hold at least one searchable word.
        task: String,
        /// Most hits to print.
        #[arg(long, default_value_t = 10)]
        limit: usize,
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
    /// Compare what two commands do on the same cases, or a command against a stored fingerprint.
    ///
    /// The spec (TOML) lists the reference and candidate argument vectors, the cases, and the
    /// normalization rules. Observed: exit code, timeout, stdout, stderr, and wall time (advisory).
    /// Exits 1 when the candidate differs in anything but timing.
    Fingerprint {
        /// The spec file, relative to the workspace.
        spec: PathBuf,
        /// Run the reference and store what it showed as `.beast/fingerprints/<NAME>.json`.
        #[arg(long, conflicts_with_all = ["against", "suggest"])]
        record: Option<String>,
        /// Compare the candidate with a stored fingerprint instead of running the reference.
        #[arg(long, conflicts_with = "suggest")]
        against: Option<String>,
        /// With a comparison, print `[[case]]` fragments that pin the reference's output for each divergent case.
        #[arg(long)]
        suggest: bool,
        /// With `--record`, replace an existing fingerprint.
        #[arg(long, requires = "record")]
        overwrite: bool,
    },
    /// Try several candidate diffs against the same base, each in its own git worktree, and rank them.
    ///
    /// Each diff is applied through the run's applier and policy in a detached worktree of HEAD,
    /// and the test command runs in each one, one after another. A candidate is verified when it
    /// applies, the command exits 0, and it fails no test the base passed. Verified candidates are
    /// ranked by change size, then by measured test duration. Nothing is applied to the workspace.
    /// For each pair of candidates that changed a common file it also runs a three-way merge of
    /// the two diffs and reports whether they conflict in a definition or in the same lines
    /// (`merge_check`), without running `beast conflicts`. Exits 1 when none is verified, or when `[agents] block_on_merge_conflict = true` is set in `.beast/config.toml`, `--combine` is given, and two candidates conflict. Test commands run directly on this machine, not in a
    /// container or VM, unless `--sandbox` (or `filesystem_sandbox = true`) runs each inside bubblewrap
    /// with only its worktree writable and the network cut. Each candidate builds into its own
    /// `CARGO_TARGET_DIR` inside its worktree, and a command still running at `--timeout-secs` is killed.
    Compete {
        /// Shell command run in each worktree, as `beast run --test-command` runs one.
        #[arg(long)]
        test_command: String,
        /// How many candidates to test at once. The default is one at a time. Each runs in its
        /// own worktree, but the test commands share the machine (ports, databases, CPU).
        #[arg(long, default_value_t = 1)]
        jobs: usize,
        /// When a candidate verifies, kill the test commands of candidates still running
        /// (reported `cancelled`) and do not start the rest (reported `skipped`). The winner is
        /// then the verified candidate that comes first in the order the diffs are given among
        /// those that finished, which with `--jobs` can differ from the order they finished in.
        #[arg(long)]
        stop_at_first_verified: bool,
        /// Run the test command this many times for each candidate that verifies. A candidate
        /// whose runs disagree is `flaky`: it ranks below verified candidates and is not a winner.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        repeat: u32,
        /// The candidates are parts of one change to be combined, not alternatives. Only with
        /// this can `[agents] block_on_merge_conflict` block the run for two candidates that
        /// conflict; without it a conflict is only reported, since alternatives edit the same code.
        #[arg(long)]
        combine: bool,
        /// Run each test command inside the bubblewrap filesystem sandbox (the shell tool's
        /// guarded path): only its worktree is writable (plus its build directory inside it) and the
        /// network is cut; the host's Rust and Node toolchains (`$CARGO_HOME` bin, registry and git,
        /// `$RUSTUP_HOME`, the install prefix of `cargo`, `rustc`, `node`, `npm` on `PATH`) are readable
        /// but not writable. Bubblewrap is used, or Landlock (through `beast-landlock-exec`) when
        /// bubblewrap cannot start or `sandbox = "landlock"` is set in `.beast/config.toml`. Refused, not
        /// run unconfined, when neither can. With `--worker` the worker is asked to sandbox the job.
        #[arg(long)]
        sandbox: bool,
        /// Seconds one run of the test command may take before its process group is killed; the
        /// run then counts as a failure. With `--worker` it is the contract command's `max_seconds`, which
        /// the worker enforces.
        #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_secs: u64,
        /// Run the test command on this registered worker (see `beast workers`) instead of here.
        /// Each candidate is still applied here; its tree is sent to the worker as a job whose
        /// contract is the test command, so the worker needs `--allow-command` for exactly that
        /// command and the mock provider. Only the worker's verdict comes back: no failing test
        /// names, no comparison with the base's failures. A busy worker refuses, so keep
        /// `--jobs` within its `--max-jobs`. Not encrypted: see `beast workers serve`.
        #[arg(long)]
        worker: Option<String>,
        #[command(flatten)]
        secret: worker::SecretArgs,
        /// With --worker, allow a worker that is not on a loopback address.
        #[arg(long)]
        allow_non_loopback: bool,
        /// Unified diff files, at least two. Each is named by its file stem.
        #[arg(required = true, num_args = 2..)]
        diffs: Vec<PathBuf>,
    },
    /// Check whether diffs can be combined: apply them in the order given to a scratch copy of
    /// HEAD and report which one fails to apply after the earlier ones, and which pairs touch
    /// the same file or symbol. Runs no test; nothing is applied to the workspace. Exits 1 unless
    /// every diff applies and no two touch the same place.
    Conflicts {
        /// Unified diff files, at least two. Each is named by its file stem.
        #[arg(required = true, num_args = 2..)]
        diffs: Vec<PathBuf>,
    },
    /// Merge two git revisions against a base, three-way, knowing definitions.
    ///
    /// Files only one side changed are taken from that side. A file both sides changed is
    /// merged from the lines each side changed; two edits conflict when they share lines or
    /// fall in the same function, struct or other definition (its extent comes from the
    /// Tree-sitter index), so edits to two different functions merge even on adjacent lines.
    /// The work is done in a scratch worktree of OURS: your checkout, index and HEAD are not
    /// touched. Prints the files, the conflicts (file, symbol, both hunks) and a diff to apply
    /// to OURS. A file with a conflict is left as OURS has it. `--write-to` and `--branch` write
    /// the merged tree only to a new directory or a new branch you name, and only without
    /// conflicts. A file one side renamed (as git detects it) and the other edited is merged at
    /// its new path; two insertions at one point outside any definition are both kept, ordered
    /// by text; a binary file, symlink or submodule both sides changed is a conflict; a clean merge is not proof the code builds (`--verify` builds or tests it). Exits 1
    /// when there is a conflict.
    Merge {
        /// The common ancestor (any revision `git` resolves).
        base: String,
        /// Our side.
        ours: String,
        /// Their side.
        theirs: String,
        /// Write the merged tree to this new or empty directory (inside the workspace only
        /// under `.beast/`).
        #[arg(long, value_name = "DIR")]
        write_to: Option<PathBuf>,
        /// Commit the merged tree (parents: ours, theirs) on this new branch. The checkout does
        /// not move to it.
        #[arg(long, value_name = "NAME")]
        branch: Option<String>,
        /// After a clean merge, build or test the merged tree in the scratch worktree and
        /// report verified, failed or unchecked. Without `--test-command` the command
        /// requirements of `contracts/protected/*.toml` are run; with neither there is
        /// nothing to run and the merge is reported unchecked, not clean. The commands run
        /// through the same guarded path as the `shell` tool (Exec check, network isolation,
        /// resource limits). `--write-to` and `--branch` write only a verified tree. Exits 1
        /// unless the tree is clean and verified.
        #[arg(long)]
        verify: bool,
        /// With `--verify`: the command to run with `sh -c`; it must exit 0.
        #[arg(long, requires = "verify")]
        test_command: Option<String>,
        /// With `--verify`: seconds one command may run before it is killed (default 600).
        #[arg(long, requires = "verify")]
        timeout_secs: Option<u64>,
        /// With `--verify`: a task contract file. Its command requirements run with the others
        /// and its `file_contains` requirements are checked against the merged tree's files. Its
        /// `intent` requirement needs a recorded session, so it leaves the check unchecked.
        #[arg(long, requires = "verify", value_name = "FILE")]
        contract: Option<PathBuf>,
    },
    /// Find the first commit in `good..bad` where a test command starts failing.
    ///
    /// This is bisection of git history with a command you supply; it is not checkpoint or
    /// session time travel. It searches the first-parent commits of the range, oldest first,
    /// in a detached scratch worktree under `.beast/worktrees/` that is removed afterwards,
    /// so your working tree, index, HEAD and branches are not touched. The command runs
    /// through the same guarded path as the `shell` tool (Exec check, network isolation,
    /// configured resource limits) and is read as `git bisect run` reads it: exit 0 passes,
    /// 125 skips a commit that cannot be tested, anything else fails. The good revision must
    /// pass and the bad one must fail, or nothing is searched. Exits 0 when one commit is the
    /// first bad one, 1 when it is ambiguous among skipped commits, when an endpoint is wrong,
    /// or when the range has no commit, and 2 on a bad revision or option.
    Bisect {
        /// A revision where the test command passes.
        #[arg(long)]
        good: String,
        /// A later revision where it fails.
        #[arg(long)]
        bad: String,
        /// Shell command run with `sh -c` in a worktree of each commit.
        #[arg(long)]
        test_command: String,
        /// Seconds one run of the test command may take before its process group is killed.
        /// A run that is killed counts as a failure.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// When the first bad commit is a merge, search the merged branch (the merge's second
        /// parent, from its merge base) for the commit that broke the test. If that parent
        /// passes by itself the merge stays the answer: the sides fail only together.
        #[arg(long)]
        descend_merges: bool,
        /// Store the result as an `experiment_result` event of this session (see `beast replay`).
        #[arg(long, value_name = "SESSION")]
        record_session: Option<String>,
    },
    /// Change one file in small ways and report whether a test command notices each change.
    ///
    /// The file must be tracked by git and unmodified. It is backed up under
    /// `.beast/mutate-backup/` and restored byte for byte after every mutant.
    /// Operators: comparison, `+`/`-`, `*`/`/`, `&&`/`||` (Python `and`/`or`), and
    /// `true`/`false`, in Rust, Python, TypeScript/JavaScript, and Go. A mutant is
    /// KILLED when the command exits non-zero or times out, SURVIVED when it exits 0.
    /// Exits 0 when the run completes, even with survivors; 2 when the command fails on
    /// the unmodified file or the file is refused.
    Mutate {
        /// Source file inside the workspace.
        file: PathBuf,
        /// Shell command run in the workspace with `sh -c`. Exit 0 means the tests pass.
        #[arg(long)]
        test_command: String,
        /// Most mutants to run. More sites than this are sampled evenly.
        #[arg(long, default_value_t = 20)]
        max: usize,
        /// Seconds one run of the test command may take before its process group is killed.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
    },
    /// Check declared crate boundaries.
    Contracts,
    /// Record the crate dependency graph as a baseline, or report drift from it. Cargo workspaces only.
    Genome {
        #[command(subcommand)]
        action: GenomeAction,
    },
    /// Write a file at once, unless it is under a protected path.
    ///
    /// There is no evaluation gate and no review: the only check is that the path is not
    /// `security/`, `eval/holdout`, `contracts/protected`, `.beast/`, or `.git/`.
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
    /// Call one tool on an MCP server started as a child process. The policy decides first.
    McpCall {
        /// Server program.
        #[arg(long, required_unless_present = "server", conflicts_with = "server")]
        program: Option<String>,
        /// A server from `.beast/mcp.toml` instead of `--program`.
        #[arg(long)]
        server: Option<String>,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        tool: String,
        /// Tool arguments as a JSON object.
        #[arg(long, default_value = "{}")]
        arguments: String,
    },
    /// List the tools an MCP server started as a child process offers.
    McpTools {
        #[arg(long, required_unless_present = "server", conflicts_with = "server")]
        program: Option<String>,
        /// A server from `.beast/mcp.toml` instead of `--program`.
        #[arg(long)]
        server: Option<String>,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Signed extension manifests, the trust list, and the `.mcp.json` importer.
    ///
    /// A signature proves who vouched for a manifest, not that it is safe: a
    /// signed manifest is still held to the policy. There is no revocation
    /// list, key rotation, or timestamping.
    Ext {
        #[command(subcommand)]
        action: ExtAction,
    },
    /// Read ACP JSON-RPC from stdin and write one response line per request.
    ///
    /// Stops at EOF. File, terminal, and permission requests are refused.
    Acp,
    /// Record an experiment result when the primary checkout still matches.
    Experiment {
        #[command(subcommand)]
        action: ExperimentAction,
    },
    /// Serve a read-only Language Server Protocol subset over stdio.
    ///
    /// Reads `Content-Length`-framed JSON-RPC from stdin and writes framed
    /// replies to stdout. Answers documentSymbol, workspace/symbol, definition,
    /// references and hover from the code index of `--workspace`, and reads
    /// nothing outside it. Stops at `exit` (code 0 after `shutdown`, else 1) or
    /// at EOF. Does not open a socket.
    Lsp,
    /// Read DAP JSON-RPC from stdin and write one response line per request.
    ///
    /// This is not a debugger: every request that would debug (breakpoints, launch,
    /// attach, stepping, stack, evaluate) is refused as unsupported and nothing is
    /// spawned. Stops at EOF. Does not open a socket.
    Dap,
    /// Print shell completions.
    Completions { shell: String },
}

#[derive(Subcommand)]
enum BenchAction {
    /// Run every task of a suite file in a fresh temporary workspace copied from its fixture,
    /// through the same run path as `beast run`, and record one result per task and repeat.
    ///
    /// A task passes only when its contract check gives the verified verdict. Tasks in
    /// `script` mode replay recorded replies offline; tasks in `live` mode call the configured
    /// provider, may spend money, and are refused unless `--live` is given. Exits 0 when the
    /// suite ran, whatever the pass rate; `--require-all-pass` exits 1 when any run failed.
    Run {
        /// Suite file (TOML), such as bench/smoke.toml.
        suite: PathBuf,
        /// Allow tasks with `mode = "live"`. This calls the provider in `.beast/config.toml` and may spend money.
        #[arg(long)]
        live: bool,
        /// Runs per task.
        #[arg(long, default_value_t = 1)]
        repeat: u32,
        /// Results file. Default: `.beast/bench/<suite>-<unix ms>.json` in the workspace.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Override one setting for every run, as key=value. Repeatable. Only budget limits,
        /// max_escalations, transcript_token_budget, max_output_tokens, raw_output_bytes, model,
        /// and contract.protect_tests are accepted; policy, security, evaluation and network
        /// settings are refused.
        #[arg(long = "ablate")]
        ablate: Vec<String>,
        /// Leave each run's workspace on disk and record its path.
        #[arg(long)]
        keep_workspaces: bool,
        /// Exit 1 when any run did not pass.
        #[arg(long)]
        require_all_pass: bool,
    },
    /// Print the per-task and aggregate difference between two results files of the same suite.
    /// Wall time is not compared. Results of different suites are refused.
    Compare { left: PathBuf, right: PathBuf },
}

#[derive(Subcommand)]
enum ImproveAction {
    /// Run the TRAIN suite for a baseline and for every combination of the swept values, rank
    /// the combinations (pass rate, then lower estimated cost, then fewer turns), and run the
    /// best on the VALIDATE suite.
    ///
    /// A combination is proposed only if it beats the baseline on train by at least --min-gain
    /// and scores no lower than the baseline on validate. The baseline is the workspace's
    /// current value of each swept key (the built-in default when there is no config). Without
    /// --apply nothing in the workspace changes. With --apply the winning values are written to
    /// `.beast/config.toml`, and only there; the change is recorded as an event.
    ///
    /// Scripted suites replay recorded replies, so results on them are mostly about budgets and
    /// a win is narrow. Suites, fixtures, scorers and contracts are never written. Train and
    /// validate must be different suites with no shared task ids and may not be under
    /// `eval/holdout`, `security/` or `contracts/protected`. Only keys that `beast bench
    /// --ablate` allows may be swept, and `contract.protect_tests` is refused. At most 16
    /// combinations.
    Sweep {
        /// Suite the candidates are ranked on.
        #[arg(long)]
        train: PathBuf,
        /// A different suite a candidate must not regress on.
        #[arg(long)]
        validate: PathBuf,
        /// A setting and the values to try, as key=v1,v2,... Repeatable.
        #[arg(long = "param")]
        param: Vec<String>,
        /// Runs per task.
        #[arg(long, default_value_t = 1)]
        repeat: u32,
        /// The least gain on train, as a fraction of pass rate (0.25 is 25 points).
        /// Default: one task of the train suite.
        #[arg(long)]
        min_gain: Option<f64>,
        /// Write the winning values to `.beast/config.toml`. Refused unless the winner is a
        /// strict improvement.
        #[arg(long)]
        apply: bool,
        /// Also write the full report as JSON to this path.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Put `.beast/config.toml` back as it was before an applied sweep.
    ///
    /// SESSION is the id `beast improve sweep --apply` printed ("recorded as event
    /// config_improvement in session ..."). The old file text is read from that event and
    /// written back through the same guarded path, and the revert is recorded as a
    /// `config_revert` event. Refused if the config has changed since the sweep wrote it (revert
    /// the later change first), if the event did not keep the old text (sweeps applied before
    /// this command existed), or if the sweep was already reverted.
    Revert {
        /// The improvement session id.
        session: String,
    },
}

#[derive(Subcommand)]
enum TasksAction {
    /// Check a task graph file (TOML, or JSON for a `.json` name) and show the order it would
    /// run in. Cycles, unknown dependencies, repeated work and an oversized queue are refused
    /// here. No model is called and no session is made.
    Plan { file: PathBuf },
    /// Run a task graph file through the sub-agent scheduler: a task starts only after the tasks
    /// it waits for ended done, higher priority first. Needs `spawn_agent` in `[policy] allow`
    /// and `budget.max_delegations` of at least the number of tasks in `.beast/config.toml`.
    /// Exits 0 only when every task ended done.
    Run { file: PathBuf },
    /// Show what a task-graph session recorded: each task's state, the order they ended in, and
    /// any task that never ran with the reason.
    Status { session: String },
}

#[derive(Subcommand)]
enum SessionAction {
    List,
    Show {
        id: String,
    },
    /// Store a session from a `beast export` file. The event chain must verify.
    Import {
        file: PathBuf,
    },
    /// Change the model a stored session records. The next `resume` still uses the configured model.
    SetModel {
        id: String,
        model: String,
    },
}

#[derive(Subcommand)]
enum GenomeAction {
    /// Write `.beast/genome.json`, the dependency graph between the workspace's crates.
    Snapshot {
        /// Replace an existing baseline. Without it an existing baseline is kept and the command fails.
        #[arg(long)]
        overwrite: bool,
    },
    /// Print edges and crates added or removed since the baseline, and which added edges a declared boundary forbids. Exits 1 on any drift.
    Drift,
}

#[derive(Subcommand)]
enum LessonAction {
    /// Record a lesson.
    Add {
        /// One word. A task that contains it gets the invariant in its context.
        #[arg(long)]
        signature: String,
        #[arg(long)]
        invariant: String,
        #[arg(long)]
        root_cause: String,
        #[arg(long)]
        test: Option<String>,
    },
    /// Print every lesson stored in this workspace.
    List {
        /// Only lessons with no invariant yet, such as the candidates a run recorded.
        #[arg(long)]
        candidates: bool,
    },
    /// Print lessons relevant to a text.
    Find { text: String },
    /// Copy lessons from another workspace's `.beast/beast.db`.
    Import { db: PathBuf },
    /// Write the invariant of a stored lesson, such as a candidate a run recorded. Only this text reaches a prompt.
    Promote {
        /// The lesson id, as `lessons list` prints it.
        id: String,
        #[arg(long)]
        invariant: String,
    },
}

#[derive(Subcommand)]
enum ModelAction {
    List,
    Route {
        #[arg(long, default_value = "standard")]
        profile: String,
        /// Drop models whose input price per million tokens, in micro-dollars, is above this.
        #[arg(long)]
        max_input_price: Option<u64>,
        /// The request carries an image: drop cards that do not declare vision.
        #[arg(long)]
        needs_vision: bool,
        /// The request needs the provider's native structured output: drop cards that do not declare it.
        #[arg(long)]
        needs_native_structured_output: bool,
    },
    /// Print the context windows in a model catalog file. Rows are offline, never live limits.
    Limits {
        file: PathBuf,
    },
    /// GET a Gemini, Bedrock, or Hugging Face shaped reply from a loopback URL and print its text.
    /// Any other host is refused before a socket opens. This is not a live provider.
    Native {
        /// gemini, bedrock, or huggingface.
        kind: String,
        /// http://127.0.0.1:PORT/... or http://localhost:PORT/...
        url: String,
    },
}

#[derive(Subcommand)]
enum IntentAction {
    /// Show what changed between two intent versions (default: 1 and the latest): the instructions added or removed, the paths they name, the acceptance criteria. Stored data; no model.
    Diff { session: String, from: Option<usize>, to: Option<usize> },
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
        Commands::Init { contract, provider, model, disable_mock } => {
            let mut application = App::init(&workspace)?;
            if let (Some(provider), Some(model)) = (provider, model) {
                let provider = provider.trim().to_ascii_lowercase();
                let model = model.trim().to_string();
                if provider.is_empty() || model.is_empty() {
                    return Err(beast_kernel::BeastError::Invalid(
                        "--provider and --model must not be empty".into(),
                    ));
                }
                if disable_mock && provider == "mock" {
                    return Err(beast_kernel::BeastError::Invalid(
                        "--disable-mock needs a real provider, not `mock`".into(),
                    ));
                }
                application.config.provider = provider;
                application.config.model = model;
                application.config.allow_mock = !disable_mock;
                application.config.save(&workspace)?;
            }
            let template =
                contract.map(|kind| App::write_contract_template(&workspace, &kind)).transpose()?;
            print_value(
                cli.json,
                &serde_json::json!({
                    "workspace": workspace,
                    "provider": application.config.provider,
                    "model": application.config.model,
                    "allow_mock": application.config.allow_mock,
                    "contract": template,
                }),
            );
            Ok(0)
        }
        Commands::Run {
            task,
            script,
            contract,
            provider,
            model,
            base_url,
            profile,
            isolated,
            test_command,
            image,
            schema,
            schema_name,
        } => {
            let mut request = scripted_request(task, script, contract)?;
            request.profile = profile.as_deref().map(parse_profile).transpose()?;
            request.test_command = test_command;
            request.images = image;
            request.response_schema = schema
                .map(|path| {
                    let (name, value) = read_schema_file(&path, schema_name)?;
                    Ok::<_, beast_kernel::BeastError>(beast_provider::ResponseSchema::new(
                        &name, value,
                    ))
                })
                .transpose()?;
            let report = if isolated {
                App::run_isolated(&workspace, request).await?
            } else {
                let mut application = App::open(&workspace)?;
                apply_model_flags(&mut application, provider, model, base_url);
                application.run(request).await?
            };
            print_report(cli.json, &report);
            debug_hint(&report);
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
            debug_hint(&report);
            Ok(exit_for_verdict(&report.verdict))
        }
        Commands::Chat { session, contract } => {
            let application = App::open(&workspace)?;
            chat(&application, session, contract, cli.json).await
        }
        Commands::Tui { session, contract, script, provider, model, base_url } => {
            let mut application = App::open(&workspace)?;
            apply_model_flags(&mut application, provider, model, base_url);
            chat_tui::run(&workspace, application, chat_tui::Options { session, contract, script })
                .await
        }
        Commands::Ask { prompt, image, schema, schema_name, strict, provider, model, base_url } => {
            let mut application = App::open(&workspace)?;
            apply_model_flags(&mut application, provider, model, base_url);
            let schema = schema.map(|path| read_schema_file(&path, schema_name)).transpose()?;
            let answer = application
                .ask(beast_runtime::AskRequest { prompt, images: image, schema, strict })
                .await?;
            print_value(cli.json, &answer);
            Ok(0)
        }
        Commands::Plan { task, profile, contract } => {
            let application = App::open(&workspace)?;
            let profile = profile.as_deref().map(parse_profile).transpose()?;
            let contract = contract.as_deref().map(load_contract_file).transpose()?;
            print_value(cli.json, &application.plan(&task, profile, contract.as_ref())?);
            Ok(0)
        }
        Commands::Tasks { action: None } => {
            let application = App::open(&workspace)?;
            let tasks = application.store.tasks_in_workspace(&workspace.display().to_string())?;
            print_value(cli.json, &tasks);
            Ok(0)
        }
        Commands::Tasks { action: Some(TasksAction::Plan { file }) } => {
            let application = App::open(&workspace)?;
            let graph = read_task_graph(&file, &workspace)?;
            let plan = application.plan_task_graph(&graph);
            if cli.json {
                print_value(true, &plan);
            } else {
                print_task_plan_text(&plan);
            }
            Ok(0)
        }
        Commands::Tasks { action: Some(TasksAction::Run { file }) } => {
            let application = App::open(&workspace)?;
            let graph = read_task_graph(&file, &workspace)?;
            let report = application.run_task_graph(&graph).await?;
            if cli.json {
                print_value(true, &report);
            } else {
                print_task_report_text(&report);
            }
            Ok(u8::from(!report.complete))
        }
        Commands::Tasks { action: Some(TasksAction::Status { session }) } => {
            let application = App::open(&workspace)?;
            let report = application.task_graph_status(&session)?;
            if cli.json {
                print_value(true, &report);
            } else {
                print_task_report_text(&report);
            }
            Ok(u8::from(!report.complete))
        }
        Commands::Memory { session, all } => {
            let application = App::open(&workspace)?;
            application.store.session(&session)?;
            print_value(cli.json, &application.store.memories(&session, all)?);
            Ok(0)
        }
        Commands::Hypotheses { session } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.hypotheses(&session)?);
            Ok(0)
        }
        Commands::Output { session, call } => {
            let application = App::open(&workspace)?;
            println!("{}", application.raw_output(&session, &call)?);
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
        Commands::Debug { session } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.debug_report(&session)?);
            Ok(0)
        }
        Commands::DebugScript { file } => {
            debug_script::debug_script_command(
                &workspace,
                debug_script::DebugScriptArgs { file, json: cli.json },
            )
            .await
        }
        Commands::Intent { action: Some(IntentAction::Diff { session, from, to }), .. } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.intent_diff(&session, from, to)?);
            Ok(0)
        }
        Commands::Intent { session, .. } => {
            let session = session.ok_or_else(|| {
                beast_kernel::BeastError::Invalid("intent needs a session id or `diff`".into())
            })?;
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.intent_report(&session)?);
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
        Commands::Plugins => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.plugins(&workspace)?);
            Ok(0)
        }
        Commands::App => match app_launch::launch(&workspace) {
            Ok(()) => Ok(0),
            Err(message) => {
                eprintln!("beast app: {message}");
                Ok(1)
            }
        },
        Commands::Skills => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.skills(&workspace)?);
            Ok(0)
        }
        Commands::Session { action: SessionAction::Show { id: session } } => {
            let application = App::open(&workspace)?;
            let row = application.store.session(&session)?;
            if row.parent_id.is_none() {
                print_value(cli.json, &row);
                return Ok(0);
            }
            // A fork is only as trustworthy as the session it was copied from.
            let parent = application.store.fork_parent_chain_ok(&session);
            print_value(
                cli.json,
                &serde_json::json!({
                    "session": row,
                    "parent_chain": match &parent {
                        Ok(()) => "intact".to_string(),
                        Err(error) => error.to_string(),
                    },
                }),
            );
            Ok(if parent.is_ok() { 0 } else { 5 })
        }
        Commands::Session { action: SessionAction::Import { file } } => {
            let application = App::open(&workspace)?;
            let value: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&file)?)
                    .map_err(|error| beast_kernel::BeastError::Invalid(error.to_string()))?;
            let id = application.store.import_session_export(&value)?;
            print_value(cli.json, &serde_json::json!({"session_id": id}));
            Ok(0)
        }
        Commands::Session { action: SessionAction::SetModel { id, model } } => {
            let application = App::open(&workspace)?;
            application.set_session_model(&id, &model)?;
            print_value(cli.json, &application.store.session(&id)?);
            Ok(0)
        }
        Commands::Contradict { memory, observation } => {
            let application = App::open(&workspace)?;
            application.store.contradict_memory(&memory, &beast_kernel::redact(&observation))?;
            print_value(cli.json, &serde_json::json!({"memory": memory, "state": "contradicted"}));
            Ok(0)
        }
        Commands::Lessons { action } => {
            let application = App::open(&workspace)?;
            match action {
                LessonAction::Add { signature, invariant, root_cause, test } => {
                    let lesson =
                        application.add_lesson(&signature, &invariant, &root_cause, test)?;
                    print_value(cli.json, &lesson);
                }
                LessonAction::List { candidates } => {
                    let mut lessons = application.store.lessons()?;
                    if candidates {
                        lessons.retain(|lesson| lesson.invariant_text.trim().is_empty());
                    }
                    print_value(cli.json, &lessons);
                }
                LessonAction::Find { text } => {
                    print_value(cli.json, &application.relevant_lessons(&text)?);
                }
                LessonAction::Promote { id, invariant } => {
                    let lesson = application.promote_lesson(&id, &invariant)?;
                    print_value(cli.json, &lesson);
                }
                LessonAction::Import { db } => {
                    let imported = application.import_lessons(&db)?;
                    print_value(cli.json, &serde_json::json!({"imported": imported}));
                }
            }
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
        Commands::Model {
            action:
                ModelAction::Route {
                    profile,
                    max_input_price,
                    needs_vision,
                    needs_native_structured_output,
                },
        } => {
            let application = App::open(&workspace)?;
            let decision = application.route_decision_requiring(
                parse_profile(&profile)?,
                512,
                max_input_price,
                beast_provider::RequiredCapabilities {
                    vision: needs_vision,
                    native_structured_output: needs_native_structured_output,
                    streaming: false,
                },
            )?;
            print_value(cli.json, &decision);
            Ok(0)
        }
        Commands::Model { action: ModelAction::Limits { file } } => {
            let application = App::open(&workspace)?;
            let rows = application.limit_rows(&std::fs::read_to_string(&file)?)?;
            print_value(cli.json, &rows);
            Ok(0)
        }
        Commands::Model { action: ModelAction::Native { kind, url } } => {
            let text = beast_provider::fetch_native_text(&url, &kind)
                .await
                .map_err(beast_kernel::BeastError::Invalid)?;
            print_value(
                cli.json,
                &serde_json::json!({"kind": kind, "text": beast_kernel::redact(&text), "live": false}),
            );
            Ok(0)
        }
        Commands::Agents => {
            let application = App::open(&workspace)?;
            let report =
                beast_runtime::agents_report(&application.store, &workspace, &application.config)?;
            if cli.json {
                print_value(true, &report);
            } else {
                print_agents_text(&report);
            }
            Ok(0)
        }
        Commands::Tools { profile } => {
            let profile = parse_profile(&profile)?;
            print_value(cli.json, &visible_tool_names(&profile));
            Ok(0)
        }
        Commands::Context { session } => {
            let application = App::open(&workspace)?;
            print_value(cli.json, &application.context_report(&session)?);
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
            let checkpoint = match checkpoint {
                Some(id) => id,
                None => application.store.latest_checkpoint(&session)?.ok_or_else(|| {
                    beast_kernel::BeastError::NotFound(format!(
                        "session {session} has no checkpoint"
                    ))
                })?,
            };
            let files = application.restore(&session, &checkpoint, &workspace)?;
            print_value(cli.json, &files);
            Ok(0)
        }
        Commands::Workers { action: Some(action), .. } => {
            worker::worker_command(&workspace, action, cli.json).await
        }
        Commands::Workers { session, command, action: None } => {
            let (Some(session), Some(command)) = (session, command) else {
                return Err(beast_kernel::BeastError::Invalid(
                    "give a session and --command, or one of serve, register, list, remove, submit, jobs, cancel, apply"
                        .into(),
                ));
            };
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
        Commands::Verify { contract, session, diff, baseline_failures, current_failures } => {
            // A stored session supplies what its run was verified with: the bound contract,
            // the intent record, the failure sets and the change. Flags given here replace them.
            let stored = session
                .as_deref()
                .map(|id| App::open(&workspace)?.session_verification(id))
                .transpose()?;
            let intent = stored.as_ref().map(|stored| stored.intent.clone());
            let contract = match contract {
                Some(file) => {
                    // The workspace's standing contracts are checked with the file's.
                    let standing = beast_verify::load_standing_contracts(&workspace)
                        .map_err(beast_kernel::BeastError::Invalid)?;
                    beast_verify::with_standing(Some(load_contract_file(&file)?), standing)
                }
                None => stored.as_ref().and_then(|stored| stored.contract.clone()),
            };
            let loaded = contract.ok_or_else(|| {
                beast_kernel::BeastError::Invalid(if session.is_some() {
                    "the session was not bound to a contract; pass --contract".into()
                } else {
                    "no contract to verify".into()
                })
            })?;
            let diff = match diff {
                Some(path) => Some(std::fs::read_to_string(path)?),
                None => stored.as_ref().and_then(|stored| stored.diff.clone()),
            };
            let (stored_baseline, stored_current) = stored
                .as_ref()
                .map(|stored| (stored.baseline_failures.clone(), stored.current_failures.clone()))
                .unwrap_or_default();
            let baseline_failures =
                if baseline_failures.is_empty() { stored_baseline } else { baseline_failures };
            let current_failures =
                if current_failures.is_empty() { stored_current } else { current_failures };
            // Command requirements run through the guarded shell path under the
            // workspace's policy, as `beast run` runs a command.
            // A workspace that was never initialized has the default policy.
            let config = if workspace.join(".beast/config.toml").exists() {
                beast_runtime::BeastConfig::load(&workspace)?
            } else {
                beast_runtime::BeastConfig::for_workspace(&workspace)
            };
            let runner = config.command_runner(config.policy_for(&workspace));
            let request = beast_verify::VerifyRequest {
                commands: Some(&runner),
                contract: &loaded,
                workspace: &workspace,
                baseline_failures: &baseline_failures,
                current_failures: &current_failures,
                diff: diff.as_deref(),
                intent: intent.as_ref(),
            };
            let outcome = match diff.as_deref() {
                Some(diff) => beast_verify::verify_with_counterfactual(
                    request,
                    &baseline_failures,
                    &current_failures,
                    diff,
                ),
                None => beast_verify::verify(request),
            };
            let counterfactual = diff.as_deref().map(|diff| {
                let class =
                    beast_verify::counterfactual_class(&baseline_failures, &current_failures, diff);
                serde_json::json!({
                    "class": class,
                    "advisory_only": beast_verify::counterfactual_is_not_a_verdict(class),
                })
            });
            print_value(
                cli.json,
                &serde_json::json!({
                    "verdict": outcome.verdict.to_string(),
                    // Where the change checked came from, when a session was named.
                    "session": stored.as_ref().map(|stored| serde_json::json!({
                        "id": session,
                        "change_source": stored.diff_source,
                    })),
                    "checks": outcome.checks,
                    "cheating": outcome.cheating,
                    // How the failure sets moved against the diff. Never an accepting value.
                    "counterfactual": counterfactual,
                    // A text scan of the diff. It informs the reader and is not part of the verdict.
                    "added_tests_without_assertions": diff
                        .as_deref()
                        .map(beast_verify::added_tests_without_assertions)
                        .unwrap_or_default(),
                }),
            );
            Ok(exit_for_verdict(&outcome.verdict))
        }
        Commands::Test { command, baseline, write_baseline } => {
            run_tests(cli.json, &workspace, command, baseline, write_baseline)
        }
        Commands::Review { base, diff } => review(cli.json, &workspace, base, diff),
        Commands::Eval { dataset, version, license, program, args } => {
            let mut command = std::process::Command::new(&program);
            command.args(&args).current_dir(&workspace);
            let plan = beast_verify::eval_gate(&dataset, &version, &license, &mut command)
                .map_err(beast_kernel::BeastError::Invalid)?;
            print_value(
                cli.json,
                &serde_json::json!({
                    "dataset": dataset,
                    "ran": plan.ran,
                    "official_score": null,
                    "note": "official datasets are not downloaded, run, or scored",
                }),
            );
            Ok(u8::from(dataset == "local-fixture" && !plan.ran))
        }
        Commands::Benchmark => {
            let report = run_benchmark();
            print_value(cli.json, &report);
            Ok(0)
        }
        Commands::Bench { action } => bench_command(&workspace, cli.json, action).await,
        Commands::Improve { action } => improve_command(&workspace, cli.json, action).await,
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
        Commands::Mission { session, keys, interactive, find, timeline } => {
            let application = App::open(&workspace)?;
            let cockpit = application.cockpit(&session)?;
            if let Some(query) = find {
                println!("{}", mission::render_find(&cockpit, &query));
                return Ok(0);
            }
            if let Some(mut selected) = timeline {
                for key in keys.as_deref().unwrap_or("").chars() {
                    if key == 'j' || key == 'k' {
                        selected = beast_tui::timeline_selection(
                            cockpit.events.len(),
                            selected,
                            key == 'j',
                        );
                    }
                }
                println!("{}", mission::render_timeline(&cockpit, selected));
                return Ok(0);
            }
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
        Commands::Watch { session, plain, json_lines, interval_ms, timeout_secs } => {
            let format = if json_lines {
                Some(beast_tui::LineFormat::JsonLines)
            } else {
                plain.then_some(beast_tui::LineFormat::Plain)
            };
            mission::run_watch(
                &workspace,
                mission::WatchArgs {
                    session,
                    format,
                    interval: std::time::Duration::from_millis(interval_ms),
                    timeout: timeout_secs.map(std::time::Duration::from_secs),
                },
            )
        }
        Commands::Graph { importers, impact, cycles, definitions } => {
            let index = beast_runtime::index_workspace(&workspace)?;
            print_index_notes(&index);
            if let Some(target) = importers {
                print_value(cli.json, &beast_index::importers_of(&index, &target));
            } else if let Some(file) = impact {
                print_value(cli.json, &beast_index::impact(&index, &file));
            } else if cycles {
                print_value(cli.json, &beast_index::import_cycles(&index));
            } else if let Some(name) = definitions {
                print_value(cli.json, &beast_index::definitions_named(&index, &name));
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
        Commands::Sbom { licenses, all } => {
            let scope = sbom_scope(all);
            let bom = if licenses {
                beast_runtime::sbom_with_licenses(&workspace, scope)?
            } else {
                beast_runtime::sbom(&workspace, scope)?
            };
            println!("{}", serde_json::to_string_pretty(&bom).unwrap_or_default());
            Ok(0)
        }
        Commands::Package { out, binary, target, licenses, all, verify } => {
            if let Some(dir) = verify {
                let files = beast_runtime::package_verify(&dir)?;
                print_value(cli.json, &serde_json::json!({"verified": files}));
                return Ok(0);
            }
            let binary = match binary {
                Some(path) => path,
                None => {
                    if cfg!(debug_assertions) {
                        eprintln!(
                            "beast: warning: this is a debug build; packaging it. \
                             Run `cargo build --release` and package that binary"
                        );
                    }
                    std::env::current_exe()?
                }
            };
            let target = target.unwrap_or_else(|| beast_runtime::BUILD_TARGET.to_string());
            let report = beast_runtime::package(&beast_runtime::PackageOptions {
                workspace: &workspace,
                binary: &binary,
                out_dir: &out,
                target: &target,
                licenses,
                scope: sbom_scope(all),
            })?;
            print_value(cli.json, &report);
            Ok(0)
        }
        Commands::Search { query } => search_workspace(&workspace, &query),
        Commands::Callers { name } => callers_command(&workspace, &name),
        Commands::CodeSearch { task, limit } => code_search_command(&workspace, &task, limit),
        Commands::TestsFor { files } => tests_for_command(&workspace, &files, cli.json),
        Commands::Reduce { needle } => reduce_command(&needle),
        Commands::Gaps { file } => gaps_command(&workspace, &file),
        Commands::Fingerprint { spec, record, against, suggest, overwrite } => {
            fingerprint_command(&workspace, &spec, record, against, suggest, overwrite, cli.json)
        }
        Commands::Compete {
            test_command,
            jobs,
            stop_at_first_verified,
            repeat,
            combine,
            sandbox,
            timeout_secs,
            worker,
            secret,
            allow_non_loopback,
            diffs,
        } => {
            let options = beast_runtime::CompeteOptions {
                jobs,
                stop_at_first_verified,
                repeat: repeat as usize,
                combine,
                sandbox,
                timeout: std::time::Duration::from_secs(timeout_secs),
            };
            let remote = match worker {
                Some(id) => Some((id, secret.load()?, allow_non_loopback)),
                None if secret.given() || allow_non_loopback => {
                    return Err(beast_kernel::BeastError::Invalid(
                        "--secret-file, --secret-env and --allow-non-loopback go with --worker"
                            .into(),
                    ))
                }
                None => None,
            };
            compete_command(&workspace, &test_command, &options, remote, &diffs, cli.json)
        }
        Commands::Conflicts { diffs } => conflicts_command(&workspace, &diffs, cli.json),
        Commands::Merge {
            base,
            ours,
            theirs,
            write_to,
            branch,
            verify,
            test_command,
            timeout_secs,
            contract,
        } => {
            let timeout_secs = timeout_secs.unwrap_or(600);
            let args = merge::MergeArgs {
                contract,
                base,
                ours,
                theirs,
                write_to,
                branch,
                verify,
                test_command,
                timeout_secs,
                json: cli.json,
            };
            merge::merge_command(&workspace, &args)
        }
        Commands::Bisect {
            good,
            bad,
            test_command,
            timeout_secs,
            descend_merges,
            record_session,
        } => {
            let args = bisect::BisectArgs {
                good,
                bad,
                test_command,
                timeout_secs,
                descend_merges,
                record_session,
                json: cli.json,
            };
            bisect::bisect_command(&workspace, args).await
        }
        Commands::Mutate { file, test_command, max, timeout_secs } => {
            let args = mutate::MutateArgs { file, test_command, max, timeout_secs, json: cli.json };
            mutate::mutate_command(&workspace, args).await
        }
        Commands::Contracts => {
            let violations = beast_runtime::check_architecture(&workspace)?;
            for name in beast_runtime::unmatched_architecture_rules(&workspace)? {
                eprintln!("note: the rule for '{name}' checks nothing: no crate declares that package name");
            }
            print_value(cli.json, &violations);
            Ok(u8::from(!violations.is_empty()))
        }
        Commands::Genome { action: GenomeAction::Snapshot { overwrite } } => {
            let info = beast_runtime::genome_snapshot(&workspace, overwrite)?;
            print_value(cli.json, &info);
            Ok(0)
        }
        Commands::Genome { action: GenomeAction::Drift } => {
            let drift = beast_runtime::genome_drift(&workspace)?;
            if cli.json {
                print_value(true, &drift);
            } else {
                println!("{}", drift.render());
            }
            Ok(u8::from(!drift.is_clean()))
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
        Commands::McpCall { program, server, args, tool, arguments } => {
            let policy = mcp_serve::load_policy(&workspace)?;
            let (program, args, env) = mcp_target(&workspace, &policy, program, server, args)?;
            let call = beast_runtime::mcp_call_tool_with_env(
                &program, &args, &env, &policy, &tool, &arguments,
            )?;
            print_value(
                cli.json,
                &serde_json::json!({
                    "denied": call.denied,
                    "reason": call.reason,
                    "result": call.result,
                }),
            );
            Ok(u8::from(call.denied) * 3)
        }
        Commands::McpTools { program, server, args } => {
            let policy = mcp_serve::load_policy(&workspace)?;
            let (program, args, env) = mcp_target(&workspace, &policy, program, server, args)?;
            print_value(cli.json, &beast_runtime::mcp_list_tools_with_env(&program, &args, &env)?);
            Ok(0)
        }
        Commands::Ext { action } => ext_command(&workspace, cli.json, action),
        Commands::Acp => {
            let policy = mcp_serve::load_policy(&workspace)?;
            let mut state = beast_runtime::AcpState::default();
            serve_stdio_lines(|line| beast_runtime::handle_acp_request(line, &mut state, &policy))
        }
        Commands::Experiment { action } => experiment_command(&workspace, cli.json, action),
        Commands::Lsp => {
            Ok(beast_runtime::serve_lsp(io::stdin().lock(), io::stdout().lock(), &workspace)?)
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
/// `--all` lists the whole lockfile; the default lists what the binary links.
fn sbom_scope(all: bool) -> beast_runtime::SbomScope {
    if all {
        beast_runtime::SbomScope::All
    } else {
        beast_runtime::SbomScope::Shipped
    }
}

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

/// Print `callers_of` hits, one per line: bare calls, then path calls and
/// method calls, each labelled with its form.
///
/// An empty name is rejected before the workspace is indexed.
/// A name with no recorded call site prints `(none)`.
/// `beast conflicts`: apply diffs in order to a scratch copy and report collisions.
fn conflicts_command(workspace: &Path, diffs: &[PathBuf], json: bool) -> beast_kernel::Result<u8> {
    let mut batch = Vec::new();
    for path in diffs {
        let full = workspace.join(path);
        let diff = std::fs::read_to_string(&full).map_err(|error| {
            beast_kernel::BeastError::Invalid(format!("{}: {error}", full.display()))
        })?;
        let name = path.file_stem().and_then(|stem| stem.to_str()).unwrap_or("diff");
        batch.push(beast_runtime::CompeteCandidate { name: name.to_string(), diff });
    }
    let config = beast_runtime::BeastConfig::load(workspace)?;
    let report = beast_runtime::conflicts(workspace, &config, &batch)?;
    if json {
        print_value(true, &report);
    } else {
        println!("base {}", report.base_revision);
        for step in &report.steps {
            let state = match &step.apply_error {
                None => "applies".to_string(),
                Some(error) => format!("does not apply after the earlier ones: {error}"),
            };
            println!("- {}: {state} ({})", step.name, step.touches.join(", "));
        }
        for pair in &report.overlaps {
            println!("overlap: {} and {} both touch {}", pair.a, pair.b, pair.shared.join(", "));
        }
        println!("{}", if report.clean { "clean" } else { "not clean" });
        println!("{}", report.note);
    }
    Ok(u8::from(!report.clean))
}

/// `beast compete`: rank candidate diffs by what a test command says in a worktree of each.
fn compete_command(
    workspace: &Path,
    test_command: &str,
    options: &beast_runtime::CompeteOptions,
    remote: Option<(String, beast_runtime::dist::Secret, bool)>,
    diffs: &[PathBuf],
    json: bool,
) -> beast_kernel::Result<u8> {
    let mut candidates = Vec::new();
    for path in diffs {
        let full = workspace.join(path);
        let diff = std::fs::read_to_string(&full).map_err(|error| {
            beast_kernel::BeastError::Invalid(format!("{}: {error}", full.display()))
        })?;
        let name = path.file_stem().and_then(|stem| stem.to_str()).unwrap_or("candidate");
        candidates.push(beast_runtime::CompeteCandidate { name: name.to_string(), diff });
    }
    let config = beast_runtime::BeastConfig::load(workspace)?;
    let report = match remote {
        None => beast_runtime::compete_with_options(
            workspace,
            &config,
            &candidates,
            test_command,
            options,
        )?,
        Some((worker, secret, allow_non_loopback)) => {
            let application = beast_runtime::App::open(workspace)?;
            beast_runtime::compete_on_worker(
                workspace,
                &config,
                &candidates,
                test_command,
                options,
                &beast_runtime::RemoteTests {
                    store: &application.store,
                    worker: &worker,
                    secret: &secret,
                    allow_non_loopback,
                    wait: std::time::Duration::from_secs(600)
                        .max(options.timeout + std::time::Duration::from_secs(60)),
                },
            )?
        }
    };
    if json {
        print_value(true, &report);
    } else {
        use beast_runtime::CandidateStatus;
        println!("base {} (exit {:?})", report.base_revision, report.base_exit_code);
        for result in &report.ranking {
            let state = match result.status {
                CandidateStatus::Verified => "verified".to_string(),
                CandidateStatus::Flaky => format!(
                    "flaky: {} run(s) did not agree (exit codes {:?}), not verified",
                    result.runs, result.run_exit_codes
                ),
                CandidateStatus::NotApplied => {
                    format!("did not apply: {}", result.apply_error.as_deref().unwrap_or("?"))
                }
                CandidateStatus::Cancelled => {
                    "cancelled: another candidate verified first (not a failure)".to_string()
                }
                CandidateStatus::Skipped => {
                    "skipped: another candidate verified first (not run)".to_string()
                }
                CandidateStatus::Failed if result.timed_out => {
                    "failed: the test command was killed at the time limit".to_string()
                }
                CandidateStatus::Failed => format!(
                    "exit {:?}, {} new failure(s)",
                    result.exit_code,
                    result.new_failures.len()
                ),
            };
            let time = result.duration_ms.map(|ms| format!(", {ms} ms")).unwrap_or_default();
            println!(
                "- {}: {state} (+{} -{} in {} file(s){time})",
                result.name,
                result.lines_added,
                result.lines_removed,
                result.files.len()
            );
        }
        match &report.winner {
            Some(name) => println!("winner: {name}"),
            None => println!("no candidate was verified"),
        }
        let check = &report.merge_check;
        if let Some(error) = &check.error {
            println!("merge check did not run: {error}");
        }
        for item in &check.unchecked {
            println!("merge check: {} was not merged: {}", item.name, item.reason);
        }
        // A conflict means two things: parts of one change that cannot be combined, or
        // alternatives for one job, of which only one can be applied.
        let role = if report.combine {
            "parts of one change that cannot be combined"
        } else {
            "alternatives: they edit the same region, so only one can be applied"
        };
        for pair in &check.pairs {
            if pair.clean {
                println!(
                    "merge check: {} and {} both change {} and can be merged as text",
                    pair.a,
                    pair.b,
                    pair.files.join(", ")
                );
            }
            for found in &pair.conflicts {
                let place = found.symbol.as_deref().map_or("the same lines", |name| name);
                println!(
                    "merge check: {} and {} conflict in {} ({}, {place}): {role}",
                    pair.a, pair.b, found.file, found.kind
                );
            }
        }
        if let Some(why) = &report.blocked {
            println!("blocked by [agents] block_on_merge_conflict: {why}");
        } else if config.agents.block_on_merge_conflict
            && !report.combine
            && check.pairs.iter().any(|pair| !pair.clean)
        {
            println!(
                "block_on_merge_conflict is on and did not block: the candidates are \
                 alternatives (pass --combine when they are parts of one change)"
            );
        }
        println!("{}", report.note);
    }
    Ok(u8::from(report.winner.is_none() || report.blocked.is_some()))
}

/// `beast fingerprint`: record a reference, compare two commands, or check one against a record.
fn fingerprint_command(
    workspace: &Path,
    spec_path: &Path,
    record: Option<String>,
    against: Option<String>,
    suggest: bool,
    overwrite: bool,
    json: bool,
) -> beast_kernel::Result<u8> {
    let path = workspace.join(spec_path);
    let text = std::fs::read_to_string(&path).map_err(|error| {
        beast_kernel::BeastError::Invalid(format!("{}: {error}", path.display()))
    })?;
    let spec = beast_runtime::FingerprintSpec::from_toml(&text)?;
    if let Some(name) = record {
        let stored = beast_runtime::fingerprint_record(&spec, workspace, &name)?;
        let written = beast_runtime::fingerprint_save(workspace, &stored, overwrite)?;
        print_value(
            json,
            &serde_json::json!({
                "recorded": written.display().to_string(),
                "cases": stored.observations.len(),
                "note": "what the reference showed, not what is required",
            }),
        );
        return Ok(0);
    }
    let (report, baseline) = match against {
        Some(name) => {
            let stored = beast_runtime::fingerprint_load(workspace, &name)?;
            (beast_runtime::fingerprint_check(&spec, workspace, &stored)?, None)
        }
        None => (
            beast_runtime::fingerprint_compare(&spec, workspace)?,
            suggest
                .then(|| beast_runtime::fingerprint_observe_reference(&spec, workspace))
                .transpose()?,
        ),
    };
    let suggestions =
        baseline.map(|seen| beast_runtime::fingerprint_suggested_cases(&spec, &seen, &report));
    if json {
        print_value(
            true,
            &serde_json::json!({
                "cases": report.cases,
                "diverged": report.diverged(),
                "divergences": report.divergences,
                "suggested_cases": suggestions,
            }),
        );
    } else {
        println!(
            "{} case(s), {}",
            report.cases,
            if report.diverged() { "the candidate differs" } else { "no difference" }
        );
        for divergence in &report.divergences {
            println!(
                "- {} {} ({}): {}",
                divergence.case, divergence.channel, divergence.against, divergence.detail
            );
        }
        if let Some(text) = suggestions.filter(|text| !text.is_empty()) {
            println!("\n{text}");
        }
    }
    Ok(u8::from(report.diverged()))
}

/// Print what the index decided on its own (a Rust `use` or `mod` skipped or
/// kept under `#[cfg]`) to stderr, one line each, so stdout stays the answer.
fn print_index_notes(index: &beast_index::CodeIndex) {
    for note in &index.notes {
        eprintln!("note: {note}");
    }
}

fn callers_command(workspace: &Path, name: &str) -> beast_kernel::Result<u8> {
    if name.is_empty() {
        return Err(beast_kernel::BeastError::Invalid("callers name must not be empty".into()));
    }
    let index = beast_runtime::index_workspace(workspace)?;
    print_index_notes(&index);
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

/// `beast code-search`: print the definitions whose names, paths, or comments
/// best share words with `task`, each with its score parts. A task with no
/// searchable word is rejected; no hit prints `(none)`.
fn code_search_command(workspace: &Path, task: &str, limit: usize) -> beast_kernel::Result<u8> {
    if limit == 0 {
        return Err(beast_kernel::BeastError::Invalid(
            "code-search --limit must be at least 1".into(),
        ));
    }
    let lines = beast_runtime::code_search(workspace, task, limit)?;
    if lines.is_empty() {
        println!("(none)");
    }
    for line in lines {
        println!("{line}");
    }
    Ok(0)
}

const TESTS_FOR_CAVEAT: &str = "note: static, name-based selection from the symbol index; a method-call match is by name only, because the receiver's type is unknown; it can miss tests reached through helpers, non-standard macros, dynamic dispatch, or reflection, and is not a substitute for the full suite";

/// Print `beast_index::tests_affected` for `files`, or for the files git lists
/// as changed when `files` is empty. Each file is jailed to the workspace. No
/// selected test still exits 0 and says so. With `--json` the caveat goes to
/// stderr so stdout stays one JSON value.
fn tests_for_command(workspace: &Path, files: &[PathBuf], json: bool) -> beast_kernel::Result<u8> {
    let changed = if files.is_empty() {
        beast_tools::dirty_paths(workspace).ok_or_else(|| {
            beast_kernel::BeastError::Invalid(
                "could not list changed files with git status (not a git repository, git missing, or too many changes); pass the files instead".into(),
            )
        })?
    } else {
        let mut relative = Vec::new();
        for file in files {
            let resolved = file_in_workspace(workspace, file)?;
            let inside = resolved.strip_prefix(workspace).unwrap_or(&resolved);
            relative.push(inside.to_string_lossy().replace('\\', "/"));
        }
        relative
    };
    let index = beast_runtime::index_workspace(workspace)?;
    print_index_notes(&index);
    let hits = beast_index::tests_affected(&index, &changed);
    if json {
        eprintln!("{TESTS_FOR_CAVEAT}");
        print_value(true, &serde_json::json!({ "changed": changed, "tests": hits }));
        return Ok(0);
    }
    println!("{TESTS_FOR_CAVEAT}");
    if changed.is_empty() {
        println!("no changed files");
    }
    if hits.is_empty() {
        println!("no affected tests found");
        return Ok(0);
    }
    for hit in hits {
        let test = hit.function.as_deref().map_or_else(
            || hit.path.clone(),
            |function| format!("{}:{} {function}", hit.path, hit.line),
        );
        let strength = if hit.rule.direct() { "direct" } else { "inferred" };
        println!("{test}  [{strength}] {}", hit.reason);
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
    if beast_verify::mined_assertions_are_not_a_verdict(&source) {
        let mined = beast_verify::mine_assertions(&source).len();
        eprintln!("note: {mined} assertion(s) found in the file; counting them is not a verdict");
    }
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
/// absolute path is resolved first and then compared, so one that reaches the
/// workspace through a symlink (macOS `/var` is `/private/var`) is accepted
/// and one that resolves outside it is refused.
fn file_in_workspace(workspace: &Path, file: &Path) -> beast_kernel::Result<PathBuf> {
    if path_has_parent(file) {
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

async fn bench_command(
    workspace: &Path,
    json: bool,
    action: BenchAction,
) -> beast_kernel::Result<u8> {
    match action {
        BenchAction::Run {
            suite,
            live,
            repeat,
            out,
            ablate,
            keep_workspaces,
            require_all_pass,
        } => {
            let ablations = beast_runtime::parse_ablations(&ablate)?;
            let loaded = beast_runtime::load_suite(&suite)?;
            // Refuse a protected results path before spending anything.
            let out = out.unwrap_or_else(|| {
                workspace.join(".beast/bench").join(format!(
                    "{}-{}.json",
                    loaded.id,
                    beast_kernel::now_ms()
                ))
            });
            if let Some(reason) = beast_runtime::results_path_refusal(&out) {
                return Err(beast_kernel::BeastError::Protected(format!(
                    "{}: {reason}",
                    out.display()
                )));
            }
            let options = beast_runtime::BenchOptions { live, repeat, ablations, keep_workspaces };
            let results = beast_runtime::run_suite(&loaded, &options, workspace).await?;
            beast_runtime::write_results(&out, &results)?;
            if json {
                print_value(true, &results);
                eprintln!("results written to {}", out.display());
            } else {
                println!("{}", beast_runtime::render_summary(&results));
                println!();
                println!("results written to {}", out.display());
            }
            Ok(u8::from(require_all_pass && results.summary.passed != results.summary.runs))
        }
        BenchAction::Compare { left, right } => {
            let comparison = beast_runtime::compare_results(
                &beast_runtime::read_results(&left)?,
                &beast_runtime::read_results(&right)?,
            )?;
            if json {
                print_value(true, &comparison);
            } else {
                println!("{}", beast_runtime::render_comparison(&comparison));
            }
            Ok(0)
        }
    }
}

async fn improve_command(
    workspace: &Path,
    json: bool,
    action: ImproveAction,
) -> beast_kernel::Result<u8> {
    let (train, validate, param, repeat, min_gain, apply, out) = match action {
        ImproveAction::Sweep { train, validate, param, repeat, min_gain, apply, out } => {
            (train, validate, param, repeat, min_gain, apply, out)
        }
        ImproveAction::Revert { session } => {
            let reverted = beast_runtime::revert_config_improvement(workspace, &session)?;
            if json {
                print_value(true, &reverted);
            } else {
                for change in &reverted.changes {
                    println!(
                        "restored in {}: {} {} -> {}",
                        reverted.path, change.key, change.to, change.from
                    );
                }
                println!("recorded as event config_revert in session {}", reverted.session_id);
            }
            return Ok(0);
        }
    };
    let params = beast_runtime::parse_sweep_params(&param)?;
    // `--apply` needs a config to improve; say so before spending any run.
    if apply && !workspace.join(beast_runtime::IMPROVABLE_CONFIG).is_file() {
        return Err(beast_kernel::BeastError::Invalid(format!(
            "--apply needs {} in the workspace; run `beast init` first",
            beast_runtime::IMPROVABLE_CONFIG
        )));
    }
    let options = beast_runtime::SweepOptions { repeat, min_gain, report_path: out.clone() };
    let report = beast_runtime::run_sweep(workspace, &train, &validate, &params, &options).await?;
    // The report is printed before --apply is tried, so a refusal still shows its reasons.
    let applied = if apply {
        match beast_runtime::apply_sweep_winner(workspace, &report) {
            Ok(applied) => Some(applied),
            Err(error) => {
                if json {
                    print_value(true, &serde_json::json!({ "report": report, "applied": null }));
                } else {
                    println!("{}", beast_runtime::render_sweep(&report));
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    if json {
        print_value(true, &serde_json::json!({ "report": report, "applied": applied }));
    } else {
        println!("{}", beast_runtime::render_sweep(&report));
        if let Some(applied) = &applied {
            println!();
            for change in &applied.changes {
                println!(
                    "applied to {}: {} {} -> {}",
                    applied.path, change.key, change.from, change.to
                );
            }
            println!("recorded as event config_improvement in session {}", applied.session_id);
        } else {
            println!();
            println!(
                "nothing was written to the workspace (pass --apply to write a proposed change)"
            );
        }
        if let Some(out) = &out {
            println!("report written to {}", out.display());
        }
    }
    Ok(0)
}

/// The program, arguments and environment of an MCP server named on the
/// command line or in `.beast/mcp.toml`.
fn mcp_target(
    workspace: &Path,
    policy: &beast_kernel::Policy,
    program: Option<String>,
    server: Option<String>,
    args: Vec<String>,
) -> beast_kernel::Result<(String, Vec<String>, std::collections::BTreeMap<String, String>)> {
    match (program, server) {
        (_, Some(name)) => {
            let require = BeastConfig::load(workspace)
                .map(|config| config.extensions.require_signature)
                .unwrap_or(false);
            let entry = beast_runtime::mcp_server_for(workspace, require, policy, &name)?;
            Ok((entry.program, entry.args, entry.env))
        }
        (Some(program), None) => Ok((program, args, std::collections::BTreeMap::new())),
        (None, None) => Err(beast_kernel::BeastError::Invalid("give --program or --server".into())),
    }
}

#[derive(Subcommand)]
enum ExtAction {
    /// Write a new private key (mode 600) and print its public key.
    Keygen {
        /// Where to write the private key. An existing file is not overwritten.
        #[arg(long)]
        out: PathBuf,
    },
    /// Write `<manifest>.sig`, dated today (UTC). The private key comes from a
    /// mode-600 file or from an environment variable you name, never from the
    /// command line. A key's expiry is judged on the signing day.
    Sign {
        manifest: PathBuf,
        #[arg(long, conflicts_with = "key_env", required_unless_present = "key_env")]
        key_file: Option<PathBuf>,
        /// The NAME of an environment variable that holds the private key.
        #[arg(long)]
        key_env: Option<String>,
        /// hooks, mcp, filters, plugins, skills, or revocations. Inferred from the
        /// path when omitted (never for a revocation feed; use `revoke-export`).
        #[arg(long)]
        kind: Option<String>,
    },
    /// Check a manifest's signature against the trust list. Exits 1 unless it is good and trusted.
    Verify {
        manifest: PathBuf,
        #[arg(long)]
        kind: Option<String>,
        /// Trust only this public key (hex) instead of the trust list.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Add a public key (hex, or a file holding it) to `.beast/trust/`.
    Trust {
        key: String,
        #[arg(long, default_value = "")]
        label: String,
        /// Trust the key through this day (YYYY-MM-DD, UTC). A manifest signed
        /// on a later day is refused; one signed with `beast ext sign` on or
        /// before it stays trusted. An undated signature is judged on today.
        #[arg(long)]
        expires: Option<String>,
    },
    /// Trust a new key and mark a trusted one as rotated out: a manifest the old
    /// key signed is refused, and the reason names the new key.
    Rotate {
        /// The key being replaced: its id or public key.
        old: String,
        /// The new public key (hex, or a file holding it).
        new: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        expires: Option<String>,
    },
    /// Remove a key from the trust list by id or public key.
    Untrust { key: String },
    /// Revoke a key by id or public key: a signature by it is refused from now
    /// on, even if the key is in the trust list. Recorded in `.beast/trust/revoked.json`.
    Revoke {
        key: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Revoke one manifest, signed or not: it is refused from now on, even with
    /// `require_signature` off. Editing it makes it a different manifest.
    RevokeManifest {
        manifest: PathBuf,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Merge an offline revocation feed (a JSON file you downloaded, with
    /// `revoked` key ids and `manifests` digests) into `.beast/trust/revoked.json`.
    /// Only adds; a malformed feed is refused whole. The feed's signature
    /// (`<file>.sig`, from `revoke-export`) is checked against the trust list:
    /// with `[extensions] require_signature = true` an unsigned or tampered feed,
    /// or one by an untrusted key, is refused; with it off an unsigned feed is
    /// merged but a bad signature or a revoked signing key still refuses it.
    RevokeImport { file: PathBuf },
    /// Write this workspace's revocation list to `out` as a feed and sign it
    /// (`<out>.sig`, kind `revocations`, dated today) so another workspace that
    /// trusts the key can run `revoke-import`. The private key comes from a
    /// mode-600 file or from an environment variable you name.
    RevokeExport {
        out: PathBuf,
        #[arg(long, conflicts_with = "key_env", required_unless_present = "key_env")]
        key_file: Option<PathBuf>,
        /// The NAME of an environment variable that holds the private key.
        #[arg(long)]
        key_env: Option<String>,
    },
    /// List trusted keys and the signature state of each manifest.
    List,
    /// Convert a `.mcp.json` file to `.beast/mcp.toml` entries. Shows a preview
    /// unless `--write` is given. Secret-looking environment values are skipped.
    Import {
        file: PathBuf,
        #[arg(long)]
        write: bool,
    },
}

fn ext_command(workspace: &Path, json: bool, action: ExtAction) -> beast_kernel::Result<u8> {
    use beast_kernel::BeastError;
    use beast_runtime::ManifestKind;
    let kind_of = |kind: Option<String>| kind.as_deref().map(ManifestKind::parse).transpose();
    match action {
        ExtAction::Keygen { out } => {
            let public_key = beast_runtime::generate_key(&out)?;
            print_value(
                json,
                &serde_json::json!({"public_key": public_key, "private_key_file": out}),
            );
        }
        ExtAction::Sign { manifest, key_file, key_env, kind } => {
            let key = match (key_file, key_env) {
                (Some(path), _) => beast_runtime::load_signing_key_file(&path)?,
                (None, Some(name)) => beast_runtime::load_signing_key_env(&name)?,
                (None, None) => {
                    return Err(BeastError::Invalid("give --key-file or --key-env".into()))
                }
            };
            let signature = beast_runtime::sign_manifest(&manifest, kind_of(kind)?, &key)?;
            print_value(json, &serde_json::json!({"signature_file": signature}));
        }
        ExtAction::Verify { manifest, kind, public_key } => {
            let state = beast_runtime::signature_state(
                workspace,
                &manifest,
                kind_of(kind)?,
                public_key.as_deref(),
            )?;
            print_value(json, &state);
            return Ok(u8::from(!state.is_trusted()));
        }
        ExtAction::Trust { key, label, expires } => {
            let key = std::fs::read_to_string(&key).unwrap_or(key);
            let id = beast_runtime::trust_key(workspace, &key, &label, expires.as_deref())?;
            print_value(json, &serde_json::json!({"trusted": id, "expires": expires}));
        }
        ExtAction::Rotate { old, new, label, expires } => {
            let new = std::fs::read_to_string(&new).unwrap_or(new);
            let (rotated_out, trusted) =
                beast_runtime::rotate_key(workspace, &old, &new, &label, expires.as_deref())?;
            print_value(json, &serde_json::json!({"rotated_out": rotated_out, "trusted": trusted}));
        }
        ExtAction::RevokeManifest { manifest, kind, reason } => {
            let digest =
                beast_runtime::revoke_manifest(workspace, &manifest, kind_of(kind)?, &reason)?;
            print_value(json, &serde_json::json!({"revoked_manifest": digest}));
        }
        ExtAction::RevokeImport { file } => {
            // No config file is the default (not required); a config that cannot be
            // read is an error, so a typo never turns the requirement off.
            let require = if workspace.join(".beast/config.toml").exists() {
                BeastConfig::load(workspace)?.extensions.require_signature
            } else {
                false
            };
            let report = beast_runtime::import_revocations(workspace, &file, require)?;
            print_value(json, &report);
        }
        ExtAction::RevokeExport { out, key_file, key_env } => {
            let key = match (key_file, key_env) {
                (Some(path), _) => beast_runtime::load_signing_key_file(&path)?,
                (None, Some(name)) => beast_runtime::load_signing_key_env(&name)?,
                (None, None) => {
                    return Err(BeastError::Invalid("give --key-file or --key-env".into()))
                }
            };
            let report = beast_runtime::export_revocations(workspace, &out, &key)?;
            print_value(json, &report);
        }
        ExtAction::Untrust { key } => {
            let removed = beast_runtime::untrust_key(workspace, &key)?;
            print_value(json, &serde_json::json!({"removed": removed}));
            return Ok(u8::from(!removed));
        }
        ExtAction::Revoke { key, reason } => {
            let id = beast_runtime::revoke_key(workspace, &key, &reason)?;
            print_value(json, &serde_json::json!({"revoked": id}));
        }
        ExtAction::List => {
            let require = BeastConfig::load(workspace)
                .map(|config| config.extensions.require_signature)
                .unwrap_or(false);
            let keys: Vec<_> = beast_runtime::trusted_keys(workspace)
                .into_iter()
                .map(|key| {
                    serde_json::json!({
                        "id": key.id(),
                        "label": key.label,
                        "expires": key.expires,
                        "rotated_to": key.rotated_to,
                    })
                })
                .collect();
            print_value(
                json,
                &serde_json::json!({
                    "require_signature": require,
                    "trusted_keys": keys,
                    "revoked_keys": beast_runtime::revoked_keys(workspace)?,
                    "revoked_manifests": beast_runtime::revoked_manifests(workspace)?,
                    "manifests": beast_runtime::list_manifests(workspace),
                }),
            );
        }
        ExtAction::Import { file, write } => {
            let existing: Vec<String> = beast_runtime::load_mcp_servers(workspace, false)?
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            let report =
                beast_runtime::import_mcp_json(&std::fs::read_to_string(&file)?, &existing)?;
            let stale =
                if write { beast_runtime::write_imported(workspace, &report)? } else { false };
            print_value(
                json,
                &serde_json::json!({
                    "written": write,
                    "imported": report.imported,
                    "skipped": report.skipped,
                    "signature_stale": stale,
                }),
            );
        }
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

/// The addresses `bind` names, which may be a host name such as
/// `localhost:8080`. The page has no sign-in, so every one of them must be
/// a loopback address: a name that also resolves elsewhere is refused.
fn loopback_addresses(bind: &str) -> beast_kernel::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let addresses: Vec<_> = bind
        .to_socket_addrs()
        .map_err(|error| {
            beast_kernel::BeastError::Invalid(format!("{bind} is not a host:port: {error}"))
        })?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|address| !address.ip().is_loopback()) {
        return Err(beast_kernel::BeastError::Invalid(format!(
            "{bind} is not a loopback address; the status page has no sign-in and is not served to other machines"
        )));
    }
    Ok(addresses)
}

fn serve(bind: &str, workspace: &std::path::Path) -> beast_kernel::Result<()> {
    let addresses = loopback_addresses(bind)?;
    let listener = TcpListener::bind(addresses.as_slice())?;
    eprintln!("beast serve {bind}");
    for stream in listener.incoming() {
        // One bad connection does not end the server, and a client that
        // sends nothing is dropped after two seconds.
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buffer = [0u8; 1024];
        let read = stream.read(&mut buffer).unwrap_or(0);
        let request = String::from_utf8_lossy(&buffer[..read]);
        let Some(path) = request.split_whitespace().nth(1) else {
            continue;
        };
        let (status, body) = status_response(path, workspace);
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            if path.starts_with("/api/") { "application/json" } else { "text/html; charset=utf-8" },
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body.as_bytes());
    }
    Ok(())
}

/// The status line and body for one request. Only `/`, `/api/doctor`, and
/// `/api/benchmark` exist; a query string is ignored.
fn status_response(path: &str, workspace: &std::path::Path) -> (&'static str, String) {
    let route = path.split('?').next().unwrap_or(path);
    if matches!(route, "/" | "/api/doctor" | "/api/benchmark") {
        ("200 OK", status_body(route, workspace))
    } else {
        ("404 Not Found", "not found\n".to_string())
    }
}

/// Body bytes for one status-page request. This does not bind a port.
#[must_use]
fn status_body(path: &str, workspace: &std::path::Path) -> String {
    if path.starts_with("/api/doctor") {
        serde_json::to_string_pretty(&doctor(workspace)).unwrap_or_else(|_| "[]".into())
    } else if path.starts_with("/api/benchmark") {
        serde_json::to_string_pretty(&run_benchmark()).unwrap_or_else(|_| "{}".into())
    } else {
        // `<` is escaped so no detail text can close the script element, and
        // the rows are written as text, never as markup.
        let doctor_json = serde_json::to_string(&doctor(workspace))
            .unwrap_or_else(|_| "[]".into())
            .replace('<', "\\u003c");
        format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>BEAST</title>\
<style>body{{margin:0;background:#12140f;color:#e6e2d3;font:14px/1.45 ui-monospace,monospace}}\
main{{max-width:880px;margin:32px auto;padding:0 16px}}h1{{font-size:20px;letter-spacing:.08em}}\
table{{border-collapse:collapse;width:100%}}td{{border-top:1px solid #2c3124;padding:6px 8px}}\
.ok{{color:#b6d18a}}.no{{color:#e0a18a}}</style></head><body><main>\
<h1>BEAST MISSION CONTROL</h1>\
<p>Local status for this workspace. Unavailable capabilities stay unavailable.</p>\
<div id=\"rows\"></div><script>const rows={doctor_json};\
const table=document.createElement('table');for(const r of rows){{const tr=table.insertRow();\
const name=tr.insertCell();name.className=r.available?'ok':'no';name.textContent=r.name;\
tr.insertCell().textContent=r.detail;}}document.getElementById('rows').appendChild(table);</script>\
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

/// On stderr, so stdout stays what a script reads: a run that did not succeed
/// points at the command that explains it.
fn debug_hint(report: &beast_runtime::RunReport) {
    if !beast_runtime::verdict_is_success(&report.verdict) {
        eprintln!("`beast debug {}` explains how this session ended", report.session_id);
    }
}

fn exit_for_verdict(verdict: &beast_kernel::Verdict) -> u8 {
    if beast_runtime::verdict_is_success(verdict) {
        return 0;
    }
    match verdict {
        beast_kernel::Verdict::Verified => 0,
        beast_kernel::Verdict::Rejected => 5,
        beast_kernel::Verdict::BudgetExhausted => 4,
        beast_kernel::Verdict::Blocked => 1,
        beast_kernel::Verdict::Incomplete => 1,
    }
}

/// The test command for the manifest found in `workspace`.
fn default_test_command(workspace: &Path) -> Option<&'static str> {
    [
        ("Cargo.toml", "cargo test --workspace"),
        ("go.mod", "go test ./..."),
        ("package.json", "npm test"),
        ("pyproject.toml", "pytest"),
        ("pytest.ini", "pytest"),
    ]
    .into_iter()
    .find(|(manifest, _)| workspace.join(manifest).is_file())
    .map(|(_, command)| command)
}

/// Run the tests and compare the failing names with a baseline. The exit code
/// is 0 only when the command itself exited 0: known failures are named, not
/// forgiven.
fn run_tests(
    json: bool,
    workspace: &Path,
    command: Option<String>,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
) -> beast_kernel::Result<u8> {
    let command = match command.or_else(|| default_test_command(workspace).map(String::from)) {
        Some(command) => command,
        None => {
            return Err(beast_kernel::BeastError::Invalid(
                "no Cargo.toml, go.mod, package.json, pyproject.toml, or pytest.ini here; pass --command".into(),
            ))
        }
    };
    let known: Vec<String> = match &baseline {
        Some(path) => std::fs::read_to_string(path)?
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect(),
        None => Vec::new(),
    };
    // The command runs through the guarded shell under the workspace's policy, as a run's does.
    let config = if workspace.join(".beast/config.toml").exists() {
        beast_runtime::BeastConfig::load(workspace)?
    } else {
        beast_runtime::BeastConfig::for_workspace(workspace)
    };
    let run =
        beast_runtime::run_test_command(&config, &config.policy_for(workspace), &command, None)
            .map_err(|reason| {
                beast_kernel::BeastError::PermissionDenied(format!(
                    "the test command did not run: {reason}"
                ))
            })?;
    let (text, failures, passed) = (run.output, run.failures, run.passed);
    let (preexisting, new_failures) = beast_verify::classify_failures(&known, &failures);
    let fixed: Vec<&String> = known.iter().filter(|name| !failures.contains(name)).collect();
    if let Some(path) = &write_baseline {
        let mut body = failures.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        std::fs::write(path, body)?;
    }
    if !passed && failures.is_empty() {
        eprintln!("note: the command failed and no failing test name was recognised in its output");
        eprint!("{}", beast_kernel::redact(&tail(&text, 40)));
    }
    print_value(
        json,
        &serde_json::json!({
            "command": command,
            "exit_code": run.exit_code,
            "passed": passed,
            "failures": failures,
            "new_failures": new_failures,
            "preexisting_failures": preexisting,
            "fixed": fixed,
        }),
    );
    Ok(u8::from(!passed))
}

/// The last `lines` lines of `text`, each ending in a newline.
fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].iter().map(|line| format!("{line}\n")).collect()
}

/// Check a diff without a model. The exit code is 1 when a protected path is
/// touched, a test lost assertions, or a crate boundary is broken.
fn review(
    json: bool,
    workspace: &Path,
    base: Option<String>,
    diff: Option<PathBuf>,
) -> beast_kernel::Result<u8> {
    let diff = match diff {
        Some(path) => std::fs::read_to_string(path)?,
        None => {
            let base = base.unwrap_or_else(|| "HEAD".into());
            if base.starts_with('-') {
                return Err(beast_kernel::BeastError::Invalid(format!("{base} is not a revision")));
            }
            let output = beast_tools::git_in(workspace)
                .args(["diff", "--no-ext-diff", "--no-textconv", &base, "--"])
                .output()?;
            if !output.status.success() {
                return Err(beast_kernel::BeastError::Invalid(format!(
                    "git diff {base} failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
    };
    let mut files: Vec<&str> = diff
        .lines()
        .filter_map(|line| line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")))
        .filter_map(|path| path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")))
        .collect();
    files.sort_unstable();
    files.dedup();
    let protected = beast_verify::protected_diff_paths(&diff);
    let weakened = beast_verify::scan_test_diff(&diff);
    let empty_tests = beast_verify::added_tests_without_assertions(&diff);
    // A workspace without an architecture file has no boundary rules to break.
    let has_rules = [".beast/architecture.toml", "architecture.toml"]
        .iter()
        .any(|name| workspace.join(name).is_file());
    let boundaries =
        if has_rules { beast_runtime::check_architecture(workspace)? } else { Vec::new() };
    let blocking = !protected.is_empty() || !weakened.is_empty() || !boundaries.is_empty();
    print_value(
        json,
        &serde_json::json!({
            "files": files,
            "protected_paths": protected,
            "weakened_tests": weakened,
            // Informs the reader. It does not change the exit code.
            "added_tests_without_assertions": empty_tests,
            // Source lines that mark unwritten code. Also informational here;
            // `verify` rejects them under a contract with `protect_tests`.
            "added_stubs": beast_verify::added_stubs(&diff),
            // Source that branches on values a test asserts. A tested lookup
            // table is listed too, so this never blocks.
            "hardcoded_test_values": beast_verify::hardcoded_test_values(&diff, workspace),
            "boundary_rules_checked": has_rules,
            "boundary_violations": boundaries,
            "blocking": blocking,
        }),
    );
    Ok(u8::from(blocking))
}

fn print_agents_text(report: &serde_json::Value) {
    if report["enabled"] == true {
        match report["max_parallel"].as_u64().unwrap_or(1) {
            0 | 1 => println!("sub-agents: enabled, one at a time"),
            many => println!("sub-agents: enabled, up to {many} at a time"),
        }
    } else {
        println!("sub-agents: disabled; {}", report["how_to_enable"].as_str().unwrap_or(""));
    }
    println!("roles:");
    for role in report["roles"].as_array().into_iter().flatten() {
        let access = if role["writes"] == true { "writes" } else { "read-only" };
        let model = role["model"].as_str().map(|m| format!(" model={m}")).unwrap_or_default();
        println!("  {:<14} {access}{model}", role["name"].as_str().unwrap_or("?"));
    }
    let agents = report["agents"].as_array().cloned().unwrap_or_default();
    if agents.is_empty() {
        println!("no agents have run in this workspace");
        return;
    }
    println!("agents:");
    for agent in &agents {
        let task: String = agent["task"].as_str().unwrap_or("").chars().take(60).collect();
        println!(
            "  {} {:<13} {:<8} {task}",
            agent["id"].as_str().unwrap_or("?"),
            agent["role"].as_str().unwrap_or("?"),
            agent["state"].as_str().unwrap_or("?"),
        );
    }
}

/// Read and check a task graph file. The path is as given, like `--script`; a
/// `contract_file` in it is read from the workspace.
fn read_task_graph(
    file: &Path,
    workspace: &Path,
) -> beast_kernel::Result<beast_runtime::TaskGraph> {
    let text = fs::read_to_string(file)?;
    beast_runtime::TaskGraph::from_file(&file.display().to_string(), &text, workspace)
}

fn print_task_plan_text(plan: &beast_runtime::TaskPlan) {
    println!(
        "{} tasks on {} levels (a task starts when the tasks it waits for have ended, not when its level starts)",
        plan.tasks,
        plan.waves.len()
    );
    for (number, wave) in plan.waves.iter().enumerate() {
        println!("level {number}:");
        for task in wave {
            let waits = if task.after.is_empty() {
                String::new()
            } else {
                format!(" after {}", task.after.join(", "))
            };
            let contract = task.contract.as_deref().map_or_else(
                || " no contract: it ends unverified and blocks what waits for it".to_string(),
                |id| format!(" contract {id}"),
            );
            println!(
                "  {:<16} {:<13} priority {}{waits};{contract}",
                task.id, task.role, task.priority
            );
        }
    }
    for joined in &plan.joined {
        println!("joined: {} repeats {} and will not run separately", joined.id, joined.into);
    }
    if plan.cannot_run.is_empty() {
        println!("this workspace can run the graph");
    }
    for reason in &plan.cannot_run {
        println!("cannot run here: {reason}");
    }
}

fn print_task_report_text(report: &beast_runtime::TaskReport) {
    println!("session {}", report.session_id);
    for task in &report.tasks {
        let how = match (&task.status, &task.verdict) {
            (Some(status), Some(verdict)) => format!(" status {status}, verdict {verdict}"),
            _ => String::new(),
        };
        let change = if task.applied {
            format!(", applied {}", task.files.join(" "))
        } else {
            String::new()
        };
        println!("  {:<16} {:<13} {}{how}{change}", task.id, task.role, task.state);
        if let Some(earlier) = &task.reused_from {
            println!("    not run again: reused the verified result of {earlier}");
        }
    }
    if !report.finished_order.is_empty() {
        println!("ended in this order: {}", report.finished_order.join(", "));
    }
    for joined in &report.joined {
        println!("joined: {} repeats {}", joined.id, joined.into);
    }
    for same in &report.earlier {
        println!(
            "same work as before: {} repeats {} of session {}",
            same.task, same.earlier_task, same.session
        );
    }
    for stuck in &report.stuck {
        println!("never ran: {} ({}): {}", stuck.task, stuck.kind, stuck.reason);
    }
    println!(
        "{}",
        if report.complete {
            "every task ended verified (its contract check passed)"
        } else {
            "the graph is not complete"
        }
    );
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

/// A JSON Schema file and the name the provider is told for it.
fn read_schema_file(
    path: &std::path::Path,
    name: String,
) -> beast_kernel::Result<(String, serde_json::Value)> {
    let text = fs::read_to_string(path)?;
    let value = serde_json::from_str(&text).map_err(|error| {
        beast_kernel::BeastError::Invalid(format!("{} is not JSON: {error}", path.display()))
    })?;
    Ok((name, value))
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
    use super::{loopback_addresses, serve, status_body, status_response};

    #[test]
    fn the_status_page_has_three_routes_and_writes_details_as_text() {
        let dir = tempfile::tempdir().unwrap();
        for route in ["/", "/?x=1", "/api/doctor", "/api/benchmark"] {
            assert_eq!(status_response(route, dir.path()).0, "200 OK", "{route}");
        }
        for route in ["/nope", "/api/", "/api/doctor/extra", "//"] {
            assert_eq!(status_response(route, dir.path()).0, "404 Not Found", "{route}");
        }
        let page = status_body("/", dir.path());
        assert!(page.contains("textContent=r.detail") && !page.contains("innerHTML"));
        // No detail can end the script element: the only `</script>` is the page's own.
        assert_eq!(page.matches("</script>").count(), 1);
    }

    #[test]
    fn a_host_name_for_this_machine_is_an_address_to_serve_on() {
        for bind in ["localhost:8080", "127.0.0.1:0", "[::1]:9"] {
            let addresses = loopback_addresses(bind).unwrap();
            assert!(!addresses.is_empty(), "{bind}");
            assert!(addresses.iter().all(|address| address.ip().is_loopback()));
        }
    }

    #[test]
    fn serve_refuses_an_address_other_machines_could_reach() {
        let dir = tempfile::tempdir().unwrap();
        for bind in ["0.0.0.0:0", "192.0.2.1:8080", "not-an-address"] {
            let error = serve(bind, dir.path()).unwrap_err().to_string();
            assert!(error.contains(bind), "{error}");
        }
    }

    #[test]
    fn a_bare_println_still_compiles_and_prints_an_empty_line() {
        // The override above must accept the forms `std::println!` does.
        println!();
        println!("{}", "x");
    }

    #[test]
    fn doctor_api_body_contains_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let body = status_body("/api/doctor", dir.path());
        assert!(body.contains("sqlite"), "{body}");
    }
}
