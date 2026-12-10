//! Competing patches: apply each candidate diff in its own detached git
//! worktree, run one test command in each, and rank what came back.
//!
//! Nothing is applied to the primary checkout. Each candidate is applied through
//! the same applier and policy a run uses, so a diff that writes a protected
//! path is refused here too. The test command is run by the person who ran
//! `beast compete`, as `beast run --test-command` is.
//!
//! A candidate is *verified* when its diff applied, the test command exited 0,
//! and it failed no test that the unpatched base passed. The ranking, best
//! first:
//!
//! 1. verified candidates, by change size (smaller first), then by measured
//!    test duration (shorter first), then the order given;
//! 2. flaky candidates (verified on the first run but not on every one of
//!    `repeat` runs), ordered the same way, and never reported as verified;
//! 3. candidates that applied but failed, by how few new failures they added,
//!    then change size, then duration; candidates that did not apply last
//!    among these;
//! 4. candidates cancelled by `stop_at_first_verified`, in the order given;
//! 5. candidates skipped by it, in the order given.
//!
//! That is the whole of the ranking: maintainability, performance, and
//! security are not scored, and "smaller" and "faster" are preferences, not
//! measures of quality. Test commands run in git worktrees, directly on this
//! machine unless `sandbox` is set (or `filesystem_sandbox = true` is in the
//! configuration): then each runs through the shell tool's guarded path inside
//! bubblewrap (or Landlock, when bubblewrap cannot start or `sandbox = "landlock"`
//! is configured), with its worktree as the only writable directory and the
//! network cut, and the run fails closed when neither can start. The host's Rust
//! and Node toolchains are readable there but not writable. Every run of a
//! candidate, a repeat included, has a worktree of its own. Without the sandbox a
//! test command can reach anything the user can. Either way a command that is still
//! running at `timeout` is killed with its process group and counts as a failure,
//! and each candidate builds into its own `CARGO_TARGET_DIR` inside its worktree.
//! The candidates run one after another unless more than one job is asked for.
//!
//! With `stop_at_first_verified`, the first candidate to finish verified (and,
//! with `repeat`, not flaky) stops the run: candidates still running have the
//! process group of their test command killed and are reported `cancelled`,
//! and candidates not yet started are reported `skipped`. Neither is a failure.
//! The winner is then the verified candidate that is first in the order the
//! candidates were given among those that finished, not the one that finished
//! first and not the smallest: with several jobs the wall-clock order can
//! differ from the input order, and which candidates finish before the
//! cancellation reaches them depends on timing.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use beast_kernel::{BeastError, Result};
use beast_provider::ScriptStep;
use beast_store::Store;
use beast_tools::{
    apply_unified_diff, create_experiment_worktree_at, patch_target_paths,
    remove_experiment_worktree, run_guarded_shell, run_shell_cancellable, ToolContext,
};
use serde::Serialize;

use crate::dist::{submit_job, Secret, SubmitOptions, DEFAULT_HEARTBEAT_TTL_SECS};
use crate::engine::TestRun;
use crate::merge::{check_diffs, DiffMergeCheck};
use crate::BeastConfig;

/// One patch to try.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub name: String,
    pub diff: String,
}

/// How one candidate ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateStatus {
    /// Applied, exit 0, no new failure, and the same on every repeat.
    Verified,
    /// Verified on the first run, but the repeats did not all agree.
    Flaky,
    /// Applied and the test command failed or added a failure.
    Failed,
    /// The diff did not apply to the base.
    NotApplied,
    /// Its test command was killed because another candidate verified first.
    Cancelled,
    /// Never started because another candidate verified first.
    Skipped,
}

/// What happened to one candidate.
#[derive(Clone, Debug, Serialize)]
pub struct CandidateResult {
    pub name: String,
    /// Whether the diff applied to a clean copy of the base.
    pub applied: bool,
    pub apply_error: Option<String>,
    pub files: Vec<String>,
    pub lines_added: usize,
    pub lines_removed: usize,
    /// What the diff touches, as `file:symbol` where the base's index has a
    /// definition whose syntax node contains the changed line (the innermost
    /// one), else the bare file. A definition the line parser found has no
    /// recorded end, so for it the nearest one above the line is used, which is
    /// wrong for a change after its end.
    pub touches: Vec<String>,
    /// The exit code of the first run of the test command.
    pub exit_code: Option<i32>,
    /// A run of the test command was still going at the time limit and was killed.
    pub timed_out: bool,
    /// Tests that failed here and passed on the base (first run).
    pub new_failures: Vec<String>,
    /// Applied, exit 0, no new failure, and not flaky.
    pub verified: bool,
    pub status: CandidateStatus,
    /// Verified on the first run but not on every one of `repeat` runs.
    pub flaky: bool,
    /// Wall time of the test command in milliseconds, the mean of the runs
    /// that completed. `None` when none completed.
    pub duration_ms: Option<u64>,
    /// How many times the test command ran to completion. A candidate that
    /// did not verify the first time is not repeated.
    pub runs: usize,
    /// The exit code of each completed run, in order.
    pub run_exit_codes: Vec<Option<i32>>,
}

/// The base measured without any patch, and every candidate against it.
#[derive(Clone, Debug, Serialize)]
pub struct CompeteReport {
    pub base_revision: String,
    pub base_exit_code: Option<i32>,
    pub base_failures: Vec<String>,
    /// Best first; see the module documentation for the order.
    pub ranking: Vec<CandidateResult>,
    /// Pairs of candidates that touch the same symbol or file. Two verified
    /// candidates that overlap are alternatives; two that do not may be able
    /// to be combined, which `merge_check` tries as text (not as a build).
    pub overlaps: Vec<Overlap>,
    /// For each pair of candidates that changed a common file, whether a
    /// three-way merge of the two diffs against the base finds a conflict: a
    /// shared definition (by the Tree-sitter index) or shared lines. Pairs that
    /// changed no common file are not listed. A clean pair can be combined as
    /// text; this does not build or test the combination.
    pub merge_check: DiffMergeCheck,
    /// The candidates were declared parts of one change (`CompeteOptions::combine`).
    /// A conflicting pair in `merge_check` then cannot be combined; without it the
    /// pair are alternatives that edit the same region, of which only one can win.
    pub combine: bool,
    /// Set when `[agents] block_on_merge_conflict` is on, the candidates were
    /// declared to be combined (`CompeteOptions::combine`), and a pair of them
    /// conflicts: they cannot be combined, so the run is not accepted (`beast
    /// compete` exits 1). The `winner` is still the first verified candidate;
    /// this says why that is not enough. Unset when the setting is off (the
    /// default) or the candidates are alternatives, which are expected to collide.
    pub blocked: Option<String>,
    /// The first verified candidate in the ranking, if there is one.
    pub winner: Option<String>,
    pub stop_at_first_verified: bool,
    /// How many times each verified candidate's test command was run.
    pub repeat: usize,
    /// Whether the test commands ran (or, on a worker, were asked to run) inside the
    /// filesystem sandbox.
    pub sandboxed: bool,
    /// Candidates whose test command was killed by `stop_at_first_verified`.
    pub cancelled: Vec<String>,
    /// Candidates never started because of `stop_at_first_verified`.
    pub skipped: Vec<String>,
    pub note: &'static str,
}

/// How [`compete_with_options`] runs the candidates.
#[derive(Clone, Copy, Debug)]
pub struct CompeteOptions {
    /// Candidates tested at once; zero is read as one.
    pub jobs: usize,
    /// Cancel running candidates and skip unstarted ones once one verifies.
    pub stop_at_first_verified: bool,
    /// Runs of the test command for each candidate that verifies; at least 1.
    pub repeat: usize,
    /// The candidates are parts of one change, to be combined, not alternatives
    /// to choose between. Only then can `[agents] block_on_merge_conflict` block
    /// the run for a conflict between two of them: alternatives change the same
    /// code on purpose.
    pub combine: bool,
    /// Run each test command inside the filesystem sandbox, as the shell tool
    /// does with `filesystem_sandbox = true`; also on when the configuration says
    /// so. Refused, not run unconfined, when it cannot start. For a worker the
    /// job asks the worker to sandbox the contract command.
    pub sandbox: bool,
    /// The most one run of the test command may take before its process group
    /// is killed. The run then counts as a failure. For a worker it is the
    /// contract command's `max_seconds`.
    pub timeout: Duration,
}

/// The default for [`CompeteOptions::timeout`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

impl Default for CompeteOptions {
    fn default() -> Self {
        Self {
            jobs: 1,
            stop_at_first_verified: false,
            repeat: 1,
            combine: false,
            sandbox: false,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Two candidates that touch the same place.
#[derive(Clone, Debug, Serialize)]
pub struct Overlap {
    pub a: String,
    pub b: String,
    pub shared: Vec<String>,
}

const NOTE: &str = "ranked by test result, then change size, then measured test duration only; \
                    maintainability, performance and security were not scored, and nothing was \
                    applied. Test commands ran in git worktrees: inside a filesystem sandbox when \
                    `sandboxed` is true, otherwise directly on this machine (never in a container \
                    or VM). Touched symbols are the nearest definition above each changed line, \
                    an approximation";

/// One meaningful line of a unified diff.
enum Row {
    /// A file section begins: the path the new side names, or the old side's for a deletion.
    File(String),
    /// A hunk begins at this line of the old file.
    Hunk {
        old_start: u32,
        old_empty: bool,
    },
    Removed,
    Added,
    Context,
}

/// The lines of `diff` that count, with the headers told apart from the hunk
/// body by the counts in each `@@` line. A removed line that reads `-- note`
/// is `--- note` in the diff and is not mistaken for a file header.
fn rows(diff: &str) -> Vec<Row> {
    let path_of = |text: &str| -> Option<String> {
        let path = text.split_whitespace().next()?;
        let path = path.strip_prefix("a/").or_else(|| path.strip_prefix("b/")).unwrap_or(path);
        (path != "/dev/null").then(|| path.to_string())
    };
    let number = |text: Option<&str>| text.and_then(|n| n.parse::<u32>().ok());
    let mut out = Vec::new();
    let mut old_path: Option<String> = None;
    let (mut remaining_old, mut remaining_new) = (0u32, 0u32);
    for line in diff.lines() {
        if remaining_old > 0 || remaining_new > 0 {
            match line.chars().next() {
                Some('-') => {
                    remaining_old = remaining_old.saturating_sub(1);
                    out.push(Row::Removed);
                }
                Some('+') => {
                    remaining_new = remaining_new.saturating_sub(1);
                    out.push(Row::Added);
                }
                Some('\\') => {}
                _ => {
                    remaining_old = remaining_old.saturating_sub(1);
                    remaining_new = remaining_new.saturating_sub(1);
                    out.push(Row::Context);
                }
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            old_path = path_of(rest);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(path) = path_of(rest).or_else(|| old_path.clone()) {
                out.push(Row::File(path));
            }
        } else if let Some(rest) = line.strip_prefix("@@ -") {
            let (old, new) = rest.split_once(" +").unwrap_or((rest, ""));
            let mut old = old.split(',');
            let old_start = number(old.next()).unwrap_or(1);
            remaining_old = number(old.next()).unwrap_or(1);
            let new_count = new.split_whitespace().next().and_then(|n| n.split_once(','));
            remaining_new = new_count.and_then(|(_, count)| number(Some(count))).unwrap_or(1);
            out.push(Row::Hunk { old_start, old_empty: remaining_old == 0 });
        }
    }
    out
}

fn changed_lines(diff: &str) -> (usize, usize) {
    let all = rows(diff);
    let added = all.iter().filter(|row| matches!(row, Row::Added)).count();
    let removed = all.iter().filter(|row| matches!(row, Row::Removed)).count();
    (added, removed)
}

/// The lines of the old file each file of `diff` touches: a removed line, or
/// the line an insertion follows.
fn old_side_lines(diff: &str) -> std::collections::BTreeMap<String, Vec<u32>> {
    let mut touched: std::collections::BTreeMap<String, Vec<u32>> =
        std::collections::BTreeMap::new();
    let mut file: Option<String> = None;
    let mut cursor: u32 = 0;
    for row in rows(diff) {
        match row {
            Row::File(name) => {
                touched.entry(name.clone()).or_default();
                file = Some(name);
            }
            Row::Hunk { old_start, old_empty } => {
                cursor = if old_empty { old_start + 1 } else { old_start };
            }
            Row::Removed => {
                if let Some(name) = &file {
                    touched.entry(name.clone()).or_default().push(cursor);
                }
                cursor += 1;
            }
            Row::Added => {
                if let Some(name) = &file {
                    touched.entry(name.clone()).or_default().push(cursor.saturating_sub(1).max(1));
                }
            }
            Row::Context => cursor += 1,
        }
    }
    touched
}

/// What `diff` touches, by symbol where the base's index allows and by file otherwise.
fn touches(diff: &str, index: &beast_index::CodeIndex) -> Vec<String> {
    let mut found = BTreeSet::new();
    for (file, lines) in old_side_lines(diff) {
        let mut definitions: Vec<(u32, u32, &str)> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind != "call" && symbol.path == file)
            .map(|symbol| (symbol.line, symbol.end_line, symbol.name.as_str()))
            .collect();
        definitions.sort_unstable();
        if lines.is_empty() {
            found.insert(file.clone());
        }
        for line in lines {
            // The innermost definition that contains the line. One with no
            // recorded end (the line parser's) is taken to run to the next one.
            let containing = definitions
                .iter()
                .rev()
                .find(|(start, end, _)| *start <= line && (*end == 0 || line <= *end));
            match containing {
                Some((_, _, name)) => found.insert(format!("{file}:{name}")),
                None => found.insert(file.clone()),
            };
        }
    }
    found.into_iter().collect()
}

/// Pairs of candidates with a place in common.
fn overlaps(results: &[CandidateResult]) -> Vec<Overlap> {
    let named: Vec<(&str, &[String])> =
        results.iter().map(|result| (result.name.as_str(), result.touches.as_slice())).collect();
    overlap_pairs(&named)
}

/// Pairs of named places lists that share a place.
fn overlap_pairs(items: &[(&str, &[String])]) -> Vec<Overlap> {
    let mut pairs = Vec::new();
    for (i, (first_name, first_touches)) in items.iter().enumerate() {
        for (second_name, second_touches) in &items[i + 1..] {
            // A bare file entry also overlaps any symbol entry of that file.
            let shared: Vec<String> = first_touches
                .iter()
                .filter(|place| {
                    second_touches.iter().any(|other| {
                        place == &other
                            || other
                                .strip_prefix(place.as_str())
                                .is_some_and(|rest| rest.starts_with(':'))
                            || place
                                .strip_prefix(other.as_str())
                                .is_some_and(|rest| rest.starts_with(':'))
                    })
                })
                .cloned()
                .collect();
            if !shared.is_empty() {
                pairs.push(Overlap {
                    a: (*first_name).to_string(),
                    b: (*second_name).to_string(),
                    shared,
                });
            }
        }
    }
    pairs
}

/// A worktree that is removed when it goes out of scope, however the run ends.
pub(crate) struct Scratch<'a> {
    repo: &'a Path,
    pub(crate) path: std::path::PathBuf,
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        let _git = WORKTREE_GIT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = remove_experiment_worktree(self.repo, &self.path);
    }
}

/// Held while git adds or removes a worktree. Git does not reliably take two of
/// these on one repository at once, and two runs in one process share one.
static WORKTREE_GIT: Mutex<()> = Mutex::new(());

pub(crate) fn scratch<'a>(repo: &'a Path, name: &str) -> Result<(Scratch<'a>, String)> {
    scratch_at(repo, name, "HEAD")
}

/// [`scratch`] at `rev` (a revision git resolves) instead of `HEAD`.
pub(crate) fn scratch_at<'a>(
    repo: &'a Path,
    name: &str,
    rev: &str,
) -> Result<(Scratch<'a>, String)> {
    let _git = WORKTREE_GIT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let tree = create_experiment_worktree_at(repo, name, rev).map_err(BeastError::Other)?;
    Ok((Scratch { repo, path: tree.path }, tree.revision))
}

/// Try each candidate against the base in `workspace`, which must be a git
/// checkout with a commit.
pub fn compete(
    workspace: &Path,
    config: &BeastConfig,
    candidates: &[Candidate],
    test_command: &str,
) -> Result<CompeteReport> {
    compete_with_jobs(workspace, config, candidates, test_command, 1)
}

/// [`compete`] with up to `jobs` candidates applied and tested at once (at
/// least one). Each runs in its own worktree, so the files do not collide, but
/// the test commands share the machine: a fixed port, a shared database, or a
/// timing-sensitive test can fail only because another candidate is running.
/// The ranking does not depend on the order they finish in.
pub fn compete_with_jobs(
    workspace: &Path,
    config: &BeastConfig,
    candidates: &[Candidate],
    test_command: &str,
    jobs: usize,
) -> Result<CompeteReport> {
    let options = CompeteOptions { jobs, ..CompeteOptions::default() };
    compete_with_options(workspace, config, candidates, test_command, &options)
}

/// One run of a test command as measured: its result, its wall time, and
/// whether it was killed by a cancel instead of finishing.
pub(crate) struct Measured {
    pub run: TestRun,
    pub elapsed: Duration,
    pub cancelled: bool,
    /// The command was killed at the time limit.
    pub timed_out: bool,
}

/// Runs a test command in a directory until it ends or the flag is set.
type Runner<'a> = &'a (dyn Fn(&Path, &str, &AtomicBool) -> Result<Measured> + Sync);

/// `command` with its own build directory: a cargo build writes under `dir`, not
/// into a target directory the environment names, which candidates would share.
fn in_own_build_dir(dir: &Path, command: &str) -> String {
    let build = dir.join(".compete-build").display().to_string().replace('\'', "'\\''");
    format!("export CARGO_TARGET_DIR='{build}'; {command}")
}

/// The runner `beast compete` uses: the command in `dir` with its own build
/// directory, killed as a process group when the flag is set or after `timeout`.
/// With `sandbox` it runs through the shell tool's guarded path inside
/// bubblewrap instead of `sh -c` on the host.
fn local_runner(
    config: &BeastConfig,
    sandbox: bool,
    timeout: Duration,
) -> impl Fn(&Path, &str, &AtomicBool) -> Result<Measured> + Sync + '_ {
    move |dir, command, cancel| {
        let command = in_own_build_dir(dir, command);
        if !sandbox {
            return shell_runner(dir, &command, cancel, timeout);
        }
        let started = Instant::now();
        let context = ToolContext {
            policy: config.policy_for(dir),
            session_id: "compete".into(),
            claims: HashMap::new(),
            // The sandbox always unshares the network.
            network_isolation: true,
            filesystem_sandbox: true,
            // The build and test commands here need the host's toolchains, which
            // are mounted read-only; the worktree stays the only writable tree.
            sandbox: beast_tools::SandboxSettings { backend: config.sandbox, toolchains: true },
            shell_limits: config.shell_limits(),
            stop: None,
        };
        let (exit_code, passed, output, cancelled) =
            match run_guarded_shell(&context, &command, timeout, Some(cancel)) {
                Ok(done) => (
                    done.exit_code,
                    done.exit_code == Some(0) && !done.is_error,
                    done.content,
                    false,
                ),
                Err(error) if error == "interrupted" => (None, false, String::new(), true),
                Err(error) => return Err(BeastError::PermissionDenied(error)),
            };
        Ok(Measured {
            elapsed: started.elapsed(),
            cancelled,
            timed_out: exit_code == Some(124),
            run: TestRun {
                exit_code,
                passed,
                failures: beast_verify::failing_tests(&output),
                output,
            },
        })
    }
}

fn shell_runner(
    dir: &Path,
    command: &str,
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<Measured> {
    let run =
        run_shell_cancellable(command, dir, cancel, Some(timeout)).map_err(BeastError::Other)?;
    Ok(Measured {
        elapsed: run.elapsed,
        cancelled: run.cancelled,
        timed_out: run.timed_out,
        run: TestRun {
            exit_code: run.exit_code,
            passed: run.exit_code == Some(0),
            failures: beast_verify::failing_tests(&run.output),
            output: run.output,
        },
    })
}

/// [`compete_with_jobs`] with every option; see [`CompeteOptions`].
pub fn compete_with_options(
    workspace: &Path,
    config: &BeastConfig,
    candidates: &[Candidate],
    test_command: &str,
    options: &CompeteOptions,
) -> Result<CompeteReport> {
    let sandbox = options.sandbox || config.sandbox_enabled();
    let runner = local_runner(config, sandbox, options.timeout);
    compete_core(workspace, config, candidates, test_command, options, sandbox, &runner)
}

/// Where [`compete_on_worker`] runs each test command.
pub struct RemoteTests<'a> {
    /// The coordinator's store: the worker registry and the job records.
    pub store: &'a Store,
    /// A registered worker's id.
    pub worker: &'a str,
    pub secret: &'a Secret,
    pub allow_non_loopback: bool,
    /// How long to wait for each test run to come back.
    pub wait: Duration,
}

/// [`compete_with_options`] with the test command run on a registered worker
/// instead of here.
///
/// Each candidate is still applied to its own worktree here, through this
/// workspace's applier and policy. Then that worktree (secrets and `.git` left
/// out) is sent to the worker as a `beast workers submit` job whose contract is
/// the test command, so the worker must have been started with
/// `--allow-command` for exactly that command and must run the mock provider
/// (the job's script only ends the run; the contract is the test). The result
/// is the worker's verdict: exit 0 when it verified and 1 when it did not. The
/// command's output does not come back, so failing test names are not read and
/// a candidate is not compared with the base's failures; a candidate verifies
/// when the worker verifies it. A worker runs at most `max_jobs` at once, so
/// with more `jobs` than that a busy worker refuses and the comparison fails.
/// A run in flight is not cancelled by `stop_at_first_verified`.
pub fn compete_on_worker(
    workspace: &Path,
    config: &BeastConfig,
    candidates: &[Candidate],
    test_command: &str,
    options: &CompeteOptions,
    remote: &RemoteTests<'_>,
) -> Result<CompeteReport> {
    let contract = format!(
        "id = \"compete\"\n[[requirements]]\ntype = \"command\"\nid = \"test\"\n\
         command = {}\nexpect_exit = 0\nmax_seconds = {}\n",
        toml::Value::String(test_command.to_string()),
        options.timeout.as_secs().max(1)
    );
    let sandbox = options.sandbox || config.sandbox_enabled();
    let runner = |dir: &Path, _command: &str, _cancel: &AtomicBool| -> Result<Measured> {
        let started = Instant::now();
        let report = submit_job(
            remote.store,
            &SubmitOptions {
                workspace: dir,
                worker: Some(remote.worker),
                task: "run the test command on this tree".into(),
                script: Some(vec![ScriptStep::Text { text: "done".into() }]),
                contract: Some(contract.clone()),
                sandbox,
                secret: remote.secret,
                allow_non_loopback: remote.allow_non_loopback,
                ttl_secs: DEFAULT_HEARTBEAT_TTL_SECS,
                wait: remote.wait,
                session: None,
            },
        )?;
        let passed = report.verdict == "verified";
        Ok(Measured {
            elapsed: started.elapsed(),
            cancelled: false,
            timed_out: report.timed_out,
            run: TestRun {
                exit_code: Some(i32::from(!passed)),
                passed,
                failures: Vec::new(),
                output: format!(
                    "worker {} job {}: {}",
                    report.worker_id, report.job_id, report.verdict
                ),
            },
        })
    };
    compete_core(workspace, config, candidates, test_command, options, sandbox, &runner)
}

/// The mean of `durations` in whole milliseconds, `None` when there are none.
fn mean_millis(durations: &[Duration]) -> Option<u64> {
    let count = u64::try_from(durations.len()).ok().filter(|count| *count > 0)?;
    let total: u128 = durations.iter().map(Duration::as_millis).sum();
    u64::try_from(total / u128::from(count)).ok()
}

fn compete_core(
    workspace: &Path,
    config: &BeastConfig,
    candidates: &[Candidate],
    test_command: &str,
    options: &CompeteOptions,
    sandboxed: bool,
    runner: Runner,
) -> Result<CompeteReport> {
    if candidates.len() < 2 {
        return Err(BeastError::Invalid("compete needs at least two candidate diffs".into()));
    }
    let mut names = BTreeSet::new();
    for candidate in candidates {
        if candidate.name.trim().is_empty() || !names.insert(candidate.name.clone()) {
            return Err(BeastError::Invalid(format!(
                "candidate names must be non-empty and unique: {:?}",
                candidate.name
            )));
        }
        if candidate.diff.trim().is_empty() {
            return Err(BeastError::Invalid(format!(
                "candidate {:?} has an empty diff",
                candidate.name
            )));
        }
    }
    if test_command.trim().is_empty() {
        return Err(BeastError::Invalid("compete needs a test command".into()));
    }
    if options.repeat == 0 {
        return Err(BeastError::Invalid("compete --repeat must be at least 1".into()));
    }
    let repeat = options.repeat;

    // Every run names its worktrees apart, so two runs at once do not share or
    // remove each other's. A run that is killed leaves its worktrees behind.
    let run = uuid::Uuid::new_v4().simple().to_string();
    let run = &run[..8];
    let (base_tree, revision) = scratch(workspace, &format!("compete-{run}-base"))?;
    let never = AtomicBool::new(false);
    let base = runner(&base_tree.path, test_command, &never)?.run;
    let base_failures: BTreeSet<String> = base.failure_set().into_iter().collect();

    let base_index = beast_index::index_path(&base_tree.path).map_err(BeastError::Other)?;
    // Every worktree is made first, one after another, so git is not asked to
    // add several at once. Only the apply and the test command run in parallel.
    let mut trees = Vec::new();
    for index in 0..candidates.len() {
        trees.push(scratch(workspace, &format!("compete-{run}-{index}"))?.0);
    }
    // A candidate before anything has been done to it.
    let blank = |candidate: &Candidate| -> CandidateResult {
        let (lines_added, lines_removed) = changed_lines(&candidate.diff);
        CandidateResult {
            name: candidate.name.clone(),
            applied: false,
            apply_error: None,
            files: patch_target_paths(&candidate.diff),
            lines_added,
            lines_removed,
            touches: touches(&candidate.diff, &base_index),
            exit_code: None,
            timed_out: false,
            new_failures: Vec::new(),
            verified: false,
            status: CandidateStatus::Skipped,
            flaky: false,
            duration_ms: None,
            runs: 0,
            run_exit_codes: Vec::new(),
        }
    };
    let evaluate = |index: usize, cancel: &AtomicBool| -> Result<CandidateResult> {
        let (candidate, tree) = (&candidates[index], &trees[index]);
        let mut result = blank(candidate);
        let policy = config.policy_for(&tree.path);
        match apply_unified_diff(&policy, "compete", &HashMap::new(), &candidate.diff) {
            Ok(_) => result.applied = true,
            Err(error) => {
                result.apply_error = Some(error);
                result.status = CandidateStatus::NotApplied;
                return Ok(result);
            }
        }
        // Each run is judged on its own against the base's failures.
        let mut durations = Vec::new();
        let mut verdicts = Vec::new();
        for attempt in 0..repeat {
            // Every run after the first gets a worktree of its own, with the
            // diff applied again, so its build directory and any file the test
            // command left behind are not the previous run's.
            let again;
            let dir = if attempt == 0 {
                tree.path.as_path()
            } else {
                let name = format!("compete-{run}-{index}-r{attempt}");
                again = scratch_at(workspace, &name, &revision)?.0;
                apply_unified_diff(
                    &config.policy_for(&again.path),
                    "compete",
                    &HashMap::new(),
                    &candidate.diff,
                )
                .map_err(|error| {
                    BeastError::Other(format!(
                        "candidate {:?} applied once but not in the worktree of repeat {}: {error}",
                        candidate.name,
                        attempt + 1
                    ))
                })?;
                again.path.as_path()
            };
            let measured = runner(dir, test_command, cancel)?;
            if measured.cancelled {
                result.status = CandidateStatus::Cancelled;
                result.duration_ms = mean_millis(&durations);
                return Ok(result);
            }
            let new_failures: Vec<String> = measured
                .run
                .failure_set()
                .into_iter()
                .filter(|failure| !base_failures.contains(failure))
                .collect();
            let verdict = measured.run.passed && new_failures.is_empty();
            if attempt == 0 {
                result.exit_code = measured.run.exit_code;
                result.new_failures = new_failures;
            }
            result.timed_out |= measured.timed_out;
            durations.push(measured.elapsed);
            verdicts.push(verdict);
            result.runs = durations.len();
            result.run_exit_codes.push(measured.run.exit_code);
            result.duration_ms = mean_millis(&durations);
            // Only a candidate that verified the first time is run again.
            if attempt == 0 && !verdict {
                break;
            }
        }
        result.flaky = verdicts.first() == Some(&true) && verdicts.iter().any(|v| !v);
        result.verified = verdicts.first() == Some(&true) && !result.flaky;
        result.status = if result.verified {
            CandidateStatus::Verified
        } else if result.flaky {
            CandidateStatus::Flaky
        } else {
            CandidateStatus::Failed
        };
        Ok(result)
    };

    let outcomes =
        schedule(candidates.len(), options.jobs, options.stop_at_first_verified, evaluate);
    let mut results = Vec::new();
    for (index, outcome) in outcomes.into_iter().enumerate() {
        results.push(match outcome? {
            Some(result) => result,
            None => blank(&candidates[index]),
        });
    }

    // Overlaps are listed in the order the candidates were given, so they do not
    // change with the measured durations that reorder the ranking.
    let overlaps = overlaps(&results);
    let merge_check = check_diffs(workspace, &config.policy_for(workspace), &revision, candidates);
    let blocked = (config.agents.block_on_merge_conflict && options.combine)
        .then(|| blocking_conflicts(&merge_check))
        .flatten();
    let ranking = rank(results, options.stop_at_first_verified);
    let named = |status: CandidateStatus| -> Vec<String> {
        ranking.iter().filter(|r| r.status == status).map(|r| r.name.clone()).collect()
    };
    let (cancelled, skipped) = (named(CandidateStatus::Cancelled), named(CandidateStatus::Skipped));
    let winner = ranking
        .first()
        .filter(|result| result.status == CandidateStatus::Verified)
        .map(|result| result.name.clone());
    Ok(CompeteReport {
        base_revision: revision,
        base_exit_code: base.exit_code,
        base_failures: base_failures.into_iter().collect(),
        ranking,
        overlaps,
        merge_check,
        combine: options.combine,
        blocked,
        winner,
        stop_at_first_verified: options.stop_at_first_verified,
        repeat,
        sandboxed,
        cancelled,
        skipped,
        note: NOTE,
    })
}

/// The conflicts of `check` as one sentence, or `None` when no pair conflicts.
/// A diff that was not checked is not a conflict and does not count.
fn blocking_conflicts(check: &DiffMergeCheck) -> Option<String> {
    let found: Vec<String> = check
        .pairs
        .iter()
        .filter(|pair| !pair.clean)
        .map(|pair| {
            let files: Vec<&str> = pair.conflicts.iter().map(|c| c.file.as_str()).collect();
            format!(
                "{} and {} conflict in {}, so they cannot be combined",
                pair.a,
                pair.b,
                files.join(", ")
            )
        })
        .collect();
    (!found.is_empty()).then(|| found.join("; "))
}

/// Evaluate candidates `0..count` on up to `jobs` threads, each worker taking
/// the next index not yet taken. `evaluate` gets the index and a flag that
/// becomes true when the run is stopped; a runner is expected to end its
/// command when it sees it.
///
/// With `stop_at_first_verified`, a result with status `Verified` sets the flag
/// and every index not yet taken is left unevaluated (`None`). A failed
/// evaluation also stops the rest, whatever the option. The outcome of each
/// index is returned in input order, so what the caller does with them does
/// not depend on the order they finished in.
fn schedule<F>(
    count: usize,
    jobs: usize,
    stop_at_first_verified: bool,
    evaluate: F,
) -> Vec<Result<Option<CandidateResult>>>
where
    F: Fn(usize, &AtomicBool) -> Result<CandidateResult> + Sync,
{
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let slots: Mutex<Vec<Option<Result<Option<CandidateResult>>>>> =
        Mutex::new((0..count).map(|_| None).collect());
    let worker = || loop {
        let index = next.fetch_add(1, Ordering::SeqCst);
        if index >= count {
            break;
        }
        let outcome = if stop.load(Ordering::SeqCst) {
            Ok(None)
        } else {
            let outcome = evaluate(index, &stop);
            match &outcome {
                Ok(result)
                    if stop_at_first_verified && result.status == CandidateStatus::Verified =>
                {
                    stop.store(true, Ordering::SeqCst);
                }
                Err(_) => stop.store(true, Ordering::SeqCst),
                Ok(_) => {}
            }
            outcome.map(Some)
        };
        if let Ok(mut slots) = slots.lock() {
            slots[index] = Some(outcome);
        }
    };
    std::thread::scope(|scope| {
        let handles: Vec<_> =
            (0..jobs.clamp(1, count.max(1))).map(|_| scope.spawn(worker)).collect();
        for handle in handles {
            if handle.join().is_err() {
                stop.store(true, Ordering::SeqCst);
            }
        }
    });
    let slots = slots.into_inner().unwrap_or_default();
    slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| Err(BeastError::Other("a candidate's thread panicked".into())))
        })
        .collect()
}

/// Order candidates, best first, as the module documentation describes. `results`
/// is in the order the candidates were given; ties keep it. With
/// `by_input_order` the verified candidates are not ordered by size or time:
/// a run that stopped early did not compare them all, so the first verified in
/// the order given is the pick.
fn rank(mut results: Vec<CandidateResult>, by_input_order: bool) -> Vec<CandidateResult> {
    let group = |result: &CandidateResult| match result.status {
        CandidateStatus::Verified => 0u8,
        CandidateStatus::Flaky => 1,
        CandidateStatus::Failed | CandidateStatus::NotApplied => 2,
        CandidateStatus::Cancelled => 3,
        CandidateStatus::Skipped => 4,
    };
    // A stable sort keeps the given order among equals.
    results.sort_by_key(|result| {
        let size = result.lines_added + result.lines_removed;
        let time = result.duration_ms.unwrap_or(u64::MAX);
        match result.status {
            CandidateStatus::Verified if by_input_order => (0u8, 0, 0, 0),
            CandidateStatus::Verified | CandidateStatus::Flaky => (group(result), 0, size, time),
            CandidateStatus::Failed | CandidateStatus::NotApplied => {
                let failures = if result.applied { result.new_failures.len() } else { usize::MAX };
                (group(result), failures, size, time)
            }
            CandidateStatus::Cancelled | CandidateStatus::Skipped => (group(result), 0, 0, 0),
        }
    });
    results
}

/// One diff of a batch, applied after the ones before it.
#[derive(Clone, Debug, Serialize)]
pub struct MergeStep {
    pub name: String,
    pub files: Vec<String>,
    /// As in `CandidateResult::touches`, read against the base.
    pub touches: Vec<String>,
    /// Whether the diff applied on top of the diffs before it that applied.
    pub applies: bool,
    pub apply_error: Option<String>,
}

/// Whether a batch of diffs can be applied one after another, and which pairs
/// touch the same place.
#[derive(Clone, Debug, Serialize)]
pub struct ConflictReport {
    pub base_revision: String,
    pub steps: Vec<MergeStep>,
    pub overlaps: Vec<Overlap>,
    /// Every diff applied in order and no two touch the same place.
    pub clean: bool,
    pub note: &'static str,
}

const CONFLICT_NOTE: &str = "diffs were applied in the order given to one scratch copy of HEAD, \
                             and nothing was applied to the workspace. Applying cleanly is a \
                             text check, not proof the combined code builds or passes tests. \
                             Touched symbols are the nearest definition above each changed line \
                             in the base, an approximation";

/// Apply `diffs` in order to a scratch copy of the workspace's HEAD, through
/// the run's applier and policy, and report which ones conflict with the
/// ones before them and which pairs touch the same file or symbol. No test is
/// run, so this is cheap enough to ask of every batch from sub-agents or
/// parallel runs before they are combined.
pub fn conflicts(
    workspace: &Path,
    config: &BeastConfig,
    diffs: &[Candidate],
) -> Result<ConflictReport> {
    if diffs.len() < 2 {
        return Err(BeastError::Invalid("conflicts needs at least two diffs".into()));
    }
    let mut names = BTreeSet::new();
    for item in diffs {
        if item.name.trim().is_empty() || !names.insert(item.name.clone()) {
            return Err(BeastError::Invalid(format!(
                "diff names must be non-empty and unique: {:?}",
                item.name
            )));
        }
        if item.diff.trim().is_empty() {
            return Err(BeastError::Invalid(format!("diff {:?} is empty", item.name)));
        }
    }
    let run = uuid::Uuid::new_v4().simple().to_string();
    let (tree, revision) = scratch(workspace, &format!("conflicts-{}", &run[..8]))?;
    let index = beast_index::index_path(&tree.path).map_err(BeastError::Other)?;
    let policy = config.policy_for(&tree.path);
    let mut steps = Vec::new();
    for item in diffs {
        let (applies, apply_error) =
            match apply_unified_diff(&policy, "conflicts", &HashMap::new(), &item.diff) {
                Ok(_) => (true, None),
                Err(error) => (false, Some(error)),
            };
        steps.push(MergeStep {
            name: item.name.clone(),
            files: patch_target_paths(&item.diff),
            touches: touches(&item.diff, &index),
            applies,
            apply_error,
        });
    }
    let named: Vec<(&str, &[String])> =
        steps.iter().map(|step| (step.name.as_str(), step.touches.as_slice())).collect();
    let overlaps = overlap_pairs(&named);
    let clean = overlaps.is_empty() && steps.iter().all(|step| step.applies);
    Ok(ConflictReport { base_revision: revision, steps, overlaps, clean, note: CONFLICT_NOTE })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use super::*;

    fn git(repo: &Path, args: &[&str]) {
        let output = Command::new("git").arg("-C").arg(repo).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A repository whose `check.sh` passes only when `answer.txt` holds `42`.
    fn repo() -> tempfile::TempDir {
        repo_with_answer("0")
    }

    fn repo_with_answer(answer: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        fs::write(dir.path().join("answer.txt"), format!("{answer}\n")).unwrap();
        fs::write(dir.path().join("note.txt"), "a\n").unwrap();
        fs::write(
            dir.path().join("check.sh"),
            "[ \"$(cat answer.txt)\" = 42 ] || { echo 'FAILED answer'; exit 1; }\n",
        )
        .unwrap();
        git(dir.path(), &["add", "-A"]);
        git(
            dir.path(),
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
        dir
    }

    fn diff(file: &str, from: &str, to: &str) -> String {
        format!("--- a/{file}\n+++ b/{file}\n@@ -1 +1 @@\n-{from}\n+{to}\n")
    }

    fn config(dir: &Path) -> BeastConfig {
        BeastConfig::for_workspace(dir)
    }

    #[test]
    fn the_smallest_verified_patch_wins_and_nothing_reaches_the_primary_checkout() {
        let dir = repo();
        let right = diff("answer.txt", "0", "42");
        // Also correct, but it changes an unrelated line too: larger.
        let bigger = format!("{right}{}", diff("note.txt", "a", "b"));
        let wrong = diff("answer.txt", "0", "41");
        let candidates = [
            Candidate { name: "wrong".into(), diff: wrong },
            Candidate { name: "bigger".into(), diff: bigger },
            Candidate { name: "right".into(), diff: right },
        ];
        let report = compete(dir.path(), &config(dir.path()), &candidates, "sh check.sh").unwrap();
        assert_eq!(report.winner.as_deref(), Some("right"), "{report:?}");
        let order: Vec<&str> = report.ranking.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(order, ["right", "bigger", "wrong"], "{report:?}");
        assert!(report.ranking[0].verified && report.ranking[1].verified);
        assert!(!report.ranking[2].verified);
        assert_eq!(report.ranking[2].exit_code, Some(1));
        assert_ne!(report.base_exit_code, Some(0), "the base fails the check");
        // The primary checkout is as it was, and no worktree is left.
        assert_eq!(fs::read_to_string(dir.path().join("answer.txt")).unwrap(), "0\n");
        let leftovers = fs::read_dir(dir.path().join(".beast/worktrees"))
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn candidates_that_touch_the_same_symbol_overlap_and_disjoint_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn one() -> i32 {\n    1\n}\n\npub fn two() -> i32 {\n    2\n}\n",
        )
        .unwrap();
        git(dir.path(), &["add", "-A"]);
        git(
            dir.path(),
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
        let edit = |line: u32, from: &str, to: &str| {
            format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-    {from}\n+    {to}\n")
        };
        let candidates = [
            Candidate { name: "a".into(), diff: edit(2, "1", "10") },
            Candidate { name: "b".into(), diff: edit(6, "2", "20") },
            Candidate { name: "c".into(), diff: edit(2, "1", "11") },
        ];
        let report = compete(dir.path(), &config(dir.path()), &candidates, "true").unwrap();
        let touched =
            |name: &str| report.ranking.iter().find(|r| r.name == name).unwrap().touches.clone();
        assert_eq!(touched("a"), ["lib.rs:one"], "{report:?}");
        assert_eq!(touched("b"), ["lib.rs:two"], "{report:?}");
        assert_eq!(report.overlaps.len(), 1, "{:?}", report.overlaps);
        let pair = &report.overlaps[0];
        assert_eq!((pair.a.as_str(), pair.b.as_str()), ("a", "c"));
        assert_eq!(pair.shared, ["lib.rs:one"]);

        // The report also says, without anyone running `beast conflicts`, which
        // pairs of diffs a three-way merge can combine: a and b edit different
        // functions, a and c edit the same one.
        let check = &report.merge_check;
        assert!(check.error.is_none(), "{check:?}");
        let merge = |a: &str, b: &str| check.pairs.iter().find(|p| (&p.a[..], &p.b[..]) == (a, b));
        assert!(merge("a", "b").unwrap().clean, "{check:?}");
        let clash = merge("a", "c").unwrap();
        assert!(!clash.clean && clash.files == ["lib.rs"], "{check:?}");
        assert_eq!(clash.conflicts[0].symbol.as_deref(), Some("one"), "{check:?}");
        assert!(!check.clean());
        // The scratch worktree of the check is gone too.
        let leftovers =
            fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count);
        assert_eq!(leftovers, 0);
    }

    /// A committed `lib.rs` with two functions, one and two, on lines 1 and 5.
    fn lib_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn one() -> i32 {\n    1\n}\n\npub fn two() -> i32 {\n    2\n}\n",
        )
        .unwrap();
        git(dir.path(), &["add", "-A"]);
        git(
            dir.path(),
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
        dir
    }

    fn edit(line: u32, from: &str, to: &str) -> String {
        format!("--- a/lib.rs\n+++ b/lib.rs\n@@ -{line} +{line} @@\n-    {from}\n+    {to}\n")
    }

    #[test]
    fn jobs_runs_candidates_at_once_and_ranks_them_as_a_sequential_run_does() {
        let dir = repo();
        let shared = tempfile::tempdir().unwrap();
        // The base exits at once. A candidate passes only when another candidate's
        // marker appears while it waits, so the two must be running together.
        let command = format!(
            "case \"$PWD\" in *-base) exit 1;; esac; S='{}'; touch \"$S/$(basename \"$PWD\")\"; \
             i=0; while [ $i -lt 100 ]; do \
             [ \"$(ls \"$S\" | grep -v -- -base | wc -l)\" -ge 2 ] && exit 0; i=$((i+1)); sleep 0.1; done; exit 1",
            shared.path().display()
        );
        let candidates = [
            Candidate {
                name: "big".into(),
                diff: format!("{}{}", diff("answer.txt", "0", "1"), diff("note.txt", "a", "b")),
            },
            Candidate { name: "small".into(), diff: diff("answer.txt", "0", "2") },
        ];
        let report =
            compete_with_jobs(dir.path(), &config(dir.path()), &candidates, &command, 2).unwrap();
        assert!(report.ranking.iter().all(|result| result.verified), "{report:?}");
        // Verified candidates are ranked by size whatever order they finished in.
        let order: Vec<&str> = report.ranking.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(order, ["small", "big"]);
        // A zero is read as one.
        let one = compete_with_jobs(
            dir.path(),
            &config(dir.path()),
            &candidates,
            "case \"$PWD\" in *-base) exit 1;; esac; exit 0",
            0,
        )
        .unwrap();
        assert!(one.ranking.iter().all(|result| result.verified), "{one:?}");
    }

    #[test]
    fn a_change_between_definitions_touches_the_file_not_the_function_above() {
        let dir = lib_repo();
        // Line 4 is the blank line between `one` (lines 1-3) and `two` (5-7).
        let gap = "--- a/lib.rs\n+++ b/lib.rs\n@@ -4 +4 @@\n-\n+// note\n".to_string();
        let batch = [
            Candidate { name: "gap".into(), diff: gap },
            Candidate { name: "inside".into(), diff: edit(2, "1", "10") },
        ];
        let report = conflicts(dir.path(), &config(dir.path()), &batch).unwrap();
        assert_eq!(report.steps[0].touches, ["lib.rs"], "{report:?}");
        assert_eq!(report.steps[1].touches, ["lib.rs:one"], "{report:?}");
        // The bare file still overlaps any symbol of that file.
        assert_eq!(report.overlaps.len(), 1, "{:?}", report.overlaps);
    }

    #[test]
    fn conflicts_applies_in_order_and_names_the_diff_that_collides_and_the_shared_symbol() {
        let dir = lib_repo();
        let batch = [
            Candidate { name: "a".into(), diff: edit(2, "1", "10") },
            Candidate { name: "b".into(), diff: edit(6, "2", "20") },
            // Replaces the line `a` already replaced, so it cannot apply after `a`.
            Candidate { name: "c".into(), diff: edit(2, "1", "11") },
        ];
        let report = conflicts(dir.path(), &config(dir.path()), &batch).unwrap();
        let applies: Vec<(&str, bool)> =
            report.steps.iter().map(|step| (step.name.as_str(), step.applies)).collect();
        assert_eq!(applies, [("a", true), ("b", true), ("c", false)], "{report:?}");
        assert!(report.steps[2].apply_error.is_some());
        assert_eq!(report.steps[0].touches, ["lib.rs:one"]);
        assert_eq!(report.steps[1].touches, ["lib.rs:two"]);
        assert_eq!(report.overlaps.len(), 1, "{:?}", report.overlaps);
        assert_eq!(report.overlaps[0].shared, ["lib.rs:one"]);
        assert!(!report.clean);
        // The workspace is as it was and no scratch copy is left.
        assert!(fs::read_to_string(dir.path().join("lib.rs")).unwrap().contains("    1\n"));
        let leftovers = fs::read_dir(dir.path().join(".beast/worktrees"))
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn disjoint_diffs_are_clean_and_a_short_or_empty_batch_is_refused() {
        let dir = lib_repo();
        let batch = [
            Candidate { name: "a".into(), diff: edit(2, "1", "10") },
            Candidate { name: "b".into(), diff: edit(6, "2", "20") },
        ];
        let report = conflicts(dir.path(), &config(dir.path()), &batch).unwrap();
        assert!(report.clean, "{report:?}");
        assert!(report.overlaps.is_empty());
        let alone = &batch[..1];
        assert!(conflicts(dir.path(), &config(dir.path()), alone).is_err());
        let empty = [batch[0].clone(), Candidate { name: "e".into(), diff: " \n".into() }];
        assert!(conflicts(dir.path(), &config(dir.path()), &empty).is_err());
        let same = [batch[0].clone(), batch[0].clone()];
        assert!(conflicts(dir.path(), &config(dir.path()), &same).is_err());
    }

    #[test]
    fn a_removed_line_that_starts_with_two_dashes_is_counted_not_read_as_a_header() {
        let diff =
            "--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,2 @@\n--- old comment\n+-- new comment\n keep\n";
        assert_eq!(changed_lines(diff), (1, 1));
        assert_eq!(old_side_lines(diff)["q.sql"], [1, 1]);
        // Two files, one hunk each, and an added line that starts with `++`.
        let two = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1,2 @@\n x\n+++ y\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-1\n+2\n";
        assert_eq!(changed_lines(two), (2, 1));
        let files: Vec<String> = old_side_lines(two).into_keys().collect();
        assert_eq!(files, ["a.txt", "b.txt"]);
    }

    #[test]
    fn two_runs_at_once_on_one_repository_do_not_share_or_remove_each_others_worktrees() {
        let dir = repo();
        let candidates = vec![
            Candidate { name: "right".into(), diff: diff("answer.txt", "0", "42") },
            Candidate { name: "wrong".into(), diff: diff("answer.txt", "0", "41") },
        ];
        let config = config(dir.path());
        let run = || compete(dir.path(), &config, &candidates, "sleep 0.5; sh check.sh");
        let (first, second) = std::thread::scope(|scope| {
            let a = scope.spawn(run);
            let b = scope.spawn(run);
            (a.join().unwrap().unwrap(), b.join().unwrap().unwrap())
        });
        for report in [first, second] {
            assert_eq!(report.winner.as_deref(), Some("right"), "{report:?}");
        }
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).unwrap().count(), 0);
    }

    #[test]
    fn a_patch_that_does_not_apply_is_reported_and_ranked_last() {
        let dir = repo();
        let candidates = [
            // Names a line the base does not have.
            Candidate { name: "stale".into(), diff: diff("answer.txt", "7", "42") },
            Candidate { name: "right".into(), diff: diff("answer.txt", "0", "42") },
        ];
        let report = compete(dir.path(), &config(dir.path()), &candidates, "sh check.sh").unwrap();
        assert_eq!(report.winner.as_deref(), Some("right"));
        let stale = report.ranking.iter().find(|r| r.name == "stale").unwrap();
        assert!(!stale.applied && stale.apply_error.is_some() && !stale.verified, "{stale:?}");
        assert_eq!(report.ranking.last().unwrap().name, "stale");
    }

    #[test]
    fn a_candidate_that_breaks_a_passing_base_is_not_verified_and_a_failing_base_is_not_blamed() {
        // The base passes: a candidate that makes it fail has a new failure.
        let dir = repo_with_answer("42");
        let candidates = [
            Candidate { name: "breaks".into(), diff: diff("answer.txt", "42", "1") },
            Candidate { name: "harmless".into(), diff: diff("note.txt", "a", "b") },
        ];
        let report = compete(dir.path(), &config(dir.path()), &candidates, "sh check.sh").unwrap();
        assert_eq!(report.base_exit_code, Some(0), "{report:?}");
        assert_eq!(report.winner.as_deref(), Some("harmless"), "{report:?}");
        let breaks = report.ranking.iter().find(|r| r.name == "breaks").unwrap();
        assert!(!breaks.verified && breaks.new_failures.len() == 1, "{breaks:?}");

        // The base fails and no candidate fixes it: no winner, and the failure
        // the base already had is not counted against either.
        let dir = repo();
        let candidates = [
            Candidate { name: "a".into(), diff: diff("answer.txt", "0", "1") },
            Candidate { name: "b".into(), diff: diff("answer.txt", "0", "2") },
        ];
        let report = compete(dir.path(), &config(dir.path()), &candidates, "sh check.sh").unwrap();
        assert!(report.winner.is_none(), "{report:?}");
        assert!(report.ranking.iter().all(|r| r.new_failures.is_empty()), "{report:?}");
    }

    #[test]
    fn a_bad_request_is_refused_before_any_worktree_is_made() {
        let dir = repo();
        let one = [Candidate { name: "a".into(), diff: diff("answer.txt", "0", "42") }];
        let config = config(dir.path());
        assert!(compete(dir.path(), &config, &one, "true").is_err());
        let twice = [
            Candidate { name: "a".into(), diff: diff("answer.txt", "0", "42") },
            Candidate { name: "a".into(), diff: diff("answer.txt", "0", "43") },
        ];
        let error = compete(dir.path(), &config, &twice, "true").unwrap_err().to_string();
        assert!(error.contains("unique"), "{error}");
        let empty = [
            Candidate { name: "a".into(), diff: diff("answer.txt", "0", "42") },
            Candidate { name: "b".into(), diff: String::new() },
        ];
        assert!(compete(dir.path(), &config, &empty, "true").is_err());
        assert!(compete(dir.path(), &config, &twice[..1], " ").is_err());
        assert!(!dir.path().join(".beast/worktrees").exists());
    }

    // ---- ranking, cancellation bookkeeping, and repeats, with a fake runner ----

    fn fake_result(
        name: &str,
        status: CandidateStatus,
        size: usize,
        ms: Option<u64>,
    ) -> CandidateResult {
        CandidateResult {
            name: name.into(),
            applied: status != CandidateStatus::NotApplied && status != CandidateStatus::Skipped,
            apply_error: None,
            files: Vec::new(),
            lines_added: size,
            lines_removed: 0,
            touches: Vec::new(),
            exit_code: None,
            timed_out: false,
            new_failures: Vec::new(),
            verified: status == CandidateStatus::Verified,
            status,
            flaky: status == CandidateStatus::Flaky,
            duration_ms: ms,
            runs: usize::from(ms.is_some()),
            run_exit_codes: Vec::new(),
        }
    }

    fn names(results: &[CandidateResult]) -> Vec<&str> {
        results.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn ranking_is_status_then_size_then_duration_then_input_order() {
        use CandidateStatus::*;
        let given = vec![
            fake_result("skipped", Skipped, 1, None),
            fake_result("cancelled", Cancelled, 1, None),
            fake_result("failed-big", Failed, 9, Some(1)),
            fake_result("flaky-tiny", Flaky, 1, Some(1)),
            fake_result("verified-big-fast", Verified, 5, Some(1)),
            fake_result("verified-small-slow", Verified, 2, Some(900)),
            fake_result("verified-small-fast", Verified, 2, Some(10)),
            fake_result("verified-small-fast-too", Verified, 2, Some(10)),
            fake_result("failed-small", Failed, 3, Some(1)),
            fake_result("not-applied", NotApplied, 1, None),
            fake_result("flaky-big", Flaky, 8, Some(1)),
        ];
        let ranked = rank(given.clone(), false);
        assert_eq!(
            names(&ranked),
            [
                // Size first, then duration, then the order given.
                "verified-small-fast",
                "verified-small-fast-too",
                "verified-small-slow",
                "verified-big-fast",
                // A flaky candidate is below every verified one, however small.
                "flaky-tiny",
                "flaky-big",
                "failed-small",
                "failed-big",
                "not-applied",
                "cancelled",
                "skipped",
            ]
        );
        // After stopping early the verified candidates were not all compared:
        // the order given decides, not size or time.
        let early = rank(given, true);
        assert_eq!(
            names(&early)[..4],
            [
                "verified-big-fast",
                "verified-small-slow",
                "verified-small-fast",
                "verified-small-fast-too"
            ]
        );
    }

    #[test]
    fn a_missing_duration_ranks_after_a_measured_one() {
        use CandidateStatus::*;
        let ranked = rank(
            vec![
                fake_result("none", Verified, 1, None),
                fake_result("some", Verified, 1, Some(5000)),
            ],
            false,
        );
        assert_eq!(names(&ranked), ["some", "none"]);
    }

    #[test]
    fn schedule_one_job_stops_after_the_first_verified_and_skips_the_rest() {
        use CandidateStatus::*;
        let started = Mutex::new(Vec::new());
        let outcomes = schedule(4, 1, true, |index, _stop| {
            started.lock().unwrap().push(index);
            let status = if index == 1 { Verified } else { Failed };
            Ok(fake_result(&index.to_string(), status, 1, Some(1)))
        });
        assert_eq!(*started.lock().unwrap(), [0, 1], "2 and 3 must never start");
        let shape: Vec<Option<CandidateStatus>> =
            outcomes.into_iter().map(|o| o.unwrap().map(|r| r.status)).collect();
        assert_eq!(shape, [Some(Failed), Some(Verified), None, None]);
    }

    #[test]
    fn schedule_without_the_option_runs_everything_even_after_a_verified_one() {
        let outcomes = schedule(3, 2, false, |index, stop| {
            assert!(!stop.load(Ordering::SeqCst), "nothing sets the flag without the option");
            Ok(fake_result(&index.to_string(), CandidateStatus::Verified, 1, Some(1)))
        });
        assert!(outcomes.iter().all(|o| matches!(o, Ok(Some(_)))));
    }

    #[test]
    fn schedule_with_jobs_hands_a_running_candidate_the_stop_flag_and_skips_unstarted_ones() {
        use CandidateStatus::*;
        let outcomes = schedule(4, 2, true, |index, stop| {
            if index == 0 {
                // Index 0 runs until the flag is set, as a runner does until it kills its command.
                let begun = std::time::Instant::now();
                while !stop.load(Ordering::SeqCst) && begun.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let status = if stop.load(Ordering::SeqCst) { Cancelled } else { Failed };
                return Ok(fake_result("0", status, 1, None));
            }
            Ok(fake_result(
                &index.to_string(),
                if index == 1 { Verified } else { Failed },
                1,
                Some(1),
            ))
        });
        let shape: Vec<Option<CandidateStatus>> =
            outcomes.into_iter().map(|o| o.unwrap().map(|r| r.status)).collect();
        // The worker that verified index 1 set the flag before it took another index.
        assert_eq!(shape, [Some(Cancelled), Some(Verified), None, None]);
    }

    #[test]
    fn schedule_stops_after_an_error_and_returns_it_in_place() {
        let outcomes = schedule(3, 1, false, |index, _| {
            if index == 1 {
                return Err(BeastError::Other("boom".into()));
            }
            Ok(fake_result(&index.to_string(), CandidateStatus::Failed, 1, Some(1)))
        });
        assert!(matches!(outcomes[0], Ok(Some(_))));
        assert!(outcomes[1].is_err());
        assert!(matches!(outcomes[2], Ok(None)));
    }

    /// What a fake test command does, read from the candidate's `answer.txt`.
    /// `pass:N` exits 0 after N ms and ignores a cancel; `cancellable:N` is the
    /// same but is killed by one; `wait` runs until cancelled; `flaky` alternates
    /// pass and fail on a counter; anything else fails.
    fn fake_runner(
        counter: &AtomicUsize,
    ) -> impl Fn(&Path, &str, &AtomicBool) -> Result<Measured> + Sync + '_ {
        move |dir, _command, cancel| {
            let answer = fs::read_to_string(dir.join("answer.txt")).unwrap();
            let answer = answer.trim();
            let begun = std::time::Instant::now();
            let finish = |exit: i32, cancelled: bool| {
                Ok(Measured {
                    run: TestRun {
                        exit_code: (!cancelled).then_some(exit),
                        passed: exit == 0 && !cancelled,
                        failures: Vec::new(),
                        output: String::new(),
                    },
                    elapsed: begun.elapsed(),
                    cancelled,
                    timed_out: false,
                })
            };
            let nap = |ms: u64, interruptible: bool| {
                let end = begun + Duration::from_millis(ms);
                while std::time::Instant::now() < end {
                    if interruptible && cancel.load(Ordering::SeqCst) {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                false
            };
            if let Some(ms) = answer.strip_prefix("pass:") {
                nap(ms.parse().unwrap(), false);
                finish(0, false)
            } else if let Some(ms) = answer.strip_prefix("cancellable:") {
                let cancelled = nap(ms.parse().unwrap(), true);
                finish(0, cancelled)
            } else if answer == "wait" {
                let cancelled = nap(10_000, true);
                finish(1, cancelled)
            } else if answer == "flaky" {
                let call = counter.fetch_add(1, Ordering::SeqCst);
                finish(i32::from(call % 2 == 1), false)
            } else {
                finish(1, false)
            }
        }
    }

    fn candidate(name: &str, answer: &str) -> Candidate {
        Candidate { name: name.into(), diff: diff("answer.txt", "0", answer) }
    }

    fn run_fake(
        candidates: &[Candidate],
        options: CompeteOptions,
    ) -> (CompeteReport, tempfile::TempDir) {
        let dir = repo();
        let counter = AtomicUsize::new(0);
        let runner = fake_runner(&counter);
        let report = compete_core(
            dir.path(),
            &config(dir.path()),
            candidates,
            "fake",
            &options,
            false,
            &runner,
        )
        .unwrap();
        (report, dir)
    }

    fn status_of(report: &CompeteReport, name: &str) -> CandidateStatus {
        report.ranking.iter().find(|r| r.name == name).unwrap().status
    }

    #[test]
    fn stop_at_first_verified_cancels_the_running_candidate_and_skips_the_unstarted_ones() {
        let candidates = [
            candidate("slow", "wait"),
            candidate("quick", "pass:20"),
            candidate("later", "pass:1"),
            candidate("last", "pass:1"),
        ];
        let options = CompeteOptions {
            jobs: 2,
            stop_at_first_verified: true,
            repeat: 1,
            ..CompeteOptions::default()
        };
        let began = std::time::Instant::now();
        let (report, dir) = run_fake(&candidates, options);
        assert!(
            began.elapsed() < Duration::from_secs(8),
            "the waiting candidate was not cancelled"
        );
        assert_eq!(report.winner.as_deref(), Some("quick"), "{report:?}");
        assert_eq!(status_of(&report, "slow"), CandidateStatus::Cancelled);
        assert_eq!(status_of(&report, "later"), CandidateStatus::Skipped);
        assert_eq!(status_of(&report, "last"), CandidateStatus::Skipped);
        assert_eq!(report.cancelled, ["slow"]);
        assert_eq!(report.skipped, ["later", "last"]);
        // Neither is a failure: no verdict, no exit code, no new failure.
        for name in ["slow", "later"] {
            let result = report.ranking.iter().find(|r| r.name == name).unwrap();
            assert!(
                !result.verified && result.exit_code.is_none() && result.new_failures.is_empty()
            );
        }
        assert!(report.ranking[0].verified);
        // Cancelled and skipped candidates come last, and the workspace is untouched.
        let order: Vec<&str> = names(&report.ranking);
        assert_eq!(order, ["quick", "slow", "later", "last"]);
        assert_eq!(fs::read_to_string(dir.path().join("answer.txt")).unwrap(), "0\n");
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).unwrap().count(), 0);
    }

    #[test]
    fn with_stop_the_winner_is_first_in_input_order_among_those_that_finished() {
        // `early` is given first but takes longer and does not notice the cancel;
        // `quick` verifies first by the clock. Both finished verified, and the
        // earlier one in the input order wins even though `quick` was first.
        let candidates = [candidate("early", "pass:400"), candidate("quick", "pass:10")];
        let options = CompeteOptions {
            jobs: 2,
            stop_at_first_verified: true,
            repeat: 1,
            ..CompeteOptions::default()
        };
        let (report, _dir) = run_fake(&candidates, options);
        assert_eq!(report.winner.as_deref(), Some("early"), "{report:?}");
        assert_eq!(status_of(&report, "quick"), CandidateStatus::Verified);
        assert!(report.cancelled.is_empty() && report.skipped.is_empty(), "{report:?}");
    }

    #[test]
    fn one_job_with_stop_skips_everything_after_the_first_verified_candidate() {
        let candidates =
            [candidate("bad", "x"), candidate("good", "pass:1"), candidate("never", "pass:1")];
        let options = CompeteOptions {
            jobs: 1,
            stop_at_first_verified: true,
            repeat: 1,
            ..CompeteOptions::default()
        };
        let (report, _dir) = run_fake(&candidates, options);
        assert_eq!(report.winner.as_deref(), Some("good"));
        assert_eq!(status_of(&report, "bad"), CandidateStatus::Failed);
        assert_eq!(status_of(&report, "never"), CandidateStatus::Skipped);
        assert!(report.cancelled.is_empty());
        assert_eq!(report.skipped, ["never"]);
    }

    #[test]
    fn without_stop_every_candidate_runs_and_the_smaller_verified_one_wins() {
        let candidates = [
            Candidate {
                name: "big".into(),
                diff: format!(
                    "{}{}",
                    diff("answer.txt", "0", "pass:1"),
                    diff("note.txt", "a", "b")
                ),
            },
            candidate("small", "pass:1"),
        ];
        let (report, _dir) = run_fake(&candidates, CompeteOptions::default());
        assert_eq!(report.winner.as_deref(), Some("small"));
        assert!(report.cancelled.is_empty() && report.skipped.is_empty());
        assert!(!report.stop_at_first_verified && report.repeat == 1);
    }

    #[test]
    fn duration_breaks_a_tie_in_size_but_never_outranks_size_or_status() {
        let candidates = [
            candidate("slow", "pass:200"),
            candidate("fast", "pass:5"),
            // Fastest of all but a larger change.
            Candidate {
                name: "big-fast".into(),
                diff: format!(
                    "{}{}",
                    diff("answer.txt", "0", "pass:1"),
                    diff("note.txt", "a", "b")
                ),
            },
            // Fastest and smallest, but it fails.
            candidate("failing", "x"),
        ];
        let (report, _dir) = run_fake(&candidates, CompeteOptions::default());
        assert_eq!(names(&report.ranking), ["fast", "slow", "big-fast", "failing"], "{report:?}");
        let fast = &report.ranking[0];
        let slow = &report.ranking[1];
        assert!(fast.duration_ms.unwrap() < slow.duration_ms.unwrap(), "{fast:?} {slow:?}");
        assert!(slow.duration_ms.unwrap() >= 190, "{slow:?}");
        assert_eq!((fast.runs, slow.runs), (1, 1));
    }

    #[test]
    fn a_candidate_whose_repeats_disagree_is_flaky_ranks_below_verified_and_never_wins() {
        // The counter alternates pass and fail, so the first run verifies and the second does not.
        let candidates = [candidate("flaky", "flaky"), candidate("steady", "pass:1")];
        let options = CompeteOptions {
            jobs: 1,
            stop_at_first_verified: false,
            repeat: 3,
            ..CompeteOptions::default()
        };
        let (report, _dir) = run_fake(&candidates, options);
        let flaky = report.ranking.iter().find(|r| r.name == "flaky").unwrap();
        assert_eq!(flaky.status, CandidateStatus::Flaky, "{flaky:?}");
        assert!(flaky.flaky && !flaky.verified, "{flaky:?}");
        assert_eq!(flaky.run_exit_codes, [Some(0), Some(1), Some(0)]);
        assert_eq!(report.winner.as_deref(), Some("steady"));
        assert_eq!(names(&report.ranking), ["steady", "flaky"]);
        let steady = &report.ranking[0];
        assert_eq!((steady.runs, steady.run_exit_codes.len()), (3, 3), "{steady:?}");
        assert!(steady.verified && !steady.flaky);
        assert_eq!(report.repeat, 3);

        // Only a flaky candidate verified: there is no winner.
        let only = [candidate("flaky", "flaky"), candidate("bad", "x")];
        let (report, _dir) = run_fake(&only, options);
        assert!(report.winner.is_none(), "{report:?}");
        assert_eq!(status_of(&report, "flaky"), CandidateStatus::Flaky);
        // A single run cannot see the flakiness: that is why `repeat` exists.
        let (report, _dir) = run_fake(&only, CompeteOptions::default());
        assert_eq!(report.winner.as_deref(), Some("flaky"));
    }

    #[test]
    fn a_failing_candidate_is_not_repeated_and_a_zero_repeat_is_refused() {
        let candidates = [candidate("bad", "x"), candidate("good", "pass:1")];
        let options = CompeteOptions {
            jobs: 1,
            stop_at_first_verified: false,
            repeat: 4,
            ..CompeteOptions::default()
        };
        let (report, _dir) = run_fake(&candidates, options);
        let bad = report.ranking.iter().find(|r| r.name == "bad").unwrap();
        assert_eq!((bad.runs, bad.status), (1, CandidateStatus::Failed), "{bad:?}");
        let dir = repo();
        let counter = AtomicUsize::new(0);
        let runner = fake_runner(&counter);
        let zero = CompeteOptions { repeat: 0, ..CompeteOptions::default() };
        let error = compete_core(
            dir.path(),
            &config(dir.path()),
            &candidates,
            "fake",
            &zero,
            false,
            &runner,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("repeat"), "{error}");
        assert!(!dir.path().join(".beast/worktrees").exists());
    }

    /// `check` for the real runner: passes when `answer.txt` is `42`, and first
    /// records the build directory it was given and tries to write outside its
    /// worktree.
    fn probing_command(outside: &Path) -> String {
        format!(
            "echo \"$CARGO_TARGET_DIR\" >> '{out}/dirs'; touch '{out}/escaped' 2>/dev/null; \
             mkdir -p \"$CARGO_TARGET_DIR\" && echo built > \"$CARGO_TARGET_DIR/x\"; \
             [ \"$(grep -c : /proc/net/dev)\" = 1 ] || echo 'network is reachable'; \
             sh check.sh",
            out = outside.display()
        )
    }

    #[test]
    fn each_candidate_builds_in_its_own_directory_inside_its_worktree() {
        let dir = repo();
        let outside = tempfile::tempdir().unwrap();
        let candidates = [candidate("a", "42"), candidate("b", "42"), candidate("c", "41")];
        let options = CompeteOptions { jobs: 3, ..CompeteOptions::default() };
        let report = compete_with_options(
            dir.path(),
            &config(dir.path()),
            &candidates,
            &probing_command(outside.path()),
            &options,
        )
        .unwrap();
        assert!(!report.sandboxed);
        let dirs = fs::read_to_string(outside.path().join("dirs")).unwrap();
        let dirs: BTreeSet<&str> = dirs.lines().collect();
        // The base and the three candidates each had a directory of their own.
        assert_eq!(dirs.len(), 4, "{dirs:?}");
        for build in dirs {
            assert!(build.contains(".beast/worktrees/compete-"), "{build}");
            assert!(build.ends_with("/.compete-build"), "{build}");
        }
        // Without the sandbox the command reached outside its worktree.
        assert!(outside.path().join("escaped").exists());
    }

    #[test]
    fn the_sandbox_confines_a_candidates_test_command_to_its_worktree_and_cuts_the_network() {
        let dir = repo();
        let outside = tempfile::tempdir().unwrap();
        let candidates = [candidate("right", "42"), candidate("wrong", "41")];
        let options = CompeteOptions { sandbox: true, ..CompeteOptions::default() };
        let report = compete_with_options(
            dir.path(),
            &config(dir.path()),
            &candidates,
            &probing_command(outside.path()),
            &options,
        )
        .unwrap();
        assert!(report.sandboxed, "{report:?}");
        assert_eq!(report.winner.as_deref(), Some("right"), "{report:?}");
        assert_eq!(status_of(&report, "wrong"), CandidateStatus::Failed);
        // Nothing reached the host outside the worktree, and the network was off:
        // the command prints the line below when it could see a network device.
        assert!(!outside.path().join("escaped").exists(), "the sandbox let a write escape");
        assert!(!outside.path().join("dirs").exists());
        assert!(report.ranking[0].exit_code == Some(0));
        assert_eq!(fs::read_to_string(dir.path().join("answer.txt")).unwrap(), "0\n");
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).unwrap().count(), 0);
    }

    #[test]
    fn a_test_command_still_running_at_the_limit_is_killed_and_fails_with_or_without_the_sandbox() {
        let dir = repo();
        let candidates = [candidate("a", "42"), candidate("b", "41")];
        for sandbox in [false, true] {
            let options = CompeteOptions {
                sandbox,
                timeout: Duration::from_secs(1),
                ..CompeteOptions::default()
            };
            let began = Instant::now();
            let report = compete_with_options(
                dir.path(),
                &config(dir.path()),
                &candidates,
                "sleep 30",
                &options,
            )
            .unwrap();
            assert!(began.elapsed() < Duration::from_secs(20), "sandbox={sandbox}: not killed");
            assert!(report.winner.is_none(), "{report:?}");
            for result in &report.ranking {
                assert!(result.timed_out, "sandbox={sandbox}: {result:?}");
                assert_eq!(result.status, CandidateStatus::Failed);
            }
        }
    }

    #[test]
    fn a_stop_request_kills_a_candidate_running_in_the_sandbox() {
        let dir = repo();
        let candidates = [candidate("slow", "slow"), candidate("quick", "42")];
        let options = CompeteOptions {
            jobs: 2,
            stop_at_first_verified: true,
            sandbox: true,
            ..CompeteOptions::default()
        };
        // `slow` would pass after 25 seconds; `quick` passes once check.sh does.
        let command = "case \"$(cat answer.txt)\" in slow) sleep 25;; esac; sh check.sh";
        let began = Instant::now();
        let report =
            compete_with_options(dir.path(), &config(dir.path()), &candidates, command, &options)
                .unwrap();
        assert!(began.elapsed() < Duration::from_secs(20), "the sandboxed command was not killed");
        assert_eq!(report.winner.as_deref(), Some("quick"), "{report:?}");
        assert_eq!(report.cancelled, ["slow"], "{report:?}");
    }
}
