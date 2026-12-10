//! Self-improvement, first narrow slice: a parameter sweep.
//!
//! `beast improve sweep` runs a TRAIN suite once for a baseline and once for
//! every combination of the swept settings, ranks the combinations, and then
//! checks the best ones on a separate VALIDATE suite. It proposes a change only
//! when a combination beats the baseline on TRAIN by a stated margin and does
//! not do worse than the baseline on VALIDATE. `--apply` writes the winning
//! values to the workspace's `.beast/config.toml` and nowhere else. `beast
//! improve revert` puts the config back from the event that `--apply` recorded.
//!
//! This is exhaustive grid search over a few numeric or named settings that
//! `beast bench` already allows to be ablated. It does not change prompts,
//! code, policy, security paths, evaluation criteria, suites, fixtures or
//! scorers, and no model writes any of it. The bench runner and its allow-list
//! are reused, not widened: a key the bench refuses is refused here with the
//! same reason, and `contract.protect_tests` is refused as well because it is an
//! evaluation criterion.

use std::fs;
use std::path::{Path, PathBuf};

use beast_kernel::{now_rfc3339, sha256_hex, BeastError, Result};
use beast_store::{db_path, SessionRow, Store};
use serde::{Deserialize, Serialize};

use crate::bench::{
    load_suite, parse_ablation, resolve_for_write, results_path_refusal, run_suite, Ablation,
    BenchOptions, Suite, Summary, NOT_EXTERNAL,
};
use crate::{apply_config_improvement, BeastConfig, IMPROVABLE_CONFIG};

/// Written into every sweep report.
pub const SWEEP_SCHEMA: &str = "beast-improve-sweep/1";

/// The most combinations a sweep will run. A larger grid is refused, not trimmed.
pub const MAX_SWEEP_GRID: usize = 16;

/// How the candidates are ordered. Printed with every table.
const ORDERING: &str =
    "pass rate on train (higher), then mean estimated cost (lower), then mean turns (lower); \
     candidates equal on all three keep the order the grid lists them (last --param varies fastest)";

/// Printed with every table: what a scripted result is and is not.
const SCRIPT_CAVEAT: &str =
    "scripted suites replay recorded replies, which do not depend on the model, so results on them \
     are mostly about budgets (whether a limit stops a recorded run early). A win here is real for \
     these tasks and settings but narrow; it says nothing about live model quality";

const EPSILON: f64 = 1e-9;

/// Words in a key that mean it touches the suites, scorer or contracts that
/// judge the sweep. The bench allow-list would refuse such a key anyway; this
/// gives the refusal a specific reason.
const EVALUATION_WORDS: &[&str] = &["suite", "scorer", "fixture", "contract", "criteria"];

fn invalid(message: impl Into<String>) -> BeastError {
    BeastError::Invalid(message.into())
}

// ------------------------------------------------------------------- params

/// One swept setting and the values to try for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SweepParam {
    pub key: String,
    pub values: Vec<String>,
}

/// Parse every `--param key=v1,v2,...`.
///
/// Each `key=value` pair goes through the bench's ablation parser, so the
/// allow-list and its refusals (policy, security, evaluation criteria, network,
/// credentials) are the bench's own. A key that names the suite, fixtures,
/// scorer or contract is refused as an evaluation input. A key given twice, a
/// value given twice, and an empty value are refused. Numbers are written in
/// their canonical form (`04` becomes `4`).
pub fn parse_sweep_params(arguments: &[String]) -> Result<Vec<SweepParam>> {
    if arguments.is_empty() {
        return Err(invalid("give at least one --param key=v1,v2,..."));
    }
    let mut params: Vec<SweepParam> = Vec::new();
    for argument in arguments {
        let (key, list) = argument
            .split_once('=')
            .ok_or_else(|| invalid(format!("--param {argument:?} must look like key=v1,v2,...")))?;
        let key = key.trim();
        let lowered = key.to_lowercase();
        if let Some(word) = EVALUATION_WORDS.iter().find(|word| lowered.contains(*word)) {
            return Err(BeastError::Protected(format!(
                "--param key {key:?} is refused: it would touch the suites, fixtures, scorer or contracts that judge the sweep ({word}); a sweep cannot change its own evaluation criteria"
            )));
        }
        if params.iter().any(|seen| seen.key == key) {
            return Err(invalid(format!("--param key {key} is given twice")));
        }
        let mut values: Vec<String> = Vec::new();
        for raw in list.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                return Err(invalid(format!("--param {key}: a value is empty")));
            }
            let ablation = parse_ablation(&format!("{key}={raw}"))?;
            let value = if key == "model" {
                ablation.value
            } else {
                ablation.value.parse::<u64>().map_or(ablation.value, |number| number.to_string())
            };
            if values.contains(&value) {
                return Err(invalid(format!("--param {key}: value {value} is given twice")));
            }
            values.push(value);
        }
        params.push(SweepParam { key: key.to_string(), values });
    }
    Ok(params)
}

/// Every combination of the swept values, the last param varying fastest.
/// A grid larger than [`MAX_SWEEP_GRID`] is refused.
fn sweep_grid(params: &[SweepParam]) -> Result<Vec<Vec<Ablation>>> {
    let mut size: usize = 1;
    for param in params {
        size = size.saturating_mul(param.values.len());
    }
    if size > MAX_SWEEP_GRID {
        return Err(invalid(format!(
            "the grid has {size} combinations; the limit is {MAX_SWEEP_GRID}. Give fewer values or fewer --param"
        )));
    }
    let mut grid: Vec<Vec<Ablation>> = vec![Vec::new()];
    for param in params {
        let mut next = Vec::with_capacity(grid.len() * param.values.len());
        for prefix in &grid {
            for value in &param.values {
                let mut row = prefix.clone();
                row.push(Ablation { key: param.key.clone(), value: value.clone() });
                next.push(row);
            }
        }
        grid = next;
    }
    Ok(grid)
}

// ------------------------------------------------------------ config access

/// The value `config` holds for an allow-listed key, as text.
fn config_value(config: &BeastConfig, key: &str) -> Option<String> {
    Some(match key {
        "budget.max_input_tokens" => config.budget.max_input_tokens.to_string(),
        "budget.max_output_tokens" => config.budget.max_output_tokens.to_string(),
        "budget.max_requests" => config.budget.max_requests.to_string(),
        "budget.max_cost_micros" => config.budget.max_cost_micros.to_string(),
        "budget.max_tool_calls" => config.budget.max_tool_calls.to_string(),
        "budget.max_wall_ms" => config.budget.max_wall_ms.to_string(),
        "budget.max_loop_turns" => config.budget.max_loop_turns.to_string(),
        "max_escalations" => config.max_escalations.to_string(),
        "transcript_token_budget" => config.transcript_token_budget.to_string(),
        "max_output_tokens" => config.max_output_tokens.to_string(),
        "raw_output_bytes" => config.raw_output_bytes.to_string(),
        "model" => config.model.clone(),
        _ => return None,
    })
}

/// The workspace's configuration, or the built-in default when it has none.
fn current_config(workspace: &Path) -> Result<(BeastConfig, bool)> {
    if workspace.join(IMPROVABLE_CONFIG).is_file() {
        Ok((BeastConfig::load(workspace)?, true))
    } else {
        Ok((BeastConfig::for_workspace(workspace), false))
    }
}

// ------------------------------------------------------------------- report

/// What one configuration scored on one suite.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Score {
    pub runs: usize,
    pub passed: usize,
    pub errored: usize,
    pub pass_rate: f64,
    pub mean_cost_micros_estimate: f64,
    pub mean_turns: f64,
}

impl From<&Summary> for Score {
    fn from(summary: &Summary) -> Self {
        Self {
            runs: summary.runs,
            passed: summary.passed,
            errored: summary.errored,
            pass_rate: summary.pass_rate,
            mean_cost_micros_estimate: summary.mean_cost_micros_estimate,
            mean_turns: summary.mean_turns,
        }
    }
}

/// Why a candidate was or was not proposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateVerdict {
    /// The best-ranked candidate that beat the baseline on train by the margin
    /// and did not regress on validate.
    Winner,
    /// Beat the baseline on train by the margin, but scored lower than the
    /// baseline on validate.
    BlockedValidateRegression,
    /// Did not beat the baseline on train by at least the margin.
    NoTrainGain,
    /// Beat the baseline on train, but a better-ranked candidate was accepted
    /// first, so this one was not run on validate.
    NotValidated,
    /// A run errored, so the numbers are not trusted.
    NotTrusted,
}

impl CandidateVerdict {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Winner => "WINNER",
            Self::BlockedValidateRegression => "blocked: validate regression",
            Self::NoTrainGain => "no train gain",
            Self::NotValidated => "gain, not validated (outranked)",
            Self::NotTrusted => "not trusted: errored runs",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SuiteRef {
    pub id: String,
    pub path: String,
    pub content_sha256: String,
    pub tasks: usize,
}

impl SuiteRef {
    fn of(suite: &Suite) -> Self {
        Self {
            id: suite.id.clone(),
            path: suite.path.display().to_string(),
            content_sha256: suite.content_sha256.clone(),
            tasks: suite.tasks.len(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Baseline {
    /// The swept keys at the values the workspace holds now.
    pub values: Vec<Ablation>,
    /// Where those values came from.
    pub source: String,
    pub train: Score,
    pub validate: Score,
}

#[derive(Clone, Debug, Serialize)]
pub struct CandidateRow {
    /// 1 is the best on train.
    pub rank: usize,
    pub values: Vec<Ablation>,
    pub train: Score,
    /// Pass-rate difference to the baseline on train, as a fraction.
    pub train_gain: f64,
    /// Only candidates that beat the baseline on train are run on validate.
    pub validate: Option<Score>,
    pub verdict: CandidateVerdict,
    pub detail: String,
}

/// One setting a proposal changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Proposal {
    pub changes: Vec<Change>,
    pub train_gain: f64,
    /// Validate pass rate of the winner minus the baseline's. Zero or more.
    pub validate_delta: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SweepReport {
    pub schema: String,
    pub note: String,
    pub caveat: String,
    pub ordering: String,
    pub created_at: String,
    pub train: SuiteRef,
    pub validate: SuiteRef,
    pub repeat: u32,
    /// The least train gain (a fraction of pass rate) a candidate needs.
    pub min_gain: f64,
    pub grid_size: usize,
    pub baseline: Baseline,
    /// Ranked on train, best first.
    pub candidates: Vec<CandidateRow>,
    pub proposal: Option<Proposal>,
    pub conclusion: String,
}

// ------------------------------------------------------------------ options

/// What to run.
#[derive(Clone, Debug)]
pub struct SweepOptions {
    /// Runs per task, at least 1.
    pub repeat: u32,
    /// The least train gain, as a fraction of pass rate. `None` means one task.
    pub min_gain: Option<f64>,
    /// Where to write the JSON report, if anywhere.
    pub report_path: Option<PathBuf>,
}

// -------------------------------------------------------------------- paths

/// Why a suite file may not be used as train or validate: the protected paths
/// of the self-improvement rules, checked on the name and on the file it leads
/// to. The holdout, `security/` and `contracts/protected` are for humans.
fn suite_path_refusal(path: &Path) -> Option<String> {
    let reason = results_path_refusal(path)
        .or_else(|| path.canonicalize().ok().and_then(|real| results_path_refusal(&real)))?;
    Some(format!(
        "{}: {reason}; a sweep may not read protected suites or the holdout, which are for humans",
        path.display()
    ))
}

/// Why the report may not be written at `path`, if it may not: a protected
/// directory, a suite file, a fixture, or the workspace's own `.beast/` state
/// (only `.beast/bench/` and `.beast/improve/` are open to results).
fn report_path_refusal(path: &Path, workspace: &Path, suites: &[&Suite]) -> Option<String> {
    if let Some(reason) = results_path_refusal(path) {
        return Some(format!("{}: {reason}", path.display()));
    }
    let target = resolve_for_write(path);
    for suite in suites {
        if suite.path.canonicalize().is_ok_and(|file| file == target) {
            return Some(format!("{}: is the suite file {}", path.display(), suite.path.display()));
        }
        for task in &suite.tasks {
            let fixture = suite.dir.join(&task.fixture);
            if fixture.canonicalize().is_ok_and(|root| target.starts_with(root)) {
                return Some(format!(
                    "{}: is inside the fixture {}, which is a read-only input",
                    path.display(),
                    fixture.display()
                ));
            }
        }
    }
    let state = resolve_for_write(&workspace.join(".beast"));
    if target.starts_with(&state)
        && !target.starts_with(state.join("bench"))
        && !target.starts_with(state.join("improve"))
    {
        return Some(format!(
            "{}: is inside .beast/, which only `--apply` may change (and only config.toml)",
            path.display()
        ));
    }
    None
}

fn load_sweep_suites(train: &Path, validate: &Path) -> Result<(Suite, Suite)> {
    for path in [train, validate] {
        if let Some(refusal) = suite_path_refusal(path) {
            return Err(BeastError::Protected(refusal));
        }
    }
    if let (Ok(a), Ok(b)) = (train.canonicalize(), validate.canonicalize()) {
        if a == b {
            return Err(invalid(
                "--train and --validate are the same file; validation must be a different suite",
            ));
        }
    }
    let train_suite = load_suite(train)?;
    let validate_suite = load_suite(validate)?;
    if train_suite.id == validate_suite.id {
        return Err(invalid(format!(
            "--train and --validate have the same suite id {}; validation must be a different suite",
            train_suite.id
        )));
    }
    let shared: Vec<&str> = train_suite
        .tasks
        .iter()
        .filter(|task| validate_suite.tasks.iter().any(|other| other.id == task.id))
        .map(|task| task.id.as_str())
        .collect();
    if !shared.is_empty() {
        return Err(invalid(format!(
            "--train and --validate share task ids ({}); validation must use different tasks",
            shared.join(", ")
        )));
    }
    for suite in [&train_suite, &validate_suite] {
        if suite.has_live_tasks() {
            return Err(BeastError::Protected(format!(
                "suite {} has live tasks, which call the provider and may spend money; the sweep runs scripted suites only",
                suite.id
            )));
        }
    }
    Ok((train_suite, validate_suite))
}

// -------------------------------------------------------------------- sweep

fn percent(rate: f64) -> String {
    format!("{:.1}%", rate * 100.0)
}

fn values_text(values: &[Ablation]) -> String {
    values.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ")
}

fn rank_order(a: &CandidateRow, b: &CandidateRow) -> std::cmp::Ordering {
    b.train
        .passed
        .cmp(&a.train.passed)
        .then(a.train.mean_cost_micros_estimate.total_cmp(&b.train.mean_cost_micros_estimate))
        .then(a.train.mean_turns.total_cmp(&b.train.mean_turns))
}

async fn score(suite: &Suite, values: &[Ablation], repeat: u32, workspace: &Path) -> Result<Score> {
    let options =
        BenchOptions { live: false, repeat, ablations: values.to_vec(), keep_workspaces: false };
    let results = run_suite(suite, &options, workspace).await?;
    Ok(Score::from(&results.summary))
}

/// Run the sweep. Nothing in `workspace` is written: every run happens in a
/// temporary workspace copied from a fixture, the config is only read, and the
/// report goes to `options.report_path`, which must not be a suite, a fixture,
/// a protected path, or `.beast/` state.
pub async fn run_sweep(
    workspace: &Path,
    train: &Path,
    validate: &Path,
    params: &[SweepParam],
    options: &SweepOptions,
) -> Result<SweepReport> {
    if options.repeat == 0 {
        return Err(invalid("--repeat must be at least 1"));
    }
    if let Some(gain) = options.min_gain {
        if !gain.is_finite() || !(0.0..=1.0).contains(&gain) {
            return Err(invalid("--min-gain must be between 0 and 1 (a fraction of pass rate)"));
        }
    }
    let grid = sweep_grid(params)?;
    let (train_suite, validate_suite) = load_sweep_suites(train, validate)?;
    if let Some(path) = &options.report_path {
        if let Some(refusal) =
            report_path_refusal(path, workspace, &[&train_suite, &validate_suite])
        {
            return Err(BeastError::Protected(refusal));
        }
    }
    let min_gain = options.min_gain.unwrap_or(1.0 / train_suite.tasks.len() as f64);

    // The baseline is the workspace's current value of every swept key.
    let (config, from_file) = current_config(workspace)?;
    let mut baseline_values = Vec::new();
    for param in params {
        let value = config_value(&config, &param.key).ok_or_else(|| {
            invalid(format!("{} cannot be read from the configuration", param.key))
        })?;
        baseline_values.push(Ablation { key: param.key.clone(), value });
    }
    let baseline = Baseline {
        source: if from_file {
            format!("current values in {IMPROVABLE_CONFIG}")
        } else {
            format!("built-in defaults ({IMPROVABLE_CONFIG} does not exist)")
        },
        train: score(&train_suite, &baseline_values, options.repeat, workspace).await?,
        validate: score(&validate_suite, &baseline_values, options.repeat, workspace).await?,
        values: baseline_values,
    };
    let baseline_trusted = baseline.train.errored == 0 && baseline.validate.errored == 0;

    let mut rows: Vec<CandidateRow> = Vec::new();
    for values in &grid {
        let train_score = score(&train_suite, values, options.repeat, workspace).await?;
        rows.push(CandidateRow {
            rank: 0,
            values: values.clone(),
            train_gain: (train_score.passed as f64 - baseline.train.passed as f64)
                / train_score.runs.max(1) as f64,
            train: train_score,
            validate: None,
            verdict: CandidateVerdict::NoTrainGain,
            detail: String::new(),
        });
    }
    // A stable sort: equal candidates keep grid order.
    rows.sort_by(rank_order);

    let mut winner: Option<usize> = None;
    for (index, row) in rows.iter_mut().enumerate() {
        row.rank = index + 1;
        let (verdict, detail) = if !baseline_trusted {
            (CandidateVerdict::NotTrusted, "a baseline run errored".to_string())
        } else if row.train.errored > 0 {
            (CandidateVerdict::NotTrusted, "a train run errored".to_string())
        } else if row.train.passed <= baseline.train.passed || row.train_gain + EPSILON < min_gain {
            (
                CandidateVerdict::NoTrainGain,
                format!(
                    "train {} vs baseline {}; needs a gain of at least {:.1} points",
                    percent(row.train.pass_rate),
                    percent(baseline.train.pass_rate),
                    min_gain * 100.0
                ),
            )
        } else if winner.is_some() {
            (CandidateVerdict::NotValidated, "a better-ranked candidate was accepted".into())
        } else {
            let validated = score(&validate_suite, &row.values, options.repeat, workspace).await?;
            let outcome = if validated.errored > 0 {
                (CandidateVerdict::NotTrusted, "a validate run errored".to_string())
            } else if validated.passed < baseline.validate.passed {
                (
                    CandidateVerdict::BlockedValidateRegression,
                    format!(
                        "validate {} is below the baseline's {}",
                        percent(validated.pass_rate),
                        percent(baseline.validate.pass_rate)
                    ),
                )
            } else {
                winner = Some(index);
                (
                    CandidateVerdict::Winner,
                    format!(
                        "validate {} is not below the baseline's {}",
                        percent(validated.pass_rate),
                        percent(baseline.validate.pass_rate)
                    ),
                )
            };
            row.validate = Some(validated);
            outcome
        };
        row.verdict = verdict;
        row.detail = detail;
    }

    let proposal = winner.map(|index| {
        let row = &rows[index];
        let changes = row
            .values
            .iter()
            .zip(&baseline.values)
            .filter(|(wanted, now)| wanted.value != now.value)
            .map(|(wanted, now)| Change {
                key: wanted.key.clone(),
                from: now.value.clone(),
                to: wanted.value.clone(),
            })
            .collect();
        let validated = row.validate.as_ref().map_or(0.0, |score| score.pass_rate);
        Proposal {
            changes,
            train_gain: row.train_gain,
            validate_delta: validated - baseline.validate.pass_rate,
        }
    });
    let conclusion = conclude(&baseline, &rows, proposal.as_ref(), min_gain);
    let report = SweepReport {
        schema: SWEEP_SCHEMA.into(),
        note: NOT_EXTERNAL.into(),
        caveat: SCRIPT_CAVEAT.into(),
        ordering: ORDERING.into(),
        created_at: now_rfc3339(),
        train: SuiteRef::of(&train_suite),
        validate: SuiteRef::of(&validate_suite),
        repeat: options.repeat,
        min_gain,
        grid_size: grid.len(),
        baseline,
        candidates: rows,
        proposal,
        conclusion,
    };
    if let Some(path) = &options.report_path {
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(&report)
            .map_err(|error| invalid(format!("report: {error}")))?;
        fs::write(path, text + "\n")?;
    }
    Ok(report)
}

/// The sentence that says what the sweep did and did not conclude.
fn conclude(
    baseline: &Baseline,
    rows: &[CandidateRow],
    proposal: Option<&Proposal>,
    min_gain: f64,
) -> String {
    let limits = "Not concluded: anything about other settings, other tasks, or a live model; \
                  nothing was run against a provider.";
    if let Some(proposal) = proposal {
        let changes = proposal
            .changes
            .iter()
            .map(|change| format!("{} {} -> {}", change.key, change.from, change.to))
            .collect::<Vec<_>>()
            .join(", ");
        return format!(
            "Proposed change: {changes}. On the train suite it passed {:+.1} points more than the baseline (required: at least {:.1}), and on the validate suite it scored {:+.1} points against the baseline, so it did not regress there. {limits}",
            proposal.train_gain * 100.0,
            min_gain * 100.0,
            proposal.validate_delta * 100.0
        );
    }
    let blocked = rows
        .iter()
        .filter(|row| row.verdict == CandidateVerdict::BlockedValidateRegression)
        .count();
    let untrusted = rows.iter().filter(|row| row.verdict == CandidateVerdict::NotTrusted).count();
    let reason = if untrusted > 0 {
        format!("{untrusted} candidate(s) or the baseline had errored runs, so their numbers are not trusted")
    } else if blocked > 0 {
        format!(
            "{blocked} candidate(s) beat the baseline on train but scored lower on validate, which blocks them"
        )
    } else {
        format!(
            "no candidate beat the baseline's train pass rate of {} by at least {:.1} points",
            percent(baseline.train.pass_rate),
            min_gain * 100.0
        )
    };
    format!("No change is proposed: {reason}. The current values stay. {limits}")
}

/// The sweep as text: the ordering, the baseline, a ranked table, and the
/// conclusion.
#[must_use]
pub fn render_sweep(report: &SweepReport) -> String {
    let mut lines = vec![
        format!(
            "improve sweep: train {} ({} tasks x {} run(s)), validate {} ({} tasks x {} run(s)); {} candidate(s)",
            report.train.id,
            report.train.tasks,
            report.repeat,
            report.validate.id,
            report.validate.tasks,
            report.repeat,
            report.grid_size
        ),
        format!("NOTE: {}", report.note),
        format!("CAVEAT: {}", report.caveat),
        format!("ordering: {}", report.ordering),
        format!(
            "proposal rule: beat the baseline on train by at least {:.1} points AND score no lower than the baseline on validate",
            report.min_gain * 100.0
        ),
        String::new(),
        format!(
            "{:<5} {:<44} {:>14} {:>10} {:>6} {:>14}  {}",
            "rank", "candidate", "train", "est.cost", "turns", "validate", "verdict"
        ),
    ];
    let cost = |score: &Score| format!("${:.6}", score.mean_cost_micros_estimate / 1_000_000.0);
    let pass =
        |score: &Score| format!("{}/{} {}", score.passed, score.runs, percent(score.pass_rate));
    lines.push(format!(
        "{:<5} {:<44} {:>14} {:>10} {:>6.2} {:>14}  baseline: {}",
        "base",
        values_text(&report.baseline.values),
        pass(&report.baseline.train),
        cost(&report.baseline.train),
        report.baseline.train.mean_turns,
        pass(&report.baseline.validate),
        report.baseline.source
    ));
    for row in &report.candidates {
        lines.push(format!(
            "{:<5} {:<44} {:>14} {:>10} {:>6.2} {:>14}  {}{}",
            row.rank,
            values_text(&row.values),
            pass(&row.train),
            cost(&row.train),
            row.train.mean_turns,
            row.validate.as_ref().map_or("-".to_string(), pass),
            row.verdict.as_str(),
            if row.detail.is_empty() { String::new() } else { format!(" ({})", row.detail) }
        ));
    }
    lines.push(String::new());
    lines.push(report.conclusion.clone());
    lines.join("\n")
}

// -------------------------------------------------------------------- apply

/// What `apply_sweep_winner` did.
#[derive(Clone, Debug, Serialize)]
pub struct AppliedImprovement {
    pub path: String,
    pub changes: Vec<Change>,
    pub session_id: String,
    pub config_sha256_before: String,
    pub config_sha256_after: String,
}

/// Why `report` does not describe a strict improvement, if it does not. The
/// numbers are checked again here; the verdict stored in the report is not
/// trusted on its own.
fn strict_improvement_refusal(report: &SweepReport) -> Option<String> {
    let winners: Vec<&CandidateRow> =
        report.candidates.iter().filter(|row| row.verdict == CandidateVerdict::Winner).collect();
    let [winner] = winners.as_slice() else {
        let why = report.conclusion.split(" Not concluded").next().unwrap_or_default();
        return Some(format!("no candidate is a proposed improvement. {why}"));
    };
    let Some(proposal) = &report.proposal else {
        return Some("the report carries no proposal".into());
    };
    if proposal.changes.is_empty() {
        return Some("the proposal changes no setting".into());
    }
    if report.train.id == report.validate.id {
        return Some("train and validate are the same suite".into());
    }
    let base = &report.baseline;
    if base.train.errored > 0
        || base.validate.errored > 0
        || winner.train.errored > 0
        || winner.validate.as_ref().is_none_or(|score| score.errored > 0)
    {
        return Some("a run errored, so the numbers are not trusted".into());
    }
    let Some(validated) = &winner.validate else {
        return Some("the winner was not run on the validate suite".into());
    };
    if winner.train.runs == 0
        || winner.train.runs != base.train.runs
        || validated.runs != base.validate.runs
    {
        return Some("the baseline and the candidate were not scored on the same runs".into());
    }
    if winner.train.passed <= base.train.passed {
        return Some(format!(
            "not a strict improvement on train ({} passed, baseline {})",
            winner.train.passed, base.train.passed
        ));
    }
    let gain = (winner.train.passed - base.train.passed) as f64 / winner.train.runs as f64;
    if gain + EPSILON < report.min_gain {
        return Some(format!(
            "the train gain of {:.1} points is below the required {:.1}",
            gain * 100.0,
            report.min_gain * 100.0
        ));
    }
    if validated.passed < base.validate.passed {
        return Some(format!(
            "validate regressed ({} passed, baseline {})",
            validated.passed, base.validate.passed
        ));
    }
    for change in &proposal.changes {
        if let Err(error) = parse_ablation(&format!("{}={}", change.key, change.to)) {
            return Some(format!("{} is not a settable key: {error}", change.key));
        }
        if EVALUATION_WORDS.iter().any(|word| change.key.to_lowercase().contains(word)) {
            return Some(format!("{} touches evaluation inputs", change.key));
        }
    }
    None
}

/// `text` with every change applied to its table, written back as TOML.
///
/// The result is read back as a configuration, and compared with the original
/// as a whole: only the swept keys may differ. Comments and layout of the
/// original are not kept.
fn edited_config_text(text: &str, changes: &[Change]) -> Result<String> {
    let mut table: toml::Table =
        text.parse().map_err(|error| invalid(format!("{IMPROVABLE_CONFIG}: {error}")))?;
    for change in changes {
        let value = if change.key == "model" {
            toml::Value::String(change.to.clone())
        } else {
            let number: u64 =
                change.to.parse().map_err(|_| invalid(format!("{} is not a number", change.to)))?;
            toml::Value::Integer(
                i64::try_from(number)
                    .map_err(|_| invalid(format!("{number} does not fit a TOML integer")))?,
            )
        };
        match change.key.split_once('.') {
            Some((section, name)) => {
                let entry = table
                    .entry(section.to_string())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                let toml::Value::Table(inner) = entry else {
                    return Err(invalid(format!("{section} is not a table in the config")));
                };
                inner.insert(name.to_string(), value);
            }
            None => {
                table.insert(change.key.clone(), value);
            }
        }
    }
    let new_text = toml::to_string_pretty(&table)
        .map_err(|error| invalid(format!("{IMPROVABLE_CONFIG}: {error}")))?;

    let before: BeastConfig =
        toml::from_str(text).map_err(|error| invalid(format!("{IMPROVABLE_CONFIG}: {error}")))?;
    let after: BeastConfig = toml::from_str(&new_text)
        .map_err(|error| invalid(format!("edited config does not load: {error}")))?;
    let mut expected = serde_json::to_value(&before).map_err(|error| invalid(error.to_string()))?;
    for change in changes {
        let to = if change.key == "model" {
            serde_json::Value::String(change.to.clone())
        } else {
            serde_json::Value::from(change.to.parse::<u64>().unwrap_or(0))
        };
        let slot = match change.key.split_once('.') {
            Some((section, name)) => expected.get_mut(section).and_then(|part| part.get_mut(name)),
            None => expected.get_mut(&change.key),
        };
        *slot.ok_or_else(|| invalid(format!("{} is not in the configuration", change.key)))? = to;
    }
    if serde_json::to_value(&after).map_err(|error| invalid(error.to_string()))? != expected {
        return Err(invalid(
            "the edited config differs from the original in more than the swept keys; nothing was written",
        ));
    }
    Ok(new_text)
}

/// Write the winning values to `.beast/config.toml` and record what changed.
///
/// Refused, with nothing written, when the report is not a strict improvement
/// (checked again from its numbers), when the config no longer holds the values
/// the sweep started from, or when the guarded write refuses. The write goes
/// through [`apply_config_improvement`], the only path that may touch a file
/// under `.beast/`. The change is then recorded as a `config_improvement` event
/// in the workspace's store; if that record cannot be written the previous
/// config is put back and the error is returned.
pub fn apply_sweep_winner(workspace: &Path, report: &SweepReport) -> Result<AppliedImprovement> {
    if let Some(reason) = strict_improvement_refusal(report) {
        return Err(invalid(format!("refusing to apply: {reason}")));
    }
    let Some(proposal) = &report.proposal else {
        return Err(invalid("refusing to apply: the report carries no proposal"));
    };
    let config_path = workspace.join(IMPROVABLE_CONFIG);
    if !fs::symlink_metadata(&config_path).is_ok_and(|meta| meta.file_type().is_file()) {
        return Err(BeastError::Protected(format!(
            "{IMPROVABLE_CONFIG} must be an existing regular file; run `beast init` first"
        )));
    }
    let old_text = fs::read_to_string(&config_path)?;
    let current: BeastConfig = toml::from_str(&old_text)
        .map_err(|error| invalid(format!("{IMPROVABLE_CONFIG}: {error}")))?;
    for change in &proposal.changes {
        let now = config_value(&current, &change.key).unwrap_or_default();
        if now != change.from {
            return Err(invalid(format!(
                "refusing to apply: {} is {now} in {IMPROVABLE_CONFIG} now, but the sweep measured from {}; run the sweep again",
                change.key, change.from
            )));
        }
    }
    let new_text = edited_config_text(&old_text, &proposal.changes)?;
    apply_config_improvement(workspace, new_text.as_bytes())?;

    let session_id = format!("improve-{}", uuid::Uuid::new_v4());
    let before = sha256_hex(old_text.as_bytes());
    let after = sha256_hex(new_text.as_bytes());
    let record = (|| -> Result<()> {
        let store = Store::open(&db_path(workspace))?;
        let now = now_rfc3339();
        store.create_session(&SessionRow {
            id: session_id.clone(),
            created_at: now.clone(),
            updated_at: now,
            provider: "improve".into(),
            model: "none".into(),
            status: "applied".into(),
            workspace: workspace.display().to_string(),
            parent_id: None,
        })?;
        store.append_event(
            &session_id,
            "config_improvement",
            serde_json::json!({
                "file": IMPROVABLE_CONFIG,
                "changes": proposal.changes,
                "config_sha256_before": before,
                "config_sha256_after": after,
                // The old file, so `revert_config_improvement` can restore it.
                "config_before": old_text,
                "train": {
                    "suite": report.train.id,
                    "content_sha256": report.train.content_sha256,
                },
                "validate": {
                    "suite": report.validate.id,
                    "content_sha256": report.validate.content_sha256,
                },
                "repeat": report.repeat,
                "min_gain": report.min_gain,
                "train_gain": proposal.train_gain,
                "validate_delta": proposal.validate_delta,
                "baseline_train": report.baseline.train,
                "baseline_validate": report.baseline.validate,
                "scripted_caveat": report.caveat,
            }),
        )?;
        Ok(())
    })();
    if let Err(error) = record {
        apply_config_improvement(workspace, old_text.as_bytes())?;
        return Err(error);
    }
    Ok(AppliedImprovement {
        path: IMPROVABLE_CONFIG.into(),
        changes: proposal.changes.clone(),
        session_id,
        config_sha256_before: before,
        config_sha256_after: after,
    })
}

// ------------------------------------------------------------------- revert

/// What `revert_config_improvement` did.
#[derive(Clone, Debug, Serialize)]
pub struct RevertedImprovement {
    pub path: String,
    /// The improvement session whose change was undone.
    pub reverted_session_id: String,
    /// The changes of that improvement, which are now back at their `from` values.
    pub changes: Vec<Change>,
    pub session_id: String,
    pub config_sha256_before: String,
    pub config_sha256_after: String,
}

/// Put `.beast/config.toml` back as it was before the improvement recorded in
/// `improvement_session` (the id `--apply` printed), and record the revert as a
/// `config_revert` event in a new session.
///
/// Refused, with nothing written, when the session has no `config_improvement`
/// event; when that event did not keep the old file (it was written before
/// `--apply` began to keep it) or the kept text does not hash to the recorded
/// before-hash; when the session already has a revert; or when the config is no
/// longer the file the improvement wrote, so a later edit is never overwritten
/// (revert the later improvement first). The write goes through
/// [`apply_config_improvement`], like the apply, so it cannot reach any other
/// file; if the event cannot be recorded the config is put back as it was.
pub fn revert_config_improvement(
    workspace: &Path,
    improvement_session: &str,
) -> Result<RevertedImprovement> {
    let store = Store::open(&db_path(workspace))?;
    let events = store.events(improvement_session)?;
    let Some(event) = events.iter().find(|event| event.kind == "config_improvement") else {
        return Err(invalid(format!(
            "session {improvement_session} has no config_improvement event; use the session id `beast improve sweep --apply` printed"
        )));
    };
    if events.iter().any(|event| event.kind == "config_revert") {
        return Err(invalid(format!("{improvement_session} was already reverted")));
    }
    let payload = &event.payload;
    let text_of = |key: &str| payload.get(key).and_then(|value| value.as_str());
    let (Some(old_text), Some(before), Some(after)) =
        (text_of("config_before"), text_of("config_sha256_before"), text_of("config_sha256_after"))
    else {
        return Err(invalid(format!(
            "the event of {improvement_session} did not keep the old config text, so it cannot be restored"
        )));
    };
    if sha256_hex(old_text.as_bytes()) != before {
        return Err(invalid(format!(
            "the old config text kept in {improvement_session} does not match its recorded hash; not restoring it"
        )));
    }
    let config_path = workspace.join(IMPROVABLE_CONFIG);
    if !fs::symlink_metadata(&config_path).is_ok_and(|meta| meta.file_type().is_file()) {
        return Err(BeastError::Protected(format!(
            "{IMPROVABLE_CONFIG} must be an existing regular file; run `beast init` first"
        )));
    }
    let current_text = fs::read_to_string(&config_path)?;
    let current = sha256_hex(current_text.as_bytes());
    if current != after {
        return Err(invalid(format!(
            "{IMPROVABLE_CONFIG} has changed since {improvement_session} wrote it (hash {current}, it wrote {after}); revert the later change first or restore it by hand"
        )));
    }
    let changes: Vec<Change> =
        serde_json::from_value(payload.get("changes").cloned().unwrap_or_default())
            .map_err(|error| invalid(format!("the recorded changes cannot be read: {error}")))?;
    apply_config_improvement(workspace, old_text.as_bytes())?;

    let session_id = format!("revert-{}", uuid::Uuid::new_v4());
    let record = (|| -> Result<()> {
        let now = now_rfc3339();
        store.create_session(&SessionRow {
            id: session_id.clone(),
            created_at: now.clone(),
            updated_at: now,
            provider: "improve".into(),
            model: "none".into(),
            status: "reverted".into(),
            workspace: workspace.display().to_string(),
            parent_id: Some(improvement_session.to_string()),
        })?;
        store.append_event(
            &session_id,
            "config_revert",
            serde_json::json!({
                "file": IMPROVABLE_CONFIG,
                "reverts": improvement_session,
                "changes": changes,
                "config_sha256_before": current,
                "config_sha256_after": before,
            }),
        )?;
        // The marker that keeps the same improvement from being reverted twice.
        store.append_event(
            improvement_session,
            "config_revert",
            serde_json::json!({ "reverted_by": session_id }),
        )?;
        Ok(())
    })();
    if let Err(error) = record {
        apply_config_improvement(workspace, current_text.as_bytes())?;
        return Err(error);
    }
    Ok(RevertedImprovement {
        path: IMPROVABLE_CONFIG.into(),
        reverted_session_id: improvement_session.to_string(),
        changes,
        session_id,
        config_sha256_before: current,
        config_sha256_after: before.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn params_use_the_bench_allow_list_and_refuse_evaluation_inputs() {
        let ok = parse_sweep_params(&strings(&[
            "budget.max_requests=1,04",
            "model=mock-fast,mock-premium",
        ]))
        .unwrap();
        assert_eq!(ok[0].values, ["1", "4"]);
        assert_eq!(ok[1].values, ["mock-fast", "mock-premium"]);

        for refused in [
            "policy.allow=network",
            "security.paths=none",
            "eval.holdout=1",
            "base_url=http://x",
            "api_key_env=K",
            "fail_closed=false",
            "suite=other.toml",
            "scorer.weights=1",
            "fixture=x",
            "contract.protect_tests=false",
            "criteria=none",
        ] {
            let error = parse_sweep_params(&strings(&[refused])).unwrap_err();
            assert!(matches!(error, BeastError::Protected(_)), "{refused}: {error}");
        }
        for bad in [
            "nonsense=1",
            "budget.max_requests=many",
            "budget.max_requests=",
            "budget.max_requests=1,,2",
            "budget.max_requests=2,02",
            "x",
        ] {
            assert!(parse_sweep_params(&strings(&[bad])).is_err(), "{bad}");
        }
        assert!(parse_sweep_params(&[]).is_err());
        assert!(parse_sweep_params(&strings(&["model=a", "model=b"])).is_err());
    }

    #[test]
    fn the_grid_is_the_product_in_order_and_is_capped() {
        let params =
            parse_sweep_params(&strings(&["budget.max_requests=2,4", "budget.max_tool_calls=3,9"]))
                .unwrap();
        let grid = sweep_grid(&params).unwrap();
        let text: Vec<String> = grid.iter().map(|row| values_text(row)).collect();
        assert_eq!(
            text,
            [
                "budget.max_requests=2 budget.max_tool_calls=3",
                "budget.max_requests=2 budget.max_tool_calls=9",
                "budget.max_requests=4 budget.max_tool_calls=3",
                "budget.max_requests=4 budget.max_tool_calls=9",
            ]
        );
        let wide = parse_sweep_params(&strings(&[
            "budget.max_requests=1,2,3,4,5",
            "budget.max_tool_calls=1,2,3,4",
        ]))
        .unwrap();
        let error = sweep_grid(&wide).unwrap_err().to_string();
        assert!(error.contains("20 combinations") && error.contains("16"), "{error}");
        let edge = parse_sweep_params(&strings(&[
            "budget.max_requests=1,2,3,4",
            "budget.max_tool_calls=1,2,3,4",
        ]))
        .unwrap();
        assert_eq!(sweep_grid(&edge).unwrap().len(), 16);
    }

    fn score_of(passed: usize, runs: usize) -> Score {
        Score {
            runs,
            passed,
            errored: 0,
            pass_rate: passed as f64 / runs as f64,
            mean_cost_micros_estimate: 0.0,
            mean_turns: 2.0,
        }
    }

    fn report(
        train: (usize, usize),
        validate: (usize, usize),
        base_validate: usize,
    ) -> SweepReport {
        let key =
            |value: &str| vec![Ablation { key: "budget.max_requests".into(), value: value.into() }];
        let suite = |id: &str| SuiteRef {
            id: id.into(),
            path: format!("{id}.toml"),
            content_sha256: "0".repeat(64),
            tasks: 2,
        };
        SweepReport {
            schema: SWEEP_SCHEMA.into(),
            note: NOT_EXTERNAL.into(),
            caveat: SCRIPT_CAVEAT.into(),
            ordering: ORDERING.into(),
            created_at: String::new(),
            train: suite("t"),
            validate: suite("v"),
            repeat: 1,
            min_gain: 0.5,
            grid_size: 1,
            baseline: Baseline {
                values: key("2"),
                source: "test".into(),
                train: score_of(1, 2),
                validate: score_of(base_validate, 2),
            },
            candidates: vec![CandidateRow {
                rank: 1,
                values: key("4"),
                train: score_of(train.0, train.1),
                train_gain: 0.5,
                validate: Some(score_of(validate.0, validate.1)),
                verdict: CandidateVerdict::Winner,
                detail: String::new(),
            }],
            proposal: Some(Proposal {
                changes: vec![Change {
                    key: "budget.max_requests".into(),
                    from: "2".into(),
                    to: "4".into(),
                }],
                train_gain: 0.5,
                validate_delta: 0.0,
            }),
            conclusion: String::new(),
        }
    }

    #[test]
    fn a_report_that_is_not_a_strict_improvement_is_refused_from_its_numbers() {
        assert_eq!(strict_improvement_refusal(&report((2, 2), (2, 2), 2)), None);
        // Same train score as the baseline: not strict, whatever the verdict says.
        let refusal = strict_improvement_refusal(&report((1, 2), (2, 2), 2)).unwrap();
        assert!(refusal.contains("strict improvement"), "{refusal}");
        // Validate below the baseline.
        let refusal = strict_improvement_refusal(&report((2, 2), (1, 2), 2)).unwrap();
        assert!(refusal.contains("validate regressed"), "{refusal}");
        // Gain below the margin.
        let mut small = report((2, 2), (2, 2), 2);
        small.min_gain = 0.75;
        assert!(strict_improvement_refusal(&small).unwrap().contains("below the required"));
        // Same suite on both sides.
        let mut same = report((2, 2), (2, 2), 2);
        same.validate.id = "t".into();
        assert!(strict_improvement_refusal(&same).unwrap().contains("same suite"));
        // No winner.
        let mut none = report((2, 2), (2, 2), 2);
        none.candidates[0].verdict = CandidateVerdict::NoTrainGain;
        assert!(strict_improvement_refusal(&none).is_some());
        // A key that is not settable, or that touches evaluation inputs.
        let mut bad = report((2, 2), (2, 2), 2);
        bad.proposal.as_mut().unwrap().changes[0].key = "policy.allow".into();
        assert!(strict_improvement_refusal(&bad).is_some());
        let mut eval = report((2, 2), (2, 2), 2);
        eval.proposal.as_mut().unwrap().changes[0].key = "contract.protect_tests".into();
        assert!(strict_improvement_refusal(&eval).is_some());
    }

    #[test]
    fn editing_the_config_changes_only_the_swept_keys() {
        let dir = tempfile::tempdir().unwrap();
        let config = BeastConfig::for_workspace(dir.path());
        let text = toml::to_string_pretty(&config).unwrap();
        let changes = vec![
            Change { key: "budget.max_requests".into(), from: "40".into(), to: "7".into() },
            Change { key: "max_escalations".into(), from: "0".into(), to: "2".into() },
            Change { key: "model".into(), from: "mock-fast".into(), to: "mock-premium".into() },
        ];
        let edited = edited_config_text(&text, &changes).unwrap();
        let after: BeastConfig = toml::from_str(&edited).unwrap();
        assert_eq!(after.budget.max_requests, 7);
        assert_eq!(after.max_escalations, 2);
        assert_eq!(after.model, "mock-premium");
        // Everything else is as it was.
        assert_eq!(after.budget.max_tool_calls, config.budget.max_tool_calls);
        assert_eq!(after.policy, config.policy);
        assert_eq!(after.provider, config.provider);
        assert_eq!(after.fail_closed, config.fail_closed);
    }

    #[test]
    fn apply_writes_only_the_config_through_the_guarded_path_and_records_it() {
        let dir = tempfile::tempdir().unwrap();
        crate::App::init(dir.path()).unwrap();
        let path = dir.path().join(".beast/config.toml");
        let mut config = BeastConfig::load(dir.path()).unwrap();
        config.budget.max_requests = 2;
        config.save(dir.path()).unwrap();
        fs::write(dir.path().join("other.txt"), "keep\n").unwrap();
        let before = fs::read_to_string(&path).unwrap();

        // A report that is not a strict improvement writes nothing.
        let refusal = apply_sweep_winner(dir.path(), &report((1, 2), (2, 2), 2)).unwrap_err();
        assert!(refusal.to_string().contains("refusing to apply"), "{refusal}");
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        // A config that moved since the sweep is refused.
        let mut moved = report((2, 2), (2, 2), 2);
        moved.proposal.as_mut().unwrap().changes[0].from = "3".into();
        assert!(apply_sweep_winner(dir.path(), &moved)
            .unwrap_err()
            .to_string()
            .contains("run the sweep again"));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        let applied = apply_sweep_winner(dir.path(), &report((2, 2), (2, 2), 2)).unwrap();
        assert_eq!(applied.changes[0].to, "4");
        assert_eq!(BeastConfig::load(dir.path()).unwrap().budget.max_requests, 4);
        assert_eq!(fs::read_to_string(dir.path().join("other.txt")).unwrap(), "keep\n");
        assert_eq!(applied.config_sha256_before, sha256_hex(before.as_bytes()));
        assert_eq!(
            applied.config_sha256_after,
            sha256_hex(fs::read_to_string(&path).unwrap().as_bytes())
        );
        let store = Store::open(&db_path(dir.path())).unwrap();
        let events = store.events(&applied.session_id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "config_improvement");
        assert_eq!(events[0].payload["changes"][0]["key"], "budget.max_requests");
        assert_eq!(events[0].payload["changes"][0]["from"], "2");
        assert_eq!(events[0].payload["changes"][0]["to"], "4");
        store.verify_chain(&applied.session_id).unwrap();
    }

    #[test]
    fn revert_restores_the_old_config_text_once_and_never_over_a_later_edit() {
        let dir = tempfile::tempdir().unwrap();
        crate::App::init(dir.path()).unwrap();
        let path = dir.path().join(".beast/config.toml");
        let mut config = BeastConfig::load(dir.path()).unwrap();
        config.budget.max_requests = 2;
        config.save(dir.path()).unwrap();
        // A comment the sweep's rewrite drops, so a revert that rebuilt the file from
        // values would not give back these bytes.
        let before = format!("# my notes\n{}", fs::read_to_string(&path).unwrap());
        fs::write(&path, &before).unwrap();
        fs::write(dir.path().join("other.txt"), "keep\n").unwrap();

        let applied = apply_sweep_winner(dir.path(), &report((2, 2), (2, 2), 2)).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        assert_ne!(written, before);

        // Nothing to revert in a session that applied nothing, or that does not exist.
        for session in ["no-such-session", "revert-nothing"] {
            let error = revert_config_improvement(dir.path(), session).unwrap_err().to_string();
            assert!(error.contains("no config_improvement event"), "{session}: {error}");
        }
        // A later edit is not overwritten.
        fs::write(&path, format!("{written}# edited later\n")).unwrap();
        let error =
            revert_config_improvement(dir.path(), &applied.session_id).unwrap_err().to_string();
        assert!(error.contains("has changed since"), "{error}");
        assert!(fs::read_to_string(&path).unwrap().ends_with("# edited later\n"));
        fs::write(&path, &written).unwrap();

        let reverted = revert_config_improvement(dir.path(), &applied.session_id).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert_eq!(BeastConfig::load(dir.path()).unwrap().budget.max_requests, 2);
        assert_eq!(fs::read_to_string(dir.path().join("other.txt")).unwrap(), "keep\n");
        assert_eq!(reverted.reverted_session_id, applied.session_id);
        assert_eq!(reverted.config_sha256_before, applied.config_sha256_after);
        assert_eq!(reverted.config_sha256_after, applied.config_sha256_before);
        assert_eq!(reverted.changes, applied.changes);

        let store = Store::open(&db_path(dir.path())).unwrap();
        let events = store.events(&reverted.session_id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "config_revert");
        assert_eq!(events[0].payload["reverts"], applied.session_id.as_str());
        store.verify_chain(&reverted.session_id).unwrap();
        store.verify_chain(&applied.session_id).unwrap();

        // The same improvement is not reverted twice, even if the config is put back by hand.
        fs::write(&path, &written).unwrap();
        let error =
            revert_config_improvement(dir.path(), &applied.session_id).unwrap_err().to_string();
        assert!(error.contains("already reverted"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), written);
    }

    #[test]
    fn revert_refuses_an_event_that_did_not_keep_the_old_text_or_whose_text_is_not_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        crate::App::init(dir.path()).unwrap();
        let path = dir.path().join(".beast/config.toml");
        let current = fs::read_to_string(&path).unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        let record = |id: &str, payload: serde_json::Value| {
            let now = now_rfc3339();
            store
                .create_session(&SessionRow {
                    id: id.into(),
                    created_at: now.clone(),
                    updated_at: now,
                    provider: "improve".into(),
                    model: "none".into(),
                    status: "applied".into(),
                    workspace: dir.path().display().to_string(),
                    parent_id: None,
                })
                .unwrap();
            store.append_event(id, "config_improvement", payload).unwrap();
        };
        // Written before the old text was kept.
        record(
            "improve-old",
            serde_json::json!({
                "changes": [], "config_sha256_before": "0", "config_sha256_after": sha256_hex(current.as_bytes()),
            }),
        );
        // Text that is not what the before-hash names.
        record(
            "improve-forged",
            serde_json::json!({
                "changes": [],
                "config_before": "fail_closed = false\n",
                "config_sha256_before": sha256_hex(b"something else"),
                "config_sha256_after": sha256_hex(current.as_bytes()),
            }),
        );
        for (session, wanted) in [
            ("improve-old", "did not keep the old config text"),
            ("improve-forged", "does not match its recorded hash"),
        ] {
            let error = revert_config_improvement(dir.path(), session).unwrap_err().to_string();
            assert!(error.contains(wanted), "{session}: {error}");
            assert_eq!(fs::read_to_string(&path).unwrap(), current);
        }
    }

    #[test]
    fn the_config_path_refuses_a_link_that_leads_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".beast")).unwrap();
        fs::write(dir.path().join("notes.txt"), "mine\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                dir.path().join("notes.txt"),
                dir.path().join(".beast/config.toml"),
            )
            .unwrap();
            let error = apply_config_improvement(dir.path(), b"x = 1").unwrap_err();
            assert!(matches!(error, BeastError::Protected(_)), "{error}");
            assert_eq!(fs::read_to_string(dir.path().join("notes.txt")).unwrap(), "mine\n");
        }
    }

    #[test]
    fn a_config_write_that_fails_leaves_the_old_file_and_a_good_one_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let beast = dir.path().join(".beast");
        fs::create_dir_all(&beast).unwrap();
        let config = beast.join("config.toml");
        fs::write(&config, "old = 1\n").unwrap();
        // A directory where the temporary file goes makes the write fail
        // part way. The config must be exactly what it was.
        fs::create_dir(beast.join("config.toml.tmp")).unwrap();
        assert!(apply_config_improvement(dir.path(), b"new = 2\n").is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "old = 1\n");
        fs::remove_dir(beast.join("config.toml.tmp")).unwrap();
        // A stale temporary file from a crashed write does not block the next one.
        fs::write(beast.join("config.toml.tmp"), "half").unwrap();
        apply_config_improvement(dir.path(), b"new = 2\n").unwrap();
        assert_eq!(fs::read_to_string(&config).unwrap(), "new = 2\n");
        assert!(!beast.join("config.toml.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
            apply_config_improvement(dir.path(), b"new = 3\n").unwrap();
            assert_eq!(fs::metadata(&config).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn report_and_suite_paths_in_protected_places_are_refused() {
        for path in ["eval/holdout/s.toml", "security/s.toml", "contracts/protected/s.toml"] {
            assert!(suite_path_refusal(Path::new(path)).is_some(), "{path}");
        }
        assert!(suite_path_refusal(Path::new("bench/improve/train.toml")).is_none());
        let dir = tempfile::tempdir().unwrap();
        let suite = dir.path().join("s.toml");
        fs::create_dir_all(dir.path().join("fx")).unwrap();
        fs::write(dir.path().join("fx/a.txt"), "x").unwrap();
        fs::write(
            &suite,
            "id = \"s\"\n[[tasks]]\nid = \"t\"\nfixture = \"fx\"\ntask = \"x\"\nmode = \"script\"\n\
             [tasks.contract]\nid = \"c\"\n[[tasks.contract.requirements]]\ntype = \"file_contains\"\nid = \"r\"\npath = \"a.txt\"\ntext = \"x\"\n\
             [[tasks.script]]\ntype = \"text\"\ntext = \"ok\"\n",
        )
        .unwrap();
        let loaded = load_suite(&suite).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        for path in [
            suite.clone(),
            dir.path().join("fx/report.json"),
            dir.path().join("fx/../fx/new/report.json"),
            workspace.path().join(".beast/config.toml"),
            workspace.path().join(".beast/beast.db"),
            workspace.path().join("security/report.json"),
        ] {
            assert!(report_path_refusal(&path, workspace.path(), &[&loaded]).is_some(), "{path:?}");
        }
        for path in [
            dir.path().join("report.json"),
            workspace.path().join("report.json"),
            workspace.path().join(".beast/improve/report.json"),
            workspace.path().join(".beast/bench/report.json"),
        ] {
            assert_eq!(report_path_refusal(&path, workspace.path(), &[&loaded]), None, "{path:?}");
        }
    }
}
