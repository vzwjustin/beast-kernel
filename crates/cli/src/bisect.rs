//! `beast bisect`: find the first commit in a git range where a test command
//! starts failing, using a scratch worktree so the checkout is never touched.
//!
//! SIGINT and SIGTERM set a stop flag instead of ending the process, so the
//! running test command is killed and the scratch worktree removed first.

use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use beast_kernel::BeastError;
use beast_runtime::{BisectOptions, BisectOutcome, BisectReport, BisectVerdict};

pub(crate) struct BisectArgs {
    pub good: String,
    pub bad: String,
    pub test_command: String,
    pub timeout_secs: u64,
    pub descend_merges: bool,
    /// Store the result as an `experiment_result` event of this session.
    pub record_session: Option<String>,
    pub json: bool,
}

pub(crate) async fn bisect_command(workspace: &Path, args: BisectArgs) -> beast_kernel::Result<u8> {
    let stop = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    for kind in
        [tokio::signal::unix::SignalKind::interrupt(), tokio::signal::unix::SignalKind::terminate()]
    {
        let mut signal = tokio::signal::unix::signal(kind)?;
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            if signal.recv().await.is_some() {
                stop.store(true, Ordering::SeqCst);
            }
        });
    }
    let workspace = workspace.to_path_buf();
    tokio::task::spawn_blocking(move || run(&workspace, &args, &stop))
        .await
        .map_err(|error| BeastError::Other(format!("bisect stopped: {error}")))?
}

fn out(line: &str) {
    // A reader that went away must not stop the run before the worktree is removed.
    let _ = writeln!(std::io::stdout().lock(), "{line}");
}

fn run(workspace: &Path, args: &BisectArgs, stop: &AtomicBool) -> beast_kernel::Result<u8> {
    if args.timeout_secs == 0 {
        return Err(BeastError::Invalid("--timeout-secs must be at least 1".into()));
    }
    let config = beast_runtime::BeastConfig::load(workspace)?;
    let options = BisectOptions {
        good: &args.good,
        bad: &args.bad,
        test_command: &args.test_command,
        timeout: Duration::from_secs(args.timeout_secs),
        descend_merges: args.descend_merges,
    };
    let report = beast_runtime::bisect(workspace, &config, &options, stop)?;
    if let Some(session) = &args.record_session {
        let application = beast_runtime::App::open(workspace)?;
        beast_runtime::record_bisect_result(&application.store, session, &report)?;
    }
    if args.json {
        out(&serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()));
    } else {
        for line in render(&report) {
            out(&line);
        }
    }
    // Only one named commit is an answer; an ambiguous one, a wrong endpoint
    // and an empty range are reported with exit 1.
    Ok(u8::from(report.outcome != BisectOutcome::Culprit))
}

fn verdict_word(verdict: BisectVerdict) -> &'static str {
    match verdict {
        BisectVerdict::Pass => "pass",
        BisectVerdict::Fail => "fail",
        BisectVerdict::Skip => "skip",
    }
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

fn render(report: &BisectReport) -> Vec<String> {
    let mut lines = vec![format!(
        "range: {} first-parent commit(s) in {}..{}",
        report.range_commits,
        short(&report.good),
        short(&report.bad)
    )];
    lines.push(report.message.clone());
    for merge in &report.merge_path {
        lines.push(format!("through merge {}  {}", short(&merge.commit), merge.subject));
    }
    if let Some(culprit) = &report.culprit {
        lines.push(format!("commit:  {}", culprit.commit));
        lines.push(format!("subject: {}", culprit.subject));
        lines.push(format!("date:    {}", culprit.author_date));
        lines.push(format!("changed {} file(s):", culprit.files.len()));
        lines.extend(culprit.files.iter().map(|file| format!("  {file}")));
    }
    for candidate in &report.candidates {
        lines.push(format!(
            "candidate {}  {}  {}  ({} file(s): {})",
            short(&candidate.commit),
            candidate.author_date,
            candidate.subject,
            candidate.files.len(),
            candidate.files.join(", ")
        ));
    }
    if !report.tested.is_empty() {
        lines.push(format!("tested {} commit(s):", report.commits_tested));
        lines.push("  commit        role       verdict  exit  subject".to_string());
        for run in &report.tested {
            let verdict = if run.timed_out {
                "fail (timed out)".to_string()
            } else {
                verdict_word(run.verdict).to_string()
            };
            let exit = run.exit_code.map_or_else(|| "-".to_string(), |code| code.to_string());
            lines.push(format!(
                "  {:<12}  {:<9}  {verdict:<7}  {exit:<4}  {}",
                short(&run.commit),
                run.role,
                run.subject
            ));
        }
    }
    lines.push(format!("note: {}", report.note));
    lines
}
