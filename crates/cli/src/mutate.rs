//! `beast mutate`: change one file in small ways and report whether a test
//! command notices each change.
//!
//! The file must be inside the workspace, tracked by git, and unmodified, so
//! a committed copy always exists. Its original bytes are backed up under
//! `.beast/mutate-backup/` before the first mutant and restored after every
//! mutant, on an error, on a panic, and on SIGINT or SIGTERM. The backup is
//! deleted only after a restore that read back the same bytes. This is a
//! report, not a gate: survivors do not change the exit code.
//!
//! The test command runs through the guarded shell path that `beast verify`
//! uses for a contract command: the workspace policy's Exec check (a policy
//! that denies exec makes this command refuse before any mutant is written),
//! network isolation, the configured limits and filesystem sandbox.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use beast_kernel::BeastError;
use beast_verify::{MutantOutcome, MutationGuard};

pub(crate) struct MutateArgs {
    pub file: PathBuf,
    pub test_command: String,
    pub max: usize,
    pub timeout_secs: u64,
    pub json: bool,
}

const SURVIVOR_NOTE: &str = "a SURVIVED mutant means the test command still exited 0 with that change: the tests do not notice it (it may also be an equivalent mutant; this tool cannot tell)";

/// Run `beast mutate`. SIGINT and SIGTERM set a stop flag instead of ending
/// the process, so the running test command is killed and the file restored.
pub(crate) async fn mutate_command(workspace: &Path, args: MutateArgs) -> beast_kernel::Result<u8> {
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
    tokio::task::spawn_blocking(move || run_mutations(&workspace, &args, stop))
        .await
        .map_err(|error| BeastError::Other(format!("mutation run stopped: {error}")))?
}

fn out(line: &str) {
    // A reader that went away must not stop the run before the file is restored.
    let _ = writeln!(std::io::stdout().lock(), "{line}");
}

fn invalid(message: impl Into<String>) -> BeastError {
    BeastError::Invalid(message.into())
}

fn run_failure(error: String) -> BeastError {
    if error == "interrupted" {
        BeastError::Interrupted
    } else {
        BeastError::Other(error)
    }
}

fn run_mutations(
    workspace: &Path,
    args: &MutateArgs,
    stop: Arc<AtomicBool>,
) -> beast_kernel::Result<u8> {
    if args.test_command.trim().is_empty() {
        return Err(invalid("--test-command must not be empty"));
    }
    if args.max == 0 || args.timeout_secs == 0 {
        return Err(invalid("--max and --timeout-secs must be at least 1"));
    }
    let path = crate::file_in_workspace(workspace, &args.file)?;
    if !std::fs::metadata(&path).is_ok_and(|meta| meta.is_file()) {
        return Err(invalid(format!("{} is not a file in the workspace", args.file.display())));
    }
    let relative =
        path.strip_prefix(workspace).unwrap_or(&path).to_string_lossy().replace('\\', "/");
    let backup = workspace.join(".beast").join("mutate-backup").join(&relative);
    // Before the git check: after a killed run the file is dirty, and the
    // right advice is the backup, not "commit".
    MutationGuard::refuse_stale_backup(&path, &backup).map_err(invalid)?;
    refuse_unless_committed(workspace, &relative)?;

    let source = std::fs::read_to_string(&path)
        .map_err(|error| invalid(format!("{relative} is not readable UTF-8 text: {error}")))?;
    let sites = beast_index::mutation_sites(&relative, &source).map_err(invalid)?;
    let found = sites.len();
    let sites = beast_index::sample_sites(sites, args.max);

    // A workspace that was never initialized has the default policy.
    let config = if workspace.join(".beast/config.toml").exists() {
        beast_runtime::BeastConfig::load(workspace)?
    } else {
        beast_runtime::BeastConfig::for_workspace(workspace)
    };
    let runner = config.stoppable_command_runner(config.policy_for(workspace), Some(stop));
    let guard = MutationGuard::arm(&path, &backup).map_err(invalid)?;
    if guard.original() != source.as_bytes() {
        guard.finish().map_err(BeastError::Other)?;
        return Err(invalid(format!("{relative} changed while mutate was starting")));
    }
    let limit = Duration::from_secs(args.timeout_secs);
    let baseline = guard.baseline(&runner, &args.test_command, limit).map_err(|error| {
        if error == "interrupted" {
            BeastError::Interrupted
        } else {
            // The guard restores the file as it drops; no mutant was written.
            invalid(format!("the test command did not run: {error}; no mutant was run"))
        }
    })?;
    if baseline != Some(0) {
        guard.finish().map_err(BeastError::Other)?;
        let how = baseline.map_or_else(
            || format!("was still running after {}s", args.timeout_secs),
            |exit| format!("exited {exit}"),
        );
        return Err(invalid(format!(
            "the test command {how} on the unmodified {relative}; a failing baseline makes every mutant result meaningless, so no mutant was run"
        )));
    }
    if !args.json {
        out(&format!("baseline: the test command exits 0 on the unmodified {relative}"));
        if found > sites.len() {
            out(&format!(
                "testing {} of {found} mutation sites, evenly spaced; raise --max to test more",
                sites.len()
            ));
        }
    }

    let mut results = Vec::new();
    for site in &sites {
        let mutant = site.apply(guard.original());
        let outcome =
            guard.try_mutant(&runner, &args.test_command, limit, &mutant).map_err(run_failure)?;
        if !args.json {
            out(&format!(
                "{relative}:{} {} -> {}  {}",
                site.line,
                site.original,
                site.replacement,
                outcome.label()
            ));
        }
        results.push((site, outcome));
    }
    guard.finish().map_err(BeastError::Other)?;

    let total = results.len();
    let survived = results.iter().filter(|(_, o)| *o == MutantOutcome::Survived).count();
    let timed_out = results.iter().filter(|(_, o)| *o == MutantOutcome::Timeout).count();
    let killed = total - survived;
    let score = (total > 0).then(|| killed * 100 / total);
    if args.json {
        let mutants: Vec<serde_json::Value> = results
            .iter()
            .map(|(site, outcome)| {
                serde_json::json!({
                    "line": site.line,
                    "start": site.start,
                    "end": site.end,
                    "original": site.original,
                    "replacement": site.replacement,
                    "outcome": outcome.label(),
                    "exit": match outcome {
                        MutantOutcome::Killed { exit } => Some(*exit),
                        MutantOutcome::Survived => Some(0),
                        MutantOutcome::Timeout => None,
                    },
                })
            })
            .collect();
        let value = serde_json::json!({
            "file": relative,
            "test_command": args.test_command,
            "baseline_exit": 0,
            "sites_found": found,
            "mutants": mutants,
            "killed": killed,
            "timed_out": timed_out,
            "survived": survived,
            "score_percent": score,
            "note": SURVIVOR_NOTE,
        });
        out(&serde_json::to_string(&value).unwrap_or_else(|_| "{}".into()));
        return Ok(0);
    }
    if total == 0 {
        out(&format!("no mutation sites in {relative}"));
    }
    let score = score.map_or_else(|| "n/a".to_string(), |score| format!("{score}%"));
    let timeouts =
        if timed_out > 0 { format!(" ({timed_out} of them by timeout)") } else { String::new() };
    out(&format!(
        "{total} mutants, {killed} killed{timeouts}, {survived} survived, mutation score {score}"
    ));
    if survived > 0 {
        out(&format!("note: {SURVIVOR_NOTE}"));
    }
    Ok(0)
}

/// Refuse unless git tracks `relative` and lists no change to it, so the
/// user's edits can never be lost to a failed restore.
fn refuse_unless_committed(workspace: &Path, relative: &str) -> beast_kernel::Result<()> {
    let tracked = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["ls-files", "--error-unmatch", "--", relative])
        .output()
        .is_ok_and(|output| output.status.success());
    if !tracked {
        return Err(invalid(format!(
            "{relative} is not tracked by git (or the workspace is not a git repository); mutate only changes a committed file, so commit it first"
        )));
    }
    let dirty = beast_tools::dirty_paths(workspace).ok_or_else(|| {
        invalid(
            "could not read git status; mutate only runs when it can see the file is unmodified",
        )
    })?;
    if dirty.iter().any(|path| path == relative) {
        return Err(invalid(format!(
            "{relative} has uncommitted changes; commit or stash them first so mutate cannot lose them"
        )));
    }
    Ok(())
}
