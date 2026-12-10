//! Find the first commit in a git range where a test command starts failing.
//!
//! This is bisection of git history with a command the user supplies. It is not
//! checkpoint or session time travel: nothing here replays a BEAST session.
//!
//! The commits searched are the first-parent commits of `good..bad`, oldest
//! first. One detached scratch worktree under `.beast/worktrees/` is moved from
//! commit to commit, so the user's working tree, index, HEAD and branches are
//! never touched, and `git bisect` (which changes the checkout) is not used.
//! The worktree is removed when the run ends, on an error, on a panic, and when
//! the caller's stop flag ends the run.
//!
//! The test command runs through the same guarded path as the `shell` tool:
//! the Exec check, network isolation, the configured CPU, memory and file-size
//! limits, the filesystem sandbox when it is configured, and the undo of
//! changes to protected files. Its exit status is read as `git bisect run`
//! reads it: 0 is a pass, 125 means the commit cannot be tested (for example it
//! does not build) and is skipped, and any other status is a failure. A command
//! that is still running at the time limit is killed and counted as a failure
//! (the shell tool's exit status 124), and the report marks it.
//!
//! A culprit that is a merge commit only says that the merged branch broke the
//! test (or that the two sides do not work together). With `descend_merges` the
//! search goes on inside the merge's second parent: it bisects the branch's own
//! first-parent commits, from the merge base to the second parent, and names the
//! commit there. If the second parent passes by itself the merge stays the
//! culprit and the message says the failure comes from combining the sides.
//!
//! The search assumes the test passes up to some commit and fails from then on.
//! If history is not like that (a flaky test, a fix followed by a regression),
//! the commit found is still one where a pass was followed directly by a fail
//! in this run, but it need not be the only one.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use beast_kernel::{BeastError, Result};
use beast_tools::{git_in, network_isolation_available, run_guarded_shell, ToolContext};
use serde::Serialize;

use crate::compete::{scratch, Scratch};
use crate::BeastConfig;

/// What one run of the test command says about one commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    /// The command exited 125: the commit cannot be tested.
    Skip,
}

/// How the search ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SearchEnd {
    /// The commit at this index is the first bad one: its parent passed.
    Found(usize),
    /// Every commit between the last pass and the first fail was skipped. The
    /// first bad commit is one of these indices (the last one failed).
    Ambiguous(Vec<usize>),
}

/// Binary search over `len` commits, oldest first, where the commit before
/// index 0 (the good endpoint) passes and the commit at `len - 1` (the bad
/// endpoint) fails; neither is tested here. `verdict` runs the test for one
/// index. A skipped commit is set aside and the search tests the nearest
/// untested commit to the middle instead, as `git bisect` does.
pub(crate) fn search(
    len: usize,
    mut verdict: impl FnMut(usize) -> Result<Verdict>,
) -> Result<SearchEnd> {
    if len == 0 {
        return Err(BeastError::Invalid("there is no commit to search".into()));
    }
    // `lo` is the last commit known to pass (-1 is the good endpoint), `hi` the
    // first known to fail.
    let mut lo: i64 = -1;
    let mut hi: i64 = i64::try_from(len - 1).unwrap_or(i64::MAX);
    let mut skipped: HashSet<i64> = HashSet::new();
    loop {
        if hi - lo <= 1 {
            return Ok(SearchEnd::Found(hi as usize));
        }
        let target = lo + (hi - lo) / 2;
        let untested = |index: i64| index > lo && index < hi && !skipped.contains(&index);
        let pick = (0..=(hi - lo))
            .flat_map(|distance| [target - distance, target + distance])
            .find(|index| untested(*index));
        let Some(pick) = pick else {
            return Ok(SearchEnd::Ambiguous(((lo + 1) as usize..=hi as usize).collect()));
        };
        match verdict(pick as usize)? {
            Verdict::Pass => lo = pick,
            Verdict::Fail => hi = pick,
            Verdict::Skip => {
                skipped.insert(pick);
            }
        }
    }
}

/// A commit, as the report names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CommitInfo {
    pub commit: String,
    pub subject: String,
    /// The author date, ISO 8601.
    pub author_date: String,
    /// Paths the commit changed against its first parent.
    pub files: Vec<String>,
}

/// One commit the test command was run on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TestedCommit {
    pub commit: String,
    pub subject: String,
    /// `good` and `bad` for the two endpoints, `candidate` for the rest.
    pub role: &'static str,
    pub verdict: Verdict,
    pub exit_code: Option<i32>,
    /// The command was still running at the limit and was killed.
    pub timed_out: bool,
}

/// How a bisection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// One first bad commit.
    Culprit,
    /// The first bad commit is one of several, because the commits between
    /// were skipped.
    Ambiguous,
    /// The test command fails at the good revision.
    GoodFails,
    /// The test command passes at the bad revision: no transition in the range.
    BadPasses,
    /// An endpoint exited 125, so there is no pass or fail to compare.
    EndpointUntestable,
    /// `good..bad` holds no first-parent commit.
    EmptyRange,
}

/// What `beast bisect` found.
#[derive(Clone, Debug, Serialize)]
pub struct BisectReport {
    pub good: String,
    pub bad: String,
    /// First-parent commits in `good..bad`, the bad one included.
    pub range_commits: usize,
    pub outcome: Outcome,
    /// The first bad commit, for `Culprit`. With `descend_merges` and a merge as
    /// the first bad commit, the commit found inside the merged branch.
    pub culprit: Option<CommitInfo>,
    /// The merge commits `descend_merges` went through, outermost first: the
    /// culprit is on the second parent's branch of the last one. Empty when the
    /// first bad commit was not a merge or the mode was off.
    pub merge_path: Vec<CommitInfo>,
    /// The commits the first bad one is among, for `Ambiguous`, oldest first.
    pub candidates: Vec<CommitInfo>,
    /// Every commit the command was run on, in the order it was run.
    pub tested: Vec<TestedCommit>,
    pub commits_tested: usize,
    pub message: String,
    pub note: &'static str,
}

impl BisectReport {
    /// Whether one commit was named as the first bad one.
    #[must_use]
    pub fn found(&self) -> bool {
        self.outcome == Outcome::Culprit
    }
}

const NOTE: &str = "git history was searched with the command you gave, in a scratch worktree; \
                    your checkout, index, HEAD and branches were not touched. This is not \
                    checkpoint or session time travel. The search assumes the test passes up to \
                    one commit and fails from then on; a flaky test or a fix and regression in \
                    the range can make the answer one of several transitions";

/// What to bisect.
pub struct BisectOptions<'a> {
    /// A revision where the test command passes.
    pub good: &'a str,
    /// A later revision where it fails.
    pub bad: &'a str,
    /// Run with `sh -c` in a worktree of each commit.
    pub test_command: &'a str,
    /// The most one run of the command may take before it is killed.
    pub timeout: Duration,
    /// When the first bad commit is a merge, keep searching inside its second
    /// parent's branch for the commit that broke the test.
    pub descend_merges: bool,
}

pub(crate) fn git_text(repo: &Path, args: &[&str]) -> Result<String> {
    let output = git_in(repo)
        .args(args)
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(BeastError::Other(format!("git {}: {}", args.join(" "), detail.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The full hash of the commit `rev` names.
pub(crate) fn resolve(repo: &Path, rev: &str) -> Result<String> {
    if rev.trim().is_empty() || rev.starts_with('-') || rev.chars().any(char::is_whitespace) {
        return Err(BeastError::Invalid(format!("{rev:?} is not a revision")));
    }
    let output = git_in(repo)
        .args(["rev-parse", "--verify", "--quiet", &format!("{rev}^{{commit}}")])
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    let hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || hash.is_empty() {
        return Err(BeastError::Invalid(format!(
            "{rev} is not a commit in this repository (is the workspace a git checkout with that revision?)"
        )));
    }
    Ok(hash)
}

fn commit_info(repo: &Path, hash: &str) -> Result<CommitInfo> {
    let text = git_text(repo, &["log", "-1", "--format=%s%x00%aI", hash])?;
    let (subject, date) = text.trim_end_matches('\n').split_once('\0').unwrap_or((&text, ""));
    // The first parent is the base a merge is read against; a commit with no
    // parent is read against the empty tree.
    let parent = format!("{hash}^1");
    let has_parent = git_in(repo)
        .args(["rev-parse", "--verify", "--quiet", &format!("{parent}^{{commit}}")])
        .output()
        .is_ok_and(|output| output.status.success());
    let base = if has_parent { parent } else { "4b825dc642cb6eb9a060e54bf8d69288fbee4904".into() };
    let listing = git_text(
        repo,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            &base,
            hash,
        ],
    )?;
    let files =
        listing.split('\0').filter(|path| !path.is_empty()).map(str::to_string).collect::<Vec<_>>();
    Ok(CommitInfo {
        commit: hash.to_string(),
        subject: subject.to_string(),
        author_date: date.to_string(),
        files,
    })
}

/// One run of the test command on one commit.
struct Run {
    verdict: Verdict,
    exit_code: Option<i32>,
    timed_out: bool,
}

struct Runner<'a> {
    tree: &'a Scratch<'a>,
    context: ToolContext,
    command: &'a str,
    timeout: Duration,
    stop: &'a AtomicBool,
}

impl Runner<'_> {
    /// Put the scratch worktree at `hash`, with nothing left over from the
    /// commit before it, and run the test command there.
    fn run(&self, hash: &str) -> Result<Run> {
        if self.stop.load(Ordering::SeqCst) {
            return Err(BeastError::Interrupted);
        }
        git_text(&self.tree.path, &["checkout", "--detach", "--force", "--quiet", hash])?;
        // Build output and other files the last commit's run left behind would
        // otherwise decide this commit's result.
        git_text(&self.tree.path, &["clean", "-ffdxq"])?;
        let output =
            match run_guarded_shell(&self.context, self.command, self.timeout, Some(self.stop)) {
                Ok(output) => output,
                Err(error) if error == "interrupted" => return Err(BeastError::Interrupted),
                Err(error) => return Err(BeastError::PermissionDenied(error)),
            };
        let exit_code = output.exit_code;
        let verdict = match exit_code {
            Some(0) if !output.is_error => Verdict::Pass,
            Some(125) => Verdict::Skip,
            _ => Verdict::Fail,
        };
        Ok(Run { verdict, exit_code, timed_out: exit_code == Some(124) })
    }
}

/// Bisect `good..bad` in `workspace`, which must be the root of a git checkout.
/// `stop`, once set, ends the run at the next chance with
/// `BeastError::Interrupted` after the scratch worktree is removed.
pub fn bisect(
    workspace: &Path,
    config: &BeastConfig,
    options: &BisectOptions<'_>,
    stop: &AtomicBool,
) -> Result<BisectReport> {
    let mut report = bisect_range(workspace, config, options, stop)?;
    while options.descend_merges && report.outcome == Outcome::Culprit {
        let Some(merge) = report.culprit.clone() else { break };
        let Some(second) = second_parent(workspace, &merge.commit)? else { break };
        let base = git_text(workspace, &["merge-base", &format!("{}^1", merge.commit), &second])?;
        let base = base.trim().to_string();
        let inner = bisect_range(
            workspace,
            config,
            &BisectOptions { good: &base, bad: &second, ..*options },
            stop,
        )?;
        report.tested.extend(inner.tested);
        report.commits_tested = report.tested.len();
        if inner.outcome != Outcome::Culprit {
            report.message = format!(
                "first bad commit: {} {}, a merge. Its second parent {} was searched too and did                  not name one commit ({}): {}",
                short(&merge.commit),
                merge.subject,
                short(&second),
                outcome_word(inner.outcome),
                inner.message
            );
            break;
        }
        report.merge_path.push(merge);
        report.culprit = inner.culprit;
        let found = report.culprit.as_ref().map(|c| format!("{} {}", short(&c.commit), c.subject));
        report.message = format!(
            "first bad commit: {} (inside the branch merged by {})",
            found.unwrap_or_default(),
            report.merge_path.iter().map(|m| short(&m.commit)).collect::<Vec<_>>().join(", ")
        );
    }
    Ok(report)
}

fn outcome_word(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Culprit => "culprit",
        Outcome::Ambiguous => "ambiguous",
        Outcome::GoodFails => "the merge base fails",
        Outcome::BadPasses => {
            "the second parent passes by itself, so the merge itself breaks the test"
        }
        Outcome::EndpointUntestable => "an endpoint cannot be tested",
        Outcome::EmptyRange => "the branch holds no commit of its own",
    }
}

/// The second parent of `commit`, `None` when it is not a merge.
fn second_parent(repo: &Path, commit: &str) -> Result<Option<String>> {
    let output = git_in(repo)
        .args(["rev-parse", "--verify", "--quiet", &format!("{commit}^2^{{commit}}")])
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    let hash = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok((output.status.success() && !hash.is_empty()).then_some(hash))
}

/// One bisection of `options.good..options.bad`; see [`bisect`].
fn bisect_range(
    workspace: &Path,
    config: &BeastConfig,
    options: &BisectOptions<'_>,
    stop: &AtomicBool,
) -> Result<BisectReport> {
    if options.test_command.trim().is_empty() {
        return Err(BeastError::Invalid("bisect needs a test command".into()));
    }
    if options.timeout.is_zero() {
        return Err(BeastError::Invalid("the per-commit timeout must be at least 1 second".into()));
    }
    let good = resolve(workspace, options.good)?;
    let bad = resolve(workspace, options.bad)?;
    let ancestor = git_in(workspace)
        .args(["merge-base", "--is-ancestor", &good, &bad])
        .output()
        .map_err(|error| BeastError::Other(format!("git failed to start: {error}")))?;
    if !ancestor.status.success() {
        return Err(BeastError::Invalid(format!(
            "{} is not an ancestor of {}; the good revision must be in the history of the bad one",
            options.good, options.bad
        )));
    }
    let listing = git_text(
        workspace,
        &["rev-list", "--first-parent", "--reverse", &format!("{good}..{bad}")],
    )?;
    let commits: Vec<String> = listing.lines().map(str::to_string).collect();

    let mut report = BisectReport {
        good: good.clone(),
        bad: bad.clone(),
        range_commits: commits.len(),
        outcome: Outcome::EmptyRange,
        culprit: None,
        merge_path: Vec::new(),
        candidates: Vec::new(),
        tested: Vec::new(),
        commits_tested: 0,
        message: String::new(),
        note: NOTE,
    };
    if commits.is_empty() {
        report.message = "good..bad holds no commit: the bad revision is the good revision or \
                          already in its history, so there is nothing to search"
            .into();
        return Ok(report);
    }

    let run = uuid::Uuid::new_v4().simple().to_string();
    let (tree, _) = scratch(workspace, &format!("bisect-{}", &run[..8]))?;
    let runner = Runner {
        tree: &tree,
        context: ToolContext {
            policy: config.policy_for(&tree.path),
            session_id: "bisect".into(),
            claims: std::collections::HashMap::new(),
            network_isolation: network_isolation_available(),
            filesystem_sandbox: config.sandbox_enabled(),
            sandbox: config.sandbox_settings(),
            shell_limits: config.shell_limits(),
            stop: None,
        },
        command: options.test_command,
        timeout: options.timeout,
        stop,
    };
    let subject_of = |hash: &str| -> String {
        git_text(workspace, &["log", "-1", "--format=%s", hash])
            .map(|text| text.trim().to_string())
            .unwrap_or_default()
    };
    let record = |report: &mut BisectReport, hash: &str, role: &'static str, run: &Run| {
        report.tested.push(TestedCommit {
            commit: hash.to_string(),
            subject: subject_of(hash),
            role,
            verdict: run.verdict,
            exit_code: run.exit_code,
            timed_out: run.timed_out,
        });
        report.commits_tested = report.tested.len();
    };

    // The endpoints first: without a pass at one end and a fail at the other
    // there is no transition to look for, and a wrong guess would be blamed on
    // a commit that did nothing.
    let at_good = runner.run(&good)?;
    record(&mut report, &good, "good", &at_good);
    if at_good.verdict != Verdict::Pass {
        report.outcome = if at_good.verdict == Verdict::Skip {
            Outcome::EndpointUntestable
        } else {
            Outcome::GoodFails
        };
        report.message = format!(
            "the test command does not pass at the good revision {}: {}. Pick a good revision \
             where it passes (exit 0)",
            short(&good),
            describe(&at_good)
        );
        return Ok(report);
    }
    let bad_commit = commits.last().cloned().unwrap_or_else(|| bad.clone());
    let at_bad = runner.run(&bad_commit)?;
    record(&mut report, &bad_commit, "bad", &at_bad);
    if at_bad.verdict != Verdict::Fail {
        report.outcome = if at_bad.verdict == Verdict::Skip {
            Outcome::EndpointUntestable
        } else {
            Outcome::BadPasses
        };
        report.message = format!(
            "the test command does not fail at the bad revision {}: {}. There is no transition \
             in this range to find",
            short(&bad_commit),
            describe(&at_bad)
        );
        return Ok(report);
    }

    let end = search(commits.len(), |index| {
        let hash = &commits[index];
        let result = runner.run(hash)?;
        record(&mut report, hash, "candidate", &result);
        Ok(result.verdict)
    })?;
    match end {
        SearchEnd::Found(index) => {
            let info = commit_info(workspace, &commits[index])?;
            report.message = format!("first bad commit: {} {}", short(&info.commit), info.subject);
            report.culprit = Some(info);
            report.outcome = Outcome::Culprit;
        }
        SearchEnd::Ambiguous(indices) => {
            let mut infos = Vec::new();
            for index in &indices {
                infos.push(commit_info(workspace, &commits[*index])?);
            }
            report.message = format!(
                "the first bad commit is one of these {} commits; the ones before the last were \
                 skipped (exit 125), so the test cannot tell them apart",
                infos.len()
            );
            report.candidates = infos;
            report.outcome = Outcome::Ambiguous;
        }
    }
    Ok(report)
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

fn describe(run: &Run) -> String {
    match (run.verdict, run.exit_code, run.timed_out) {
        (_, _, true) => "it was still running at the time limit and was killed".into(),
        (Verdict::Skip, ..) => "it exited 125, which marks a commit that cannot be tested".into(),
        (Verdict::Pass, ..) => "it exited 0".into(),
        (Verdict::Fail, Some(code), _) => format!("it exited {code}"),
        (Verdict::Fail, None, _) => "it was ended by a signal".into(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::process::Command;

    use super::*;

    /// Verdicts for commits `0..n` where the first bad one is `k` and the
    /// indices in `skips` cannot be tested. Records what was asked.
    fn fake<'a>(
        k: usize,
        skips: &'static [usize],
        asked: &'a RefCell<Vec<usize>>,
    ) -> impl FnMut(usize) -> Result<Verdict> + 'a {
        move |index| {
            asked.borrow_mut().push(index);
            Ok(if skips.contains(&index) {
                Verdict::Skip
            } else if index >= k {
                Verdict::Fail
            } else {
                Verdict::Pass
            })
        }
    }

    #[test]
    fn finds_the_first_bad_commit_wherever_it_is_in_few_runs() {
        for n in 1..=40usize {
            for k in 0..n {
                let asked = RefCell::new(Vec::new());
                let end = search(n, fake(k, &[], &asked)).unwrap();
                assert_eq!(end, SearchEnd::Found(k), "n={n} k={k}");
                let bound = (usize::BITS - n.leading_zeros()) as usize;
                assert!(asked.borrow().len() <= bound, "n={n} k={k} asked {:?}", asked.borrow());
                // The endpoints are the caller's to test and are never asked for twice.
                let mut seen = asked.borrow().clone();
                seen.sort_unstable();
                seen.dedup();
                assert_eq!(seen.len(), asked.borrow().len());
            }
        }
    }

    #[test]
    fn a_skipped_commit_is_worked_around_when_a_neighbour_can_decide() {
        // Commit 4 cannot be tested; 3 passes and 5 fails, so the first bad
        // commit is 4 or 5 and that is all that can be said.
        let asked = RefCell::new(Vec::new());
        let end = search(10, fake(5, &[4], &asked)).unwrap();
        assert_eq!(end, SearchEnd::Ambiguous(vec![4, 5]));
        assert!(!asked.borrow().is_empty());
        // A skip that is not next to the transition does not blur it.
        let asked = RefCell::new(Vec::new());
        assert_eq!(search(10, fake(7, &[4], &asked)).unwrap(), SearchEnd::Found(7));
    }

    #[test]
    fn skipping_the_culprit_itself_names_it_and_its_skipped_neighbours() {
        let asked = RefCell::new(Vec::new());
        let end = search(10, fake(5, &[5], &asked)).unwrap();
        assert_eq!(end, SearchEnd::Ambiguous(vec![5, 6]));
        // Several skips in a row widen the answer to all of them and the next fail.
        let asked = RefCell::new(Vec::new());
        let end = search(10, fake(5, &[4, 5, 6], &asked)).unwrap();
        assert_eq!(end, SearchEnd::Ambiguous(vec![4, 5, 6, 7]));
    }

    #[test]
    fn whatever_is_skipped_the_answer_holds_the_real_culprit() {
        for n in 1..=8usize {
            for k in 0..n {
                for mask in 0u32..(1 << n) {
                    let skips: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
                    let verdict = |index: usize| {
                        Ok(if skips.contains(&index) {
                            Verdict::Skip
                        } else if index >= k {
                            Verdict::Fail
                        } else {
                            Verdict::Pass
                        })
                    };
                    // The bad endpoint is known to fail, so it is never asked.
                    match search(n, verdict).unwrap() {
                        SearchEnd::Found(found) => assert_eq!(found, k, "n={n} k={k} {skips:?}"),
                        SearchEnd::Ambiguous(among) => {
                            assert!(among.contains(&k), "n={n} k={k} {skips:?} {among:?}");
                            assert!(among.len() >= 2, "{among:?}");
                            let (last, skipped) = among.split_last().unwrap();
                            assert_eq!(*last, among[among.len() - 1]);
                            assert!(skipped.iter().all(|i| skips.contains(i)), "{among:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_error_from_the_test_ends_the_search_and_is_passed_on() {
        let result = search(8, |_| Err(BeastError::Interrupted));
        assert!(matches!(result, Err(BeastError::Interrupted)));
        assert!(search(0, |_| Ok(Verdict::Pass)).is_err());
    }

    fn git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.email=t@example.com",
                "-c",
                "user.name=t",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// Commits `c0..c{n-1}`, each writing its name to `state.txt`; `check.sh`
    /// fails once `state.txt` holds a name in `bad`.
    fn repo(n: usize, bad_from: usize) -> (tempfile::TempDir, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        // The scratch worktrees live under `.beast/`, which a user ignores.
        fs::write(dir.path().join(".git/info/exclude"), ".beast/\n").unwrap();
        fs::write(
            dir.path().join("check.sh"),
            "grep -q BROKEN state.txt && { echo 'FAILED state'; exit 1; }; exit 0\n",
        )
        .unwrap();
        let mut hashes = Vec::new();
        for index in 0..n {
            let text = if index >= bad_from { "BROKEN" } else { "fine" };
            fs::write(dir.path().join("state.txt"), format!("{text} {index}\n")).unwrap();
            git(dir.path(), &["add", "-A"]);
            git(dir.path(), &["commit", "-q", "-m", &format!("c{index}")]);
            hashes.push(git(dir.path(), &["rev-parse", "HEAD"]));
        }
        (dir, hashes)
    }

    fn options<'a>(good: &'a str, bad: &'a str, command: &'a str) -> BisectOptions<'a> {
        BisectOptions {
            good,
            bad,
            test_command: command,
            timeout: Duration::from_secs(30),
            descend_merges: false,
        }
    }

    #[test]
    fn a_real_range_names_the_commit_its_files_and_leaves_the_checkout_alone() {
        let (dir, hashes) = repo(10, 6);
        let config = BeastConfig::for_workspace(dir.path());
        let before =
            (git(dir.path(), &["status", "--porcelain"]), git(dir.path(), &["rev-parse", "HEAD"]));
        let stop = AtomicBool::new(false);
        let report =
            bisect(dir.path(), &config, &options(&hashes[0], "HEAD", "sh check.sh"), &stop)
                .unwrap();
        assert_eq!(report.outcome, Outcome::Culprit, "{report:?}");
        let culprit = report.culprit.as_ref().unwrap();
        assert_eq!(culprit.commit, hashes[6]);
        assert_eq!(culprit.subject, "c6");
        assert_eq!(culprit.files, ["state.txt"]);
        assert!(culprit.author_date.contains('T'), "{}", culprit.author_date);
        assert_eq!(report.range_commits, 9);
        // Both endpoints, then a binary search of nine commits.
        assert!(report.commits_tested <= 2 + 4, "{:?}", report.tested);
        assert_eq!(report.tested[0].role, "good");
        assert_eq!(report.tested[1].role, "bad");
        assert!(report.tested.iter().all(|t| t.role != "candidate" || t.verdict != Verdict::Skip));
        let after =
            (git(dir.path(), &["status", "--porcelain"]), git(dir.path(), &["rev-parse", "HEAD"]));
        assert_eq!(before, after);
        assert_eq!(fs::read_to_string(dir.path().join("state.txt")).unwrap(), "BROKEN 9\n");
        let left = fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count);
        assert_eq!(left, 0);
        assert_eq!(
            git(dir.path(), &["worktree", "list", "--porcelain"]).matches("worktree ").count(),
            1
        );
    }

    #[test]
    fn wrong_endpoints_and_empty_ranges_are_reported_not_searched() {
        let (dir, hashes) = repo(5, 3);
        let config = BeastConfig::for_workspace(dir.path());
        let stop = AtomicBool::new(false);
        let run = |good: &str, bad: &str, command: &str| {
            bisect(dir.path(), &config, &options(good, bad, command), &stop).unwrap()
        };
        // The same revision on both ends holds no commit.
        let report = run(&hashes[4], &hashes[4], "sh check.sh");
        assert_eq!(report.outcome, Outcome::EmptyRange);
        assert_eq!(report.commits_tested, 0);
        // The good revision already fails.
        let report = run(&hashes[3], "HEAD", "sh check.sh");
        assert_eq!(report.outcome, Outcome::GoodFails, "{report:?}");
        assert_eq!(report.commits_tested, 1);
        // The bad revision passes: no transition.
        let report = run(&hashes[0], &hashes[2], "sh check.sh");
        assert_eq!(report.outcome, Outcome::BadPasses, "{report:?}");
        assert_eq!(report.commits_tested, 2);
        // An endpoint that cannot be tested gives neither answer.
        let report = run(&hashes[0], "HEAD", "exit 125");
        assert_eq!(report.outcome, Outcome::EndpointUntestable, "{report:?}");
        // A command that outlives the limit fails, and says so.
        let slow = BisectOptions {
            good: &hashes[0],
            bad: "HEAD",
            test_command: "sleep 5",
            timeout: Duration::from_secs(1),
            descend_merges: false,
        };
        let report = bisect(dir.path(), &config, &slow, &stop).unwrap();
        assert_eq!(report.outcome, Outcome::GoodFails);
        assert!(report.tested[0].timed_out, "{report:?}");
        assert!(report.message.contains("time limit"), "{}", report.message);
    }

    #[test]
    fn bad_input_is_refused_before_a_worktree_is_made() {
        let (dir, hashes) = repo(3, 2);
        let config = BeastConfig::for_workspace(dir.path());
        let stop = AtomicBool::new(false);
        let refused = |good: &str, bad: &str, command: &str| {
            bisect(dir.path(), &config, &options(good, bad, command), &stop).unwrap_err()
        };
        assert!(matches!(refused("no-such-rev", "HEAD", "true"), BeastError::Invalid(_)));
        assert!(matches!(refused("--all", "HEAD", "true"), BeastError::Invalid(_)));
        assert!(matches!(refused(&hashes[0], "HEAD", "  "), BeastError::Invalid(_)));
        // The bad revision is older than the good one.
        assert!(matches!(refused(&hashes[2], &hashes[0], "true"), BeastError::Invalid(_)));
        let zero = BisectOptions {
            good: &hashes[0],
            bad: "HEAD",
            test_command: "true",
            timeout: Duration::ZERO,
            descend_merges: false,
        };
        assert!(matches!(bisect(dir.path(), &config, &zero, &stop), Err(BeastError::Invalid(_))));
        assert!(!dir.path().join(".beast/worktrees").exists());
    }

    #[test]
    fn a_stop_request_ends_the_run_and_removes_the_worktree() {
        let (dir, hashes) = repo(6, 4);
        let config = BeastConfig::for_workspace(dir.path());
        let stop = AtomicBool::new(false);
        let result = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                bisect(dir.path(), &config, &options(&hashes[0], "HEAD", "sleep 30"), &stop)
            });
            // Wait until the command is running in the scratch worktree.
            for _ in 0..200 {
                if fs::read_dir(dir.path().join(".beast/worktrees")).is_ok_and(|e| e.count() == 1) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            std::thread::sleep(Duration::from_millis(500));
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap()
        });
        assert!(matches!(result, Err(BeastError::Interrupted)), "{result:?}");
        let left = fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count);
        assert_eq!(left, 0);
    }

    /// A history with a merge: `c0` (fine); on `side`, `b1` (fine), `b2` (state
    /// BROKEN) and `b3`; on the main line `m1` and the merge `M` of `side`,
    /// then `after`. The first bad commit on the first-parent line is `M`; the
    /// one that broke the test is `b2`. Returns the hashes keyed by subject.
    fn merge_history() -> (tempfile::TempDir, std::collections::HashMap<String, String>) {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        fs::write(dir.path().join(".git/info/exclude"), ".beast/\n").unwrap();
        fs::write(
            dir.path().join("check.sh"),
            "grep -q BROKEN state.txt && { echo 'FAILED state'; exit 1; }; exit 0\n",
        )
        .unwrap();
        let mut hashes = std::collections::HashMap::new();
        let commit = |name: &str,
                      file: &str,
                      text: &str,
                      hashes: &mut std::collections::HashMap<String, String>| {
            fs::write(dir.path().join(file), text).unwrap();
            git(dir.path(), &["add", "-A"]);
            git(dir.path(), &["commit", "-q", "-m", name]);
            hashes.insert(name.to_string(), git(dir.path(), &["rev-parse", "HEAD"]));
        };
        commit("c0", "state.txt", "fine\n", &mut hashes);
        let main = git(dir.path(), &["rev-parse", "--abbrev-ref", "HEAD"]);
        git(dir.path(), &["checkout", "-q", "-b", "side"]);
        commit("b1", "side.txt", "one\n", &mut hashes);
        commit("b2", "state.txt", "BROKEN\n", &mut hashes);
        commit("b3", "side.txt", "three\n", &mut hashes);
        git(dir.path(), &["checkout", "-q", &main]);
        commit("m1", "main.txt", "one\n", &mut hashes);
        git(dir.path(), &["merge", "-q", "--no-ff", "-m", "M", "side"]);
        hashes.insert("M".into(), git(dir.path(), &["rev-parse", "HEAD"]));
        commit("after", "main.txt", "two\n", &mut hashes);
        (dir, hashes)
    }

    #[test]
    fn descending_into_a_merge_names_the_commit_on_the_merged_branch() {
        let (dir, hashes) = merge_history();
        let config = BeastConfig::for_workspace(dir.path());
        let stop = AtomicBool::new(false);
        let mut options = options(&hashes["c0"], "HEAD", "sh check.sh");
        // Without the mode the answer is the merge, as before.
        let report = bisect(dir.path(), &config, &options, &stop).unwrap();
        assert_eq!(report.culprit.as_ref().unwrap().commit, hashes["M"], "{report:?}");
        assert!(report.merge_path.is_empty());
        let plain_runs = report.commits_tested;

        options.descend_merges = true;
        let report = bisect(dir.path(), &config, &options, &stop).unwrap();
        assert_eq!(report.outcome, Outcome::Culprit, "{report:?}");
        let culprit = report.culprit.as_ref().unwrap();
        assert_eq!((culprit.commit.as_str(), culprit.subject.as_str()), (&*hashes["b2"], "b2"));
        assert_eq!(culprit.files, ["state.txt"]);
        let path: Vec<&str> = report.merge_path.iter().map(|m| m.commit.as_str()).collect();
        assert_eq!(path, [hashes["M"].as_str()], "{report:?}");
        assert!(report.message.contains("inside the branch merged by"), "{}", report.message);
        // The branch's own commits were run too, and the checkout is untouched.
        assert!(report.commits_tested > plain_runs, "{:?}", report.tested);
        assert!(report.tested.iter().any(|t| t.commit == hashes["b3"]), "{:?}", report.tested);
        assert_eq!(git(dir.path(), &["rev-parse", "HEAD"]), hashes["after"]);
        assert!(fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count) == 0);
    }

    #[test]
    fn a_merge_whose_second_parent_passes_alone_stays_the_culprit() {
        // `a.txt` and `b.txt` break the test only together: main sets one, the
        // side sets the other, and the merge has both.
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        fs::write(dir.path().join(".git/info/exclude"), ".beast/\n").unwrap();
        fs::write(
            dir.path().join("check.sh"),
            "grep -q A a.txt && grep -q B b.txt && { echo 'FAILED pair'; exit 1; }; exit 0\n",
        )
        .unwrap();
        let commit = |name: &str, file: &str, text: &str| {
            fs::write(dir.path().join(file), text).unwrap();
            git(dir.path(), &["add", "-A"]);
            git(dir.path(), &["commit", "-q", "-m", name]);
            git(dir.path(), &["rev-parse", "HEAD"])
        };
        fs::write(dir.path().join("a.txt"), "x\n").unwrap();
        fs::write(dir.path().join("b.txt"), "y\n").unwrap();
        let base = commit("base", "c.txt", "c\n");
        let main = git(dir.path(), &["rev-parse", "--abbrev-ref", "HEAD"]);
        git(dir.path(), &["checkout", "-q", "-b", "side"]);
        commit("side", "b.txt", "B\n");
        git(dir.path(), &["checkout", "-q", &main]);
        commit("main", "a.txt", "A\n");
        git(dir.path(), &["merge", "-q", "--no-ff", "-m", "M", "side"]);
        let merge = git(dir.path(), &["rev-parse", "HEAD"]);

        let config = BeastConfig::for_workspace(dir.path());
        let stop = AtomicBool::new(false);
        let mut options = options(&base, "HEAD", "sh check.sh");
        options.descend_merges = true;
        let report = bisect(dir.path(), &config, &options, &stop).unwrap();
        assert_eq!(report.outcome, Outcome::Culprit, "{report:?}");
        assert_eq!(report.culprit.as_ref().unwrap().commit, merge);
        assert!(report.merge_path.is_empty());
        assert!(report.message.contains("passes by itself"), "{}", report.message);
    }

    #[test]
    fn a_stop_request_kills_a_command_running_under_bubblewrap() {
        if !beast_tools::probe_filesystem_sandbox("bwrap").available {
            eprintln!("skipping: bubblewrap is not available");
            return;
        }
        let (dir, hashes) = repo(6, 4);
        let mut config = BeastConfig::for_workspace(dir.path());
        config.filesystem_sandbox = true;
        let stop = AtomicBool::new(false);
        let began = std::time::Instant::now();
        let result = std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                bisect(dir.path(), &config, &options(&hashes[0], "HEAD", "sleep 60"), &stop)
            });
            std::thread::sleep(Duration::from_secs(2));
            stop.store(true, Ordering::SeqCst);
            handle.join().unwrap()
        });
        assert!(matches!(result, Err(BeastError::Interrupted)), "{result:?}");
        // Without the fix the call ran to the 30 second limit of `options`.
        assert!(began.elapsed() < Duration::from_secs(20), "{:?}", began.elapsed());
        assert_eq!(fs::read_dir(dir.path().join(".beast/worktrees")).map_or(0, Iterator::count), 0);
    }
}
