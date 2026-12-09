//! Competing patches: apply each candidate diff in its own detached git
//! worktree, run one test command in each, and rank what came back.
//!
//! Nothing is applied to the primary checkout. Each candidate is applied through
//! the same applier and policy a run uses, so a diff that writes a protected
//! path is refused here too. The test command is run by the person who ran
//! `beast compete`, as `beast run --test-command` is.
//!
//! A candidate is *verified* when its diff applied, the test command exited 0,
//! and it failed no test that the unpatched base passed. Verified candidates
//! are ranked by the size of the change, smaller first; ties keep the order
//! they were given. That is the whole of the ranking: maintainability,
//! performance, and security are not scored, and "smaller" is a preference, not
//! a measure of quality. The candidates run one after another, not in parallel.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use beast_kernel::{BeastError, Result};
use beast_tools::{
    apply_unified_diff, create_experiment_worktree, patch_target_paths, remove_experiment_worktree,
};
use serde::Serialize;

use crate::engine::run_test_command;
use crate::BeastConfig;

/// One patch to try.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub name: String,
    pub diff: String,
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
    pub exit_code: Option<i32>,
    /// Tests that failed here and passed on the base.
    pub new_failures: Vec<String>,
    /// Applied, exit 0, and no new failure.
    pub verified: bool,
}

/// The base measured without any patch, and every candidate against it.
#[derive(Clone, Debug, Serialize)]
pub struct CompeteReport {
    pub base_revision: String,
    pub base_exit_code: Option<i32>,
    pub base_failures: Vec<String>,
    /// Best first: verified candidates by change size, then the rest by how
    /// few new failures they added, then by change size.
    pub ranking: Vec<CandidateResult>,
    /// Pairs of candidates that touch the same symbol or file. Two verified
    /// candidates that overlap are alternatives; two that do not may be able
    /// to be combined, which this does not try.
    pub overlaps: Vec<Overlap>,
    /// The first verified candidate, if there is one.
    pub winner: Option<String>,
    pub note: &'static str,
}

/// Two candidates that touch the same place.
#[derive(Clone, Debug, Serialize)]
pub struct Overlap {
    pub a: String,
    pub b: String,
    pub shared: Vec<String>,
}

const NOTE: &str = "ranked by test result and then change size only; maintainability, \
                    performance and security were not scored, and nothing was applied. Touched \
                    symbols are the nearest definition above each changed line, an approximation";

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
        let _ = remove_experiment_worktree(self.repo, &self.path);
    }
}

pub(crate) fn scratch<'a>(repo: &'a Path, name: &str) -> Result<(Scratch<'a>, String)> {
    let tree = create_experiment_worktree(repo, name).map_err(BeastError::Other)?;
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

    // Every run names its worktrees apart, so two runs at once do not share or
    // remove each other's. A run that is killed leaves its worktrees behind.
    let run = uuid::Uuid::new_v4().simple().to_string();
    let run = &run[..8];
    let (base_tree, revision) = scratch(workspace, &format!("compete-{run}-base"))?;
    let base = run_test_command(&base_tree.path, test_command)?;
    let base_failures: BTreeSet<String> = base.failure_set().into_iter().collect();

    let base_index = beast_index::index_path(&base_tree.path).map_err(BeastError::Other)?;
    // Every worktree is made first, one after another, so git is not asked to
    // add several at once. Only the apply and the test command run in parallel.
    let mut trees = Vec::new();
    for index in 0..candidates.len() {
        trees.push(scratch(workspace, &format!("compete-{run}-{index}"))?.0);
    }
    let evaluate = |candidate: &Candidate, tree: &Scratch| -> Result<CandidateResult> {
        let (lines_added, lines_removed) = changed_lines(&candidate.diff);
        let mut result = CandidateResult {
            name: candidate.name.clone(),
            applied: false,
            apply_error: None,
            files: patch_target_paths(&candidate.diff),
            lines_added,
            lines_removed,
            touches: touches(&candidate.diff, &base_index),
            exit_code: None,
            new_failures: Vec::new(),
            verified: false,
        };
        let policy = config.policy_for(&tree.path);
        match apply_unified_diff(&policy, "compete", &HashMap::new(), &candidate.diff) {
            Ok(_) => result.applied = true,
            Err(error) => result.apply_error = Some(error),
        }
        if result.applied {
            let run = run_test_command(&tree.path, test_command)?;
            result.exit_code = run.exit_code;
            result.new_failures = run
                .failure_set()
                .into_iter()
                .filter(|failure| !base_failures.contains(failure))
                .collect();
            result.verified = run.passed && result.new_failures.is_empty();
        }
        Ok(result)
    };
    let mut results = Vec::new();
    let order: Vec<usize> = (0..candidates.len()).collect();
    for batch in order.chunks(jobs.max(1)) {
        let outcomes: Vec<Result<CandidateResult>> = std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|&index| {
                    let (evaluate, candidate, tree) =
                        (&evaluate, &candidates[index], &trees[index]);
                    scope.spawn(move || evaluate(candidate, tree))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        Err(BeastError::Other("a candidate's thread panicked".into()))
                    })
                })
                .collect()
        });
        for outcome in outcomes {
            results.push(outcome?);
        }
    }

    let mut ranking = results;
    // A stable sort keeps the given order among equals.
    ranking.sort_by_key(|result| {
        (
            !result.verified,
            if result.applied { result.new_failures.len() } else { usize::MAX },
            result.lines_added + result.lines_removed,
        )
    });
    let overlaps = overlaps(&ranking);
    let winner = ranking.first().filter(|result| result.verified).map(|result| result.name.clone());
    Ok(CompeteReport {
        base_revision: revision,
        base_exit_code: base.exit_code,
        base_failures: base_failures.into_iter().collect(),
        ranking,
        overlaps,
        winner,
        note: NOTE,
    })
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
}
