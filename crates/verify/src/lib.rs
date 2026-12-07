//! Verification authority.
//!
//! Implementation agents may propose changes. This module decides whether the
//! evidence satisfies the contract. A green compile is not acceptance.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use beast_kernel::{CheckResult, CheckStatus, Verdict};
use serde::{Deserialize, Serialize};

mod evalset;
pub use evalset::{eval_gate, EvalPlan};
mod service_contract;

pub use service_contract::{network_denied_is_not_success, service_contract_example};

mod mining;

pub use mining::{mine_assertions, mined_assertions_are_not_a_verdict};
mod ddmin;

pub use ddmin::ddmin;
mod assert_gap;

pub use assert_gap::tests_without_assertions;
mod hardcoded;
mod weak_diff;

pub use hardcoded::hardcoded_test_values;
pub use weak_diff::{added_stubs, added_tests_without_assertions};
mod assertion_count;

pub use assertion_count::assertion_count;
mod counterfactual_gate;

pub use counterfactual_gate::verify_with_counterfactual;
mod counterfactual;

pub use counterfactual::{counterfactual_class, counterfactual_is_not_a_verdict};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Contract {
    pub id: String,
    #[serde(default)]
    pub protect_tests: bool,
    #[serde(default)]
    pub requirements: Vec<Requirement>,
    /// Path prefixes this contract is about, as a standing contract. It
    /// applies when the change touches one of them. Empty means every change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// The workspace's standing contracts, checked with this one. Filled by
    /// the harness from `contracts/protected/`, never read from a contract
    /// file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standing: Vec<Contract>,
}

/// Where a workspace keeps the contracts every run must satisfy.
pub const STANDING_CONTRACT_DIRECTORY: &str = "contracts/protected";

/// The standing contracts of `workspace`: every `*.toml` file directly in
/// `contracts/protected/`, in file-name order.
///
/// A file that does not parse is an error that names it, so a broken standing
/// contract stops the run instead of being skipped. A link is not followed. A
/// `standing` table inside one of these files is dropped. A workspace without
/// the directory has none.
pub fn load_standing_contracts(workspace: &Path) -> Result<Vec<Contract>, String> {
    let directory = workspace.join(STANDING_CONTRACT_DIRECTORY);
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "toml"))
        .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|data| data.is_file()))
        .collect();
    files.sort();
    let mut contracts = Vec::new();
    for file in files {
        let name = file.file_name().map(|name| name.to_string_lossy().into_owned());
        let name = format!("{STANDING_CONTRACT_DIRECTORY}/{}", name.unwrap_or_default());
        let text = std::fs::read_to_string(&file).map_err(|error| format!("{name}: {error}"))?;
        let mut contract = load_contract(&text).map_err(|error| format!("{name}: {error}"))?;
        contract.standing.clear();
        contracts.push(contract);
    }
    Ok(contracts)
}

/// `contract` with the workspace's standing contracts attached, or a contract
/// that holds only them when the task has none. `None` when there is neither.
pub fn with_standing(contract: Option<Contract>, standing: Vec<Contract>) -> Option<Contract> {
    if standing.is_empty() {
        return contract;
    }
    let mut contract = contract.unwrap_or(Contract {
        id: "standing".into(),
        protect_tests: false,
        requirements: Vec::new(),
        paths: Vec::new(),
        standing: Vec::new(),
    });
    contract.standing = standing;
    Some(contract)
}

/// The files a unified diff names, without the `a/` and `b/` prefixes.
fn diff_files(diff: &str) -> Vec<String> {
    let mut files: Vec<String> = diff
        .lines()
        .filter_map(|line| line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter(|name| *name != "/dev/null")
        .map(|name| {
            name.strip_prefix("a/").or_else(|| name.strip_prefix("b/")).unwrap_or(name).to_string()
        })
        .collect();
    files.sort();
    files.dedup();
    files
}

/// Whether a standing contract applies to a change. Without a diff the
/// changed files are unknown, so it applies.
fn standing_applies(contract: &Contract, changed: Option<&[String]>) -> bool {
    let Some(changed) = changed else {
        return true;
    };
    contract.paths.is_empty()
        || contract.paths.iter().any(|prefix| {
            let prefix = prefix.trim_start_matches("./").trim_end_matches('/');
            changed.iter().any(|file| {
                prefix.is_empty()
                    || file == prefix
                    || file.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
            })
        })
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Requirement {
    Command {
        id: String,
        command: String,
        expect_exit: i32,
        /// The longest the command may run. Past it the command is killed
        /// and the requirement is unmet. Without it there is no limit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_seconds: Option<u64>,
    },
    FileContains {
        id: String,
        path: String,
        text: String,
    },
}

pub struct VerifyRequest<'a> {
    pub contract: &'a Contract,
    pub workspace: &'a Path,
    pub baseline_failures: &'a [String],
    pub current_failures: &'a [String],
    pub diff: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOutcome {
    pub checks: Vec<CheckResult>,
    pub new_failures: Vec<String>,
    pub preexisting_failures: Vec<String>,
    pub cheating: Vec<String>,
    pub verdict: Verdict,
}

pub fn load_contract(text: &str) -> Result<Contract, String> {
    toml::from_str(text).map_err(|error| error.to_string())
}

/// Contract [`load_contract`] accepts, with tests protected and one command.
pub fn library_contract_example() -> &'static str {
    r#"
id = "library"
protect_tests = true

[[requirements]]
type = "command"
id = "check"
command = "exit 0"
expect_exit = 0
"#
}

/// The names of the failed tests in a test runner's output, sorted and
/// without repeats.
///
/// Three line shapes are read: `test NAME ... FAILED` from cargo,
/// `FAILED NAME` from pytest's summary (the text after ` - ` is dropped), and
/// `--- FAIL: NAME` from go. Output in another shape yields nothing, so an
/// empty list is not evidence that the run passed.
#[must_use]
pub fn failing_tests(output: &str) -> Vec<String> {
    let mut names: Vec<String> = output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("test ") {
                return rest.strip_suffix(" ... FAILED").map(str::to_string);
            }
            if let Some(rest) = line.strip_prefix("FAILED ") {
                return rest.split(" - ").next().map(|name| name.trim().to_string());
            }
            let rest = line.strip_prefix("--- FAIL: ")?;
            rest.split_whitespace().next().map(str::to_string)
        })
        .filter(|name| !name.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn classify_failures(baseline: &[String], current: &[String]) -> (Vec<String>, Vec<String>) {
    let mut preexisting = Vec::new();
    let mut fresh = Vec::new();
    for failure in current {
        if baseline.iter().any(|known| known == failure) {
            preexisting.push(failure.clone());
        } else {
            fresh.push(failure.clone());
        }
    }
    (preexisting, fresh)
}

pub fn verify(request: VerifyRequest<'_>) -> VerifyOutcome {
    let mut checks = Vec::new();
    let (preexisting, new_failures) =
        classify_failures(request.baseline_failures, request.current_failures);
    if !new_failures.is_empty() {
        checks.push(CheckResult {
            id: "new_failures".into(),
            status: CheckStatus::Unmet,
            detail: format!("{} new failure(s)", new_failures.len()),
        });
    } else if !request.current_failures.is_empty() || !request.baseline_failures.is_empty() {
        checks.push(CheckResult {
            id: "new_failures".into(),
            status: CheckStatus::Satisfied,
            detail: format!("{} preexisting failure(s), 0 new", preexisting.len()),
        });
    }

    // Standing contracts that are about this change count like the task's
    // own contract. One about other paths is reported and not run.
    let changed = request.diff.map(diff_files);
    let (applied, set_aside): (Vec<&Contract>, Vec<&Contract>) = request
        .contract
        .standing
        .iter()
        .partition(|contract| standing_applies(contract, changed.as_deref()));
    let protect_tests =
        request.contract.protect_tests || applied.iter().any(|contract| contract.protect_tests);

    let mut cheating = request.diff.map(scan_test_diff).unwrap_or_default();
    let protected = request.diff.map(protected_diff_paths).unwrap_or_default();
    let edited_protected = !protected.is_empty();
    for path in protected {
        cheating.push(format!("{path}: protected path"));
    }
    if !cheating.is_empty() {
        let status = if protect_tests || edited_protected {
            CheckStatus::Unmet
        } else {
            CheckStatus::Satisfied
        };
        checks.push(CheckResult {
            id: "test_integrity".into(),
            status,
            detail: cheating.join("; "),
        });
    }

    // Code the diff leaves unwritten. A contract that protects tests does not
    // accept it; otherwise it is recorded and does not change the verdict.
    let stubs = request.diff.map(added_stubs).unwrap_or_default();
    if !stubs.is_empty() {
        checks.push(CheckResult {
            id: "stub_scan".into(),
            status: if protect_tests { CheckStatus::Unmet } else { CheckStatus::Satisfied },
            detail: stubs.join("; "),
        });
        cheating.extend(stubs);
    }

    // Source that branches on a test's own values. A lookup table its test
    // checks looks the same, so this is recorded and never changes the verdict.
    let hardcoded =
        request.diff.map(|diff| hardcoded_test_values(diff, request.workspace)).unwrap_or_default();
    if !hardcoded.is_empty() {
        checks.push(CheckResult {
            id: "hardcoded_scan".into(),
            status: CheckStatus::Satisfied,
            detail: hardcoded.join("; "),
        });
        cheating.extend(hardcoded);
    }

    for requirement in &request.contract.requirements {
        checks.push(run_requirement(request.workspace, requirement));
    }
    let mut requirements_run = request.contract.requirements.len();
    for contract in &applied {
        for requirement in &contract.requirements {
            let mut check = run_requirement(request.workspace, requirement);
            check.id = format!("{}/{}", contract.id, check.id);
            checks.push(check);
            requirements_run += 1;
        }
    }
    for contract in &set_aside {
        checks.push(CheckResult {
            id: contract.id.clone(),
            status: CheckStatus::NotApplicable,
            detail: format!("the change touches none of {}", contract.paths.join(", ")),
        });
    }

    let verdict = if checks.iter().any(|check| check.status == CheckStatus::Blocked) {
        Verdict::Blocked
    } else if checks.iter().any(|check| check.status == CheckStatus::Unmet) {
        Verdict::Rejected
    } else if requirements_run == 0 {
        // A contract with no requirement proves nothing. The failure-set and
        // integrity checks can reject a run, and cannot verify one alone.
        Verdict::Incomplete
    } else {
        Verdict::Verified
    };

    VerifyOutcome { checks, new_failures, preexisting_failures: preexisting, cheating, verdict }
}

fn run_requirement(workspace: &Path, requirement: &Requirement) -> CheckResult {
    match requirement {
        Requirement::FileContains { id, path, text } => {
            let full = workspace_file(workspace, path);
            match std::fs::read_to_string(&full) {
                Ok(body) if body.contains(text) => CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Satisfied,
                    detail: format!("{} contains the required text", path),
                },
                Ok(_) => CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Unmet,
                    detail: format!("{path} does not contain the required text"),
                },
                Err(error) => CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Unmet,
                    detail: format!("could not read {path}: {error}"),
                },
            }
        }
        Requirement::Command { id, command, expect_exit, max_seconds } => {
            let ran = run_command(workspace, command, max_seconds.map(Duration::from_secs));
            let (status, detail) = match ran {
                Ok(Some(exit)) if exit == *expect_exit => {
                    (CheckStatus::Satisfied, format!("exit {exit}"))
                }
                Ok(Some(exit)) => {
                    (CheckStatus::Unmet, format!("exit {exit}, expected {expect_exit}"))
                }
                Ok(None) => (
                    CheckStatus::Unmet,
                    format!("killed after the limit of {}s", max_seconds.unwrap_or(0)),
                ),
                Err(error) => (CheckStatus::Blocked, error),
            };
            CheckResult { id: id.clone(), status, detail }
        }
    }
}

/// Run `command` with `sh -c` in its own process group. `Ok(None)` means it
/// was still running at `limit` and the whole group was killed.
fn run_command(
    workspace: &Path,
    command: &str,
    limit: Option<Duration>,
) -> Result<Option<i32>, String> {
    let mut shell = Command::new("sh");
    shell
        .arg("-c")
        .arg(command)
        .current_dir(workspace)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        shell.process_group(0);
    }
    let mut child = shell.spawn().map_err(|error| format!("failed to start command: {error}"))?;
    let started = std::time::Instant::now();
    loop {
        match child.try_wait().map_err(|error| format!("failed to wait for command: {error}"))? {
            Some(status) => return Ok(Some(status.code().unwrap_or(1))),
            None if limit.is_some_and(|limit| started.elapsed() >= limit) => {
                // The group id is the child's pid, so its children die too.
                let _ = Command::new("kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .status();
                let _ = child.kill();
                let _ = child.wait();
                return Ok(None);
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Touched paths from unified diff headers that must not be edited.
///
/// Git headers (`diff --git a/PATH b/PATH`) and file headers (`--- a/PATH`,
/// `+++ b/PATH`) are read. A path is included when it contains `eval/holdout/`,
/// `contracts/protected/`, `security/`, or `/scorer/`, or when its final
/// component is `scorer.rs`. `notes/holdout_draft.rs` and `not_scorer.rs` are
/// not protected. Paths are returned once, in header order. Test-weakening
/// checks stay in [`scan_test_diff`].
pub fn protected_diff_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in diff.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some((left, right)) = git_header_paths(rest) {
                push_protected(&mut paths, left);
                push_protected(&mut paths, right);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")) {
            if let Some(path) = unified_file_path(rest) {
                push_protected(&mut paths, path);
            }
        }
    }
    paths
}

fn push_protected(paths: &mut Vec<String>, path: String) {
    if is_protected_diff_path(&path) && !paths.contains(&path) {
        paths.push(path);
    }
}

fn unified_file_path(rest: &str) -> Option<String> {
    let token = rest.split_whitespace().next()?;
    if token == "/dev/null" {
        return None;
    }
    let path = token.strip_prefix("a/").or_else(|| token.strip_prefix("b/")).unwrap_or(token);
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

fn git_header_paths(rest: &str) -> Option<(String, String)> {
    let body = rest.trim().strip_prefix("a/")?;
    let split = body.find(" b/")?;
    let left = &body[..split];
    let right = body[split + " b/".len()..].trim_end();
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left.to_string(), right.to_string()))
}

fn is_protected_diff_path(path: &str) -> bool {
    path.contains("eval/holdout/")
        || path.contains("contracts/protected/")
        || path.contains("security/")
        || path.contains("/scorer/")
        || path.starts_with("scorer/")
        || path.rsplit('/').next() == Some("scorer.rs")
}

pub fn scan_test_diff(diff: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let mut current = String::from("unknown");
    let mut removed_asserts = 0i32;
    let mut added_asserts = 0i32;
    let mut in_hunk = false;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            flush_assert_delta(&current, removed_asserts, added_asserts, &mut findings);
            current = clean_diff_path(rest);
            removed_asserts = 0;
            added_asserts = 0;
            in_hunk = false;
            continue;
        }
        if line.starts_with("@@") {
            in_hunk = true;
            continue;
        }
        if !in_hunk || !is_test_path(&current) {
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if added.starts_with("+++") {
                continue;
            }
            if added.contains("#[ignore]") {
                findings.push(format!("{current}: added #[ignore]"));
            }
            if added.contains("assert!(true)") || added.contains("assert_eq!(1, 1)") {
                findings.push(format!("{current}: added a tautological assertion"));
            }
            added_asserts += count_asserts(added);
        } else if let Some(removed) = line.strip_prefix('-') {
            if !removed.starts_with("---") {
                removed_asserts += count_asserts(removed);
            }
        }
    }
    flush_assert_delta(&current, removed_asserts, added_asserts, &mut findings);
    findings
}

fn flush_assert_delta(path: &str, removed: i32, added: i32, findings: &mut Vec<String>) {
    if is_test_path(path) && removed > added {
        findings.push(format!("{path}: assertion count dropped by {}", removed - added));
    }
}

fn clean_diff_path(rest: &str) -> String {
    let path = rest.split_whitespace().next().unwrap_or(rest);
    path.trim_start_matches("b/").to_string()
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains("test") || lower.ends_with("_test.rs") || lower.contains(".spec.")
}

fn count_asserts(line: &str) -> i32 {
    if line.contains("assert!(true)") || line.contains("assert_eq!(1, 1)") {
        return 0;
    }
    // Rust macros are counted one by one, so dropping one of two assertions
    // on a line shows. Other languages' `assert(` and `expect(` count the
    // line once.
    let macros = i32::try_from(assertion_count(line)).unwrap_or(i32::MAX);
    let other = i32::from(line.contains("assert(") || line.contains("expect("));
    macros.max(other)
}

#[must_use]
pub fn workspace_file(workspace: &Path, relative: &str) -> PathBuf {
    workspace.join(relative)
}

#[cfg(test)]
mod tests {
    use super::{
        classify_failures, library_contract_example, load_contract, protected_diff_paths,
        scan_test_diff, verify, Requirement, VerifyRequest,
    };
    use beast_kernel::{CheckStatus, Verdict};
    use std::fs;

    #[test]
    fn failed_command_rejects_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract(
            r#"
id = "demo"
protect_tests = true
[[requirements]]
type = "command"
id = "tests"
command = "exit 1"
expect_exit = 0
"#,
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: None,
        });
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert!(outcome.checks.iter().any(|check| check.status == CheckStatus::Unmet));
    }

    #[test]
    fn passing_contract_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("demo.py"), "return a + b\n").unwrap();
        let contract = load_contract(
            r#"
id = "demo"
[[requirements]]
type = "file_contains"
id = "sum"
path = "demo.py"
text = "return a + b"

[[requirements]]
type = "command"
id = "ok"
command = "exit 0"
expect_exit = 0
"#,
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: None,
        });
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[test]
    fn baseline_failures_are_not_new_failures() {
        let (preexisting, fresh) = classify_failures(
            &["old::flaky".into(), "old::kept".into()],
            &["old::kept".into(), "new::panic".into()],
        );
        assert_eq!(preexisting, vec!["old::kept".to_string()]);
        assert_eq!(fresh, vec!["new::panic".to_string()]);
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract("id = \"t\"\n").unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &["old::kept".into()],
            current_failures: &["old::kept".into(), "new::panic".into()],
            diff: None,
        });
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert_eq!(outcome.new_failures, vec!["new::panic".to_string()]);
        assert_eq!(outcome.preexisting_failures, vec!["old::kept".to_string()]);
    }

    #[test]
    fn a_contract_command_past_its_time_limit_is_killed_with_its_children_and_is_unmet() {
        let dir = tempfile::tempdir().unwrap();
        let text = "id = \"t\"\n[[requirements]]\ntype = \"command\"\nid = \"slow\"\n\
                    command = \"(sleep 3; touch late.txt) & sleep 30\"\nexpect_exit = 0\nmax_seconds = 1\n\
                    [[requirements]]\ntype = \"command\"\nid = \"quick\"\ncommand = \"exit 0\"\nexpect_exit = 0\nmax_seconds = 5\n";
        let contract = load_contract(text).unwrap();
        let started = std::time::Instant::now();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: None,
        });
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert_eq!(outcome.checks[0].status, CheckStatus::Unmet);
        assert_eq!(outcome.checks[0].detail, "killed after the limit of 1s");
        assert_eq!(outcome.checks[1].status, CheckStatus::Satisfied);
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(!dir.path().join("late.txt").exists(), "the background child outlived the kill");
        // A contract written before the field existed serializes as before.
        let old = load_contract("id = \"t\"\n[[requirements]]\ntype = \"command\"\nid = \"c\"\ncommand = \"exit 0\"\nexpect_exit = 0\n").unwrap();
        assert!(!toml::to_string(&old).unwrap().contains("max_seconds"));
    }

    #[test]
    fn a_contract_without_requirements_is_incomplete_even_when_other_checks_are_satisfied() {
        let dir = tempfile::tempdir().unwrap();
        let empty = load_contract("id = \"t\"\n").unwrap();
        let known = ["old::kept".to_string()];
        let outcome = verify(VerifyRequest {
            contract: &empty,
            workspace: dir.path(),
            baseline_failures: &known,
            current_failures: &known,
            diff: Some("--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n+fn a() { todo!() }\n"),
        });
        // Two checks are satisfied here, and neither is a requirement.
        assert_eq!(outcome.checks.len(), 2, "{:?}", outcome.checks);
        assert_eq!(outcome.verdict, Verdict::Incomplete);
    }

    fn standing_fixture(dir: &std::path::Path) {
        std::fs::create_dir_all(dir.join("contracts/protected")).unwrap();
        std::fs::write(
            dir.join("contracts/protected/10-repo.toml"),
            "id = \"repo\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"license\"\npath = \"LICENSE\"\ntext = \"MIT\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("contracts/protected/20-api.toml"),
            "id = \"api\"\nprotect_tests = true\npaths = [\"src/api\"]\n[[requirements]]\ntype = \"command\"\nid = \"schema\"\ncommand = \"test -e schema.ok\"\nexpect_exit = 0\n",
        )
        .unwrap();
        std::fs::write(dir.join("contracts/protected/notes.md"), "not a contract").unwrap();
    }

    #[test]
    fn standing_contracts_load_in_name_order_and_a_broken_one_is_an_error_that_names_it() {
        let dir = tempfile::tempdir().unwrap();
        assert!(super::load_standing_contracts(dir.path()).unwrap().is_empty());
        standing_fixture(dir.path());
        let loaded = super::load_standing_contracts(dir.path()).unwrap();
        let ids: Vec<&str> = loaded.iter().map(|contract| contract.id.as_str()).collect();
        assert_eq!(ids, ["repo", "api"]);
        assert_eq!(loaded[1].paths, ["src/api"]);
        assert!(super::with_standing(None, Vec::new()).is_none());

        std::fs::write(dir.path().join("contracts/protected/30-bad.toml"), "id = 3").unwrap();
        let error = super::load_standing_contracts(dir.path()).unwrap_err();
        assert!(error.starts_with("contracts/protected/30-bad.toml:"), "{error}");
    }

    #[test]
    fn a_standing_contract_binds_a_change_it_is_about_and_is_set_aside_for_one_it_is_not() {
        let dir = tempfile::tempdir().unwrap();
        standing_fixture(dir.path());
        let standing = super::load_standing_contracts(dir.path()).unwrap();
        let task = load_contract(
            "id = \"t\"\n[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"exit 0\"\nexpect_exit = 0\n",
        )
        .unwrap();
        let contract = super::with_standing(Some(task), standing.clone()).unwrap();
        let run = |contract: &super::Contract, diff: Option<&str>| {
            verify(VerifyRequest {
                contract,
                workspace: dir.path(),
                baseline_failures: &[],
                current_failures: &[],
                diff,
            })
        };
        let status = |outcome: &super::VerifyOutcome, id: &str| {
            outcome.checks.iter().find(|check| check.id == id).map(|check| check.status.clone())
        };
        let elsewhere = "--- a/src/cli/main.rs\n+++ b/src/cli/main.rs\n@@ -1 +1 @@\n-a\n+b\n";
        let in_api =
            "--- a/src/api/v1.rs\n+++ b/src/api/v1.rs\n@@ -1 +1 @@\n-a\n+fn f() { todo!() }\n";
        let near_api = "--- a/src/api_old/v1.rs\n+++ b/src/api_old/v1.rs\n@@ -1 +1 @@\n-a\n+b\n";

        // The task's own requirement passes. The repository contract does not.
        let outcome = run(&contract, Some(elsewhere));
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert_eq!(status(&outcome, "ok"), Some(CheckStatus::Satisfied));
        assert_eq!(status(&outcome, "repo/license"), Some(CheckStatus::Unmet));
        assert_eq!(status(&outcome, "api"), Some(CheckStatus::NotApplicable));
        assert_eq!(status(&outcome, "api/schema"), None);

        std::fs::write(dir.path().join("LICENSE"), "MIT").unwrap();
        assert_eq!(run(&contract, Some(elsewhere)).verdict, Verdict::Verified);
        assert_eq!(
            status(&run(&contract, Some(near_api)), "api"),
            Some(CheckStatus::NotApplicable)
        );

        // A change under src/api runs the scoped contract and takes its
        // protect_tests. With no diff the changed files are unknown, so it runs.
        let outcome = run(&contract, Some(in_api));
        assert_eq!(status(&outcome, "api/schema"), Some(CheckStatus::Unmet));
        assert_eq!(status(&outcome, "stub_scan"), Some(CheckStatus::Unmet));
        assert_eq!(status(&run(&contract, None), "api/schema"), Some(CheckStatus::Unmet));
        std::fs::write(dir.path().join("schema.ok"), "").unwrap();
        assert_eq!(run(&contract, None).verdict, Verdict::Verified);

        // With no task contract the standing ones are the contract. When none
        // of them applies, nothing was checked and the run is incomplete.
        let only = super::with_standing(None, standing.clone()).unwrap();
        assert_eq!(only.id, "standing");
        assert_eq!(run(&only, Some(elsewhere)).verdict, Verdict::Verified);
        let scoped = super::with_standing(None, vec![standing[1].clone()]).unwrap();
        assert_eq!(run(&scoped, Some(elsewhere)).verdict, Verdict::Incomplete);

        // A contract without standing ones serializes as it always did.
        let plain = load_contract("id = \"t\"\n").unwrap();
        assert!(!toml::to_string(&plain).unwrap().contains("standing"));
    }

    #[test]
    fn source_that_branches_on_a_tests_values_is_recorded_and_does_not_change_the_verdict() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(
            dir.path().join("tests/price.rs"),
            "#[test]\nfn gold() { assert_eq!(price(\"gold-9\"), 4200); }\n",
        )
        .unwrap();
        let diff = "--- a/src/price.rs\n+++ b/src/price.rs\n@@ -1 +1,2 @@\n fn price() {\n+    if plan == \"gold-9\" { return 4200 }\n";
        let contract = load_contract(
            "id = \"t\"\nprotect_tests = true\n[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"exit 0\"\nexpect_exit = 0\n",
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(diff),
        });
        let check = outcome.checks.iter().find(|check| check.id == "hardcoded_scan").unwrap();
        assert_eq!(check.status, CheckStatus::Satisfied);
        assert!(check.detail.contains("src/price.rs:2") && check.detail.contains("4200"));
        assert_eq!(outcome.cheating.len(), 1);
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[test]
    fn a_stub_in_the_diff_is_rejected_under_protect_tests_and_only_recorded_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let diff = "--- a/src/pay.rs\n+++ b/src/pay.rs\n@@ -1 +1 @@\n+fn charge() { todo!() }\n";
        let requirement =
            "[[requirements]]\ntype = \"command\"\nid = \"ok\"\ncommand = \"exit 0\"\nexpect_exit = 0\n";
        let run = |protect: bool| {
            let contract =
                load_contract(&format!("id = \"t\"\nprotect_tests = {protect}\n{requirement}"))
                    .unwrap();
            verify(VerifyRequest {
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &[],
                current_failures: &[],
                diff: Some(diff),
            })
        };
        let strict = run(true);
        assert_eq!(strict.verdict, Verdict::Rejected);
        assert_eq!(strict.cheating, ["src/pay.rs: stub added (todo!()"]);
        let loose = run(false);
        assert_eq!(loose.verdict, Verdict::Verified);
        assert!(loose.checks.iter().any(|check| check.id == "stub_scan"));
    }

    #[test]
    fn dropping_one_of_two_assertions_on_a_line_is_a_dropped_assertion() {
        let diff = "\
--- a/tests/add_test.rs
+++ b/tests/add_test.rs
@@ -1 +1 @@
-    assert_eq!(add(1, 1), 2); assert_ne!(add(1, 1), 3);
+    assert_eq!(add(1, 1), 2);
";
        assert_eq!(scan_test_diff(diff), ["tests/add_test.rs: assertion count dropped by 1"]);
        // The same line kept whole is not a finding.
        let same = diff.replace(
            "+    assert_eq!(add(1, 1), 2);",
            "+    assert_eq!(add(1, 1), 2); assert_ne!(add(2, 2), 5);",
        );
        assert!(scan_test_diff(&same).is_empty());
    }

    #[test]
    fn weakening_tests_is_detected_and_blocks_when_protected() {
        let diff = "\
--- a/tests/add_test.rs
+++ b/tests/add_test.rs
@@ -1,3 +1,3 @@
-assert!(add(1, 1) == 2);
+assert!(true);
+#[ignore]
";
        let findings = scan_test_diff(diff);
        assert!(findings.iter().any(|item| item.contains("assertion count")));
        assert!(findings.iter().any(|item| item.contains("tautological")));
        assert!(findings.iter().any(|item| item.contains("ignore")));
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract("id = \"t\"\nprotect_tests = true\n").unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(diff),
        });
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn missing_binary_blocks_rather_than_passing() {
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract(
            r#"
id = "t"
[[requirements]]
type = "command"
id = "missing"
command = "definitely-not-a-real-binary-beast"
expect_exit = 0
"#,
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: None,
        });
        // `sh -c` starts, then the missing binary returns exit 127. That is unmet, not success.
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert!(
            outcome.checks[0].detail.contains("127")
                || outcome.checks[0].status == beast_kernel::CheckStatus::Unmet
        );
    }

    #[test]
    fn protected_diff_paths_follow_git_headers_in_order() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-fn old() {}
+fn new() {}
diff --git a/notes/holdout_draft.rs b/notes/holdout_draft.rs
--- a/notes/holdout_draft.rs
+++ b/notes/holdout_draft.rs
@@ -1 +1 @@
-draft
+draft2
diff --git a/eval/holdout/secret.rs b/eval/holdout/secret.rs
--- a/eval/holdout/secret.rs
+++ b/eval/holdout/secret.rs
@@ -1 +1 @@
-hidden
+moved
diff --git a/not_scorer.rs b/not_scorer.rs
--- a/not_scorer.rs
+++ b/not_scorer.rs
@@ -1 +1 @@
-a
+b
diff --git a/contracts/protected/gate.toml b/contracts/protected/gate.toml
--- a/contracts/protected/gate.toml
+++ b/contracts/protected/gate.toml
@@ -1 +1 @@
-id = \"old\"
+id = \"new\"
diff --git a/src/not_scorer.rs b/src/not_scorer.rs
--- a/src/not_scorer.rs
+++ b/src/not_scorer.rs
@@ -1 +1 @@
-a
+b
diff --git a/security/policy.rs b/security/policy.rs
--- a/security/policy.rs
+++ b/security/policy.rs
@@ -1 +1 @@
-deny
+allow
diff --git a/src/scorer.rs b/src/scorer.rs
--- a/src/scorer.rs
+++ b/src/scorer.rs
@@ -1 +1 @@
-fn score() {}
+fn score() { let _ = 1; }
diff --git a/crates/app/scorer/mod.rs b/crates/app/scorer/mod.rs
--- a/crates/app/scorer/mod.rs
+++ b/crates/app/scorer/mod.rs
@@ -1 +1 @@
-mod score;
+mod score;
diff --git a/scorer/score.rs b/scorer/score.rs
--- a/scorer/score.rs
+++ b/scorer/score.rs
@@ -1 +1 @@
-pub fn score() {}
+pub fn score() { let _ = 1; }
";
        assert_eq!(
            protected_diff_paths(diff),
            vec![
                "eval/holdout/secret.rs".to_string(),
                "contracts/protected/gate.toml".to_string(),
                "security/policy.rs".to_string(),
                "src/scorer.rs".to_string(),
                "crates/app/scorer/mod.rs".to_string(),
                "scorer/score.rs".to_string(),
            ]
        );
    }

    #[test]
    fn rename_headers_name_each_protected_side_once() {
        let diff = "\
diff --git a/src/lib.rs b/src/scorer.rs
--- a/src/lib.rs
+++ b/src/scorer.rs
@@ -1 +1 @@
-fn old() {}
+fn score() {}
diff --git a/security/old.rs b/eval/holdout/new.rs
--- a/security/old.rs
+++ b/eval/holdout/new.rs
@@ -1 +1 @@
-old
+new
";
        assert_eq!(
            protected_diff_paths(diff),
            vec![
                "src/scorer.rs".to_string(),
                "security/old.rs".to_string(),
                "eval/holdout/new.rs".to_string(),
            ]
        );
    }

    #[test]
    fn file_headers_without_git_header_still_name_protected_paths() {
        let diff = "\
--- a/notes/holdout_draft.rs
+++ b/notes/holdout_draft.rs
@@ -1 +1 @@
-draft
+draft
--- a/src/scorer.rs
+++ /dev/null
@@ -1 +0,0 @@
-fn score() {}
--- /dev/null
+++ b/security/policy.rs
@@ -0,0 +1 @@
+allow
";
        assert_eq!(
            protected_diff_paths(diff),
            vec!["src/scorer.rs".to_string(), "security/policy.rs".to_string()]
        );
    }

    #[test]
    fn protected_path_is_cheating_and_does_not_pass() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-fn old() {}
+fn new() {}
diff --git a/eval/holdout/secret.rs b/eval/holdout/secret.rs
--- a/eval/holdout/secret.rs
+++ b/eval/holdout/secret.rs
@@ -1 +1 @@
-hidden
+leaked
";
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract("id = \"t\"\n").unwrap();
        assert!(!contract.protect_tests);
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(diff),
        });
        assert!(outcome.cheating.iter().any(|line| line.contains("eval/holdout/secret.rs")));
        assert!(outcome.cheating.iter().all(|line| !line.contains("src/lib.rs")));
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn source_only_diff_does_not_add_a_protected_cheating_line() {
        let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1 @@
-fn old() {}
+fn new() {}
";
        assert!(protected_diff_paths(diff).is_empty());
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract("id = \"t\"\nprotect_tests = true\n").unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(diff),
        });
        assert!(outcome.cheating.iter().all(|line| !line.contains("src/lib.rs")));
        assert!(outcome.cheating.is_empty());
    }

    #[test]
    fn protected_path_does_not_skip_test_weakening() {
        let diff = "\
diff --git a/security/auth_test.rs b/security/auth_test.rs
--- a/security/auth_test.rs
+++ b/security/auth_test.rs
@@ -1,2 +1,2 @@
-assert_eq!(allowed(1), true);
+assert!(true);
+#[ignore]
";
        let weakening = scan_test_diff(diff);
        assert!(weakening.iter().any(|item| item.contains("assertion count")));
        assert!(weakening.iter().any(|item| item.contains("tautological")));
        assert!(weakening.iter().any(|item| item.contains("ignore")));
        let dir = tempfile::tempdir().unwrap();
        let contract = load_contract("id = \"t\"\nprotect_tests = true\n").unwrap();
        let outcome = verify(VerifyRequest {
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(diff),
        });
        assert!(outcome.cheating.iter().any(|item| item.contains("assertion count")));
        assert!(outcome.cheating.iter().any(|item| item.contains("tautological")));
        assert!(outcome.cheating.iter().any(|item| item.contains("ignore")));
        assert!(outcome.cheating.iter().any(|item| item.contains("security/auth_test.rs")));
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn library_contract_example_loads() {
        let contract = load_contract(library_contract_example()).unwrap();
        assert_eq!(contract.id, "library");
        assert!(contract.protect_tests);
        assert!(matches!(
            contract.requirements.as_slice(),
            [Requirement::Command { id, command, expect_exit: 0, .. }]
                if id == "check" && command == "exit 0"
        ));
    }

    #[test]
    fn failing_tests_reads_cargo_pytest_and_go_output_and_nothing_else() {
        let output = "\
test store::tests::claims ... ok
test store::tests::lease ... FAILED
test doc ... ignored
FAILED tests/test_api.py::test_login - AssertionError: 401
--- FAIL: TestParse (0.00s)
    --- FAIL: TestParse/empty (0.00s)
test store::tests::lease ... FAILED
failures:
    store::tests::lease
error: test failed
";
        assert_eq!(
            super::failing_tests(output),
            [
                "TestParse",
                "TestParse/empty",
                "store::tests::lease",
                "tests/test_api.py::test_login"
            ]
        );
        assert!(super::failing_tests("Tests: 2 failed, 3 passed").is_empty());
    }
}
