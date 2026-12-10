//! Verification authority.
//!
//! Implementation agents may propose changes. This module decides whether the
//! evidence satisfies the contract. A green compile is not acceptance.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use beast_kernel::{CheckResult, CheckStatus, ContractBudget, Verdict};
use serde::{Deserialize, Serialize};

mod intent;
pub use intent::{
    assess_scope, changed_symbols, hunk_symbols, judge as judge_intent, mentioned_paths,
    mentioned_symbols, path_covers, IntentRecord, IntentVersion, ScopeAssessment,
};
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
mod mutation;

pub use mutation::{MutantOutcome, MutationGuard};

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
    /// Limits this contract puts on the run it binds, from its `[budget]`
    /// table. They can only lower the run's budget, never raise it; see
    /// [`ContractBudget`]. A table that sets nothing is not written back.
    #[serde(default, skip_serializing_if = "ContractBudget::is_empty")]
    pub budget: ContractBudget,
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
        budget: ContractBudget::default(),
        standing: Vec::new(),
    });
    contract.standing = standing;
    Some(contract)
}

/// The files a unified diff names, without the `a/` and `b/` prefixes.
pub fn diff_files(diff: &str) -> Vec<String> {
    let mut files = diff_paths(diff);
    files.sort();
    files.dedup();
    files
}

/// Every path a diff names, in order, with repeats.
///
/// Read from `diff --git` lines, `---` and `+++` lines, and `rename` and
/// `copy` lines, so a binary change, a pure rename, and a mode change are
/// seen though they have no `---` line. A name ends at a tab, not at a
/// space, and a name git put in double quotes is unquoted; its octal escapes
/// are left as written.
fn diff_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let lines: Vec<&str> = diff.lines().collect();
    let body = hunk_body(&lines);
    for (line, _) in lines.iter().zip(&body).filter(|(_, body)| !**body) {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some((left, right)) = git_header_paths(rest) {
                paths.push(left);
                paths.push(right);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")) {
            paths.extend(unified_file_path(rest));
        } else if let Some(rest) = ["rename from ", "rename to ", "copy from ", "copy to "]
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix))
        {
            let name = unquoted(rest.trim_end());
            if !name.is_empty() {
                paths.push(name.to_string());
            }
        }
    }
    paths
}

/// For each line of a diff, whether it is inside the body of a hunk.
///
/// The body is counted from the hunk's `@@ -a,b +c,d @@` line, so a removed
/// line whose text starts with `-- ` and an added one starting with `++ `
/// stay content, though they are written `--- ...` and `+++ ...` like a file
/// header. A hunk line that cannot be read marks no body.
fn hunk_body(lines: &[&str]) -> Vec<bool> {
    let mut body = vec![false; lines.len()];
    let (mut old_left, mut new_left) = (0u64, 0u64);
    for (index, line) in lines.iter().enumerate() {
        if old_left == 0 && new_left == 0 {
            if let Some(counts) = hunk_line_counts(line) {
                (old_left, new_left) = counts;
            }
            continue;
        }
        body[index] = true;
        match line.as_bytes().first() {
            Some(b'-') => old_left = old_left.saturating_sub(1),
            Some(b'+') => new_left = new_left.saturating_sub(1),
            // "\ No newline at end of file" is no line of either side.
            Some(b'\\') => {}
            _ => {
                old_left = old_left.saturating_sub(1);
                new_left = new_left.saturating_sub(1);
            }
        }
    }
    body
}

/// The old and new line counts on a `@@ -a,b +c,d @@` line. A count that is
/// left out is 1.
fn hunk_line_counts(line: &str) -> Option<(u64, u64)> {
    let (old, rest) = line.strip_prefix("@@ -")?.split_once(" +")?;
    let (new, _) = rest.split_once(" @@")?;
    let count = |range: &str| match range.split_once(',') {
        Some((_, count)) => count.parse::<u64>().ok(),
        None => Some(1),
    };
    Some((count(old)?, count(new)?))
}

/// `name` without the double quotes git puts around a name with special
/// characters.
fn unquoted(name: &str) -> &str {
    name.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(name)
}

/// Whether a standing contract applies to a change. Without a diff the
/// changed files are unknown, so it applies.
#[must_use]
pub fn standing_applies(contract: &Contract, changed: Option<&[String]>) -> bool {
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

fn follow_ups_widen_by_default() -> bool {
    true
}

/// How an unmet command check says it was killed at its `max_seconds`.
const TIME_LIMIT_DETAIL: &str = "killed after the limit of";

/// Whether this check is a command that was killed at its time limit.
#[must_use]
pub fn killed_at_time_limit(check: &CheckResult) -> bool {
    check.status == CheckStatus::Unmet && check.detail.starts_with(TIME_LIMIT_DETAIL)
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
    /// The run's changed files stay within what the task names (and what a
    /// recorded follow-up adds). `scope` names more paths for a task that
    /// names none. See the `intent` module for what it can and cannot see.
    Intent {
        id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scope: Vec<String>,
        #[serde(default = "follow_ups_widen_by_default")]
        follow_ups_widen: bool,
    },
}

/// How a `command` requirement is run: the command and the longest it may
/// run. `Ok(Some(code))` is its exit code, `Ok(None)` a command still running
/// at the limit and killed, `Err` one that was refused or could not start (the
/// requirement is then blocked, not unmet).
pub type CommandRunner<'a> = &'a dyn Fn(&str, Option<Duration>) -> Result<Option<i32>, String>;

pub struct VerifyRequest<'a> {
    /// How command requirements run. `beast verify`, `beast merge --verify` and a run's
    /// end-of-run verification pass the guarded shell path (policy, sandbox, limits).
    /// `None` spawns `sh -c` directly with no policy, which only this crate's tests use.
    pub commands: Option<CommandRunner<'a>>,
    /// What the run recorded about its intent, for an `intent` requirement.
    pub intent: Option<&'a IntentRecord>,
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
    let contract: Contract = toml::from_str(text).map_err(|error| error.to_string())?;
    contract.validate_budget()?;
    Ok(contract)
}

impl Contract {
    /// The budget limits this contract and its standing contracts set: the
    /// smaller value of each field.
    #[must_use]
    pub fn budget_limits(&self) -> ContractBudget {
        self.standing
            .iter()
            .fold(self.budget.clone(), |limits, standing| limits.min(&standing.budget_limits()))
    }

    /// Refuse a zero limit in this contract's `[budget]` table or in a
    /// standing contract's.
    fn validate_budget(&self) -> Result<(), String> {
        self.budget.validate()?;
        self.standing.iter().try_for_each(Contract::validate_budget)
    }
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
/// `FAILED NAME` and `ERROR NAME` from pytest's summary (the reason after
/// ` - ` is dropped), and
/// `--- FAIL: NAME` from go. Output in another shape yields nothing, so an
/// empty list is not evidence that the run passed.
#[must_use]
pub fn failing_tests(output: &str) -> Vec<String> {
    let plain = without_color(output);
    let mut names: Vec<String> = plain
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("test ") {
                return rest.strip_suffix(" ... FAILED").map(str::to_string);
            }
            // `ERROR path - reason` is a file pytest could not collect.
            if let Some(rest) = line.strip_prefix("FAILED ") {
                return Some(pytest_name(rest).to_string());
            }
            // A log line can start with `ERROR` too, so the name must be a
            // Python file.
            if let Some(rest) = line.strip_prefix("ERROR ") {
                let name = pytest_name(rest);
                return name
                    .split("::")
                    .next()
                    .is_some_and(|file| file.ends_with(".py"))
                    .then(|| name.to_string());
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

/// The test id at the start of a pytest summary line. The reason follows
/// ` - `; a parametrised id such as `test_sub[a - b]` holds one too, so the
/// cut is the first ` - ` after the last `]`.
fn pytest_name(rest: &str) -> &str {
    let after_id = rest.rfind(']').map_or(0, |close| close + 1);
    let end = rest[after_id..].find(" - ").map_or(rest.len(), |found| after_id + found);
    rest[..end].trim()
}

/// `text` without ANSI colour sequences, which a runner writes around
/// `FAILED` when it believes it has a terminal.
fn without_color(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character != '\u{1b}' {
            plain.push(character);
            continue;
        }
        // `ESC [ ... letter`
        if characters.next() == Some('[') {
            for code in characters.by_ref() {
                if code.is_ascii_alphabetic() {
                    break;
                }
            }
        }
    }
    plain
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

    // A contract that protects tests asks for a check that needs the diff.
    // Without one the check did not happen, and the run cannot be verified.
    let integrity_unchecked = protect_tests && request.diff.is_none();
    if integrity_unchecked {
        checks.push(CheckResult {
            id: "test_integrity".into(),
            status: CheckStatus::Skipped,
            detail: "protect_tests is set and no diff was available, so no test file was checked"
                .into(),
        });
    }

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
        checks.push(run_requirement(&request, requirement, changed.as_deref()));
    }
    let mut requirements_run = request.contract.requirements.len();
    for contract in &applied {
        for requirement in &contract.requirements {
            let mut check = run_requirement(&request, requirement, changed.as_deref());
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
    } else if requirements_run == 0 || integrity_unchecked {
        // A contract with no requirement proves nothing. The failure-set and
        // integrity checks can reject a run, and cannot verify one alone.
        Verdict::Incomplete
    } else {
        Verdict::Verified
    };

    VerifyOutcome { checks, new_failures, preexisting_failures: preexisting, cheating, verdict }
}

fn run_requirement(
    request: &VerifyRequest<'_>,
    requirement: &Requirement,
    changed: Option<&[String]>,
) -> CheckResult {
    let workspace = request.workspace;
    match requirement {
        Requirement::Intent { id, scope, follow_ups_widen } => {
            let Some(record) = request.intent else {
                return CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Blocked,
                    detail: "no intent record came with this verification, so the scope cannot be judged".into(),
                };
            };
            let judged = intent::judge(
                record,
                scope,
                *follow_ups_widen,
                changed.unwrap_or_default(),
                request.diff,
                Some(workspace),
            );
            match judged {
                Ok(detail) => {
                    CheckResult { id: id.clone(), status: CheckStatus::Satisfied, detail }
                }
                Err(detail) => CheckResult { id: id.clone(), status: CheckStatus::Unmet, detail },
            }
        }
        Requirement::FileContains { id, path, text } => {
            // Every string contains the empty one, so empty text proves nothing.
            if text.is_empty() {
                return CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Unmet,
                    detail: "the requirement's text is empty, which any file satisfies".into(),
                };
            }
            // The file must be inside the workspace, with links followed.
            let full = match beast_kernel::resolve_in_workspace(workspace, Path::new(path)) {
                Ok(full) => full,
                Err(error) => {
                    return CheckResult {
                        id: id.clone(),
                        status: CheckStatus::Unmet,
                        detail: format!("{path} is not a file in the workspace: {error}"),
                    }
                }
            };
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
            let limit = max_seconds.map(Duration::from_secs);
            let ran = match request.commands {
                Some(runner) => runner(command, limit),
                None => run_command(workspace, command, limit, None),
            };
            let (status, detail) = match ran {
                Ok(Some(exit)) if exit == *expect_exit => {
                    (CheckStatus::Satisfied, format!("exit {exit}"))
                }
                Ok(Some(exit)) => {
                    (CheckStatus::Unmet, format!("exit {exit}, expected {expect_exit}"))
                }
                Ok(None) => (
                    CheckStatus::Unmet,
                    format!("{TIME_LIMIT_DETAIL} {}s", max_seconds.unwrap_or(0)),
                ),
                Err(error) => (CheckStatus::Blocked, error),
            };
            CheckResult { id: id.clone(), status, detail }
        }
    }
}

/// Run `command` with `sh -c` in its own process group. `Ok(None)` means it
/// was still running at `limit` and the whole group was killed. When `stop`
/// is set while the command runs, the whole group is killed the same way and
/// the result is `Err("interrupted")`.
fn run_command(
    workspace: &Path,
    command: &str,
    limit: Option<Duration>,
    stop: Option<&AtomicBool>,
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
    let kill_group = |child: &mut std::process::Child| {
        // The group id is the child's pid, so its children die too.
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).status();
        let _ = child.kill();
        let _ = child.wait();
    };
    loop {
        match child.try_wait().map_err(|error| format!("failed to wait for command: {error}"))? {
            Some(status) => return Ok(Some(status.code().unwrap_or(1))),
            None if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) => {
                kill_group(&mut child);
                return Err("interrupted".into());
            }
            None if limit.is_some_and(|limit| started.elapsed() >= limit) => {
                kill_group(&mut child);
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
    for path in diff_paths(diff) {
        if is_protected_diff_path(&path) && !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

/// The name on a `---` or `+++` line, without its `a/` or `b/` prefix.
/// `None` for `/dev/null`. The name ends at a tab: a plain `diff -u` writes
/// a tab and a date after it, and git writes a tab after a name with a space.
fn unified_file_path(rest: &str) -> Option<String> {
    let token = unquoted(rest.split('\t').next().unwrap_or(rest).trim_end());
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

/// The two names on a `diff --git` line. Either both are quoted or neither.
fn git_header_paths(rest: &str) -> Option<(String, String)> {
    let rest = rest.trim();
    let (left, right) = if let Some(quoted) = rest.strip_prefix("\"a/") {
        let split = quoted.find("\" \"b/")?;
        (&quoted[..split], quoted[split + "\" \"b/".len()..].strip_suffix('"')?)
    } else {
        let body = rest.strip_prefix("a/")?;
        let split = body.find(" b/")?;
        (&body[..split], &body[split + " b/".len()..])
    };
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left.to_string(), right.to_string()))
}

/// A path is protected by its components, so `src/websecurity/x.rs` is not
/// under `security/`, and a file named exactly `eval/holdout` is protected.
fn is_protected_diff_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let Some((name, directories)) = parts.split_last() else {
        return false;
    };
    parts.windows(2).any(|pair| pair == ["eval", "holdout"] || pair == ["contracts", "protected"])
        || directories.iter().any(|part| *part == "security" || *part == "scorer")
        || *name == "scorer.rs"
}

pub fn scan_test_diff(diff: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let mut current = String::from("unknown");
    let mut removed_asserts = 0i32;
    let mut added_asserts = 0i32;
    let mut in_hunk = false;
    let lines: Vec<&str> = diff.lines().collect();
    let body = hunk_body(&lines);
    for (index, line) in lines.iter().enumerate() {
        // A `---` line directly followed by a `+++` line starts a file, unless
        // the hunk's own line counts say both are still its content.
        let next = lines.get(index + 1).copied().unwrap_or("");
        let header = if body[index] {
            (None, None)
        } else {
            (line.strip_prefix("--- "), next.strip_prefix("+++ "))
        };
        if let (Some(old), Some(new)) = header {
            flush_assert_delta(&current, removed_asserts, added_asserts, &mut findings);
            removed_asserts = 0;
            added_asserts = 0;
            in_hunk = false;
            // A deleted file is named only on its `---` line.
            match (unified_file_path(old), unified_file_path(new)) {
                (_, Some(path)) => current = path,
                (Some(path), None) => {
                    if is_test_path(&path) {
                        findings.push(format!("{path}: test file deleted"));
                    }
                    // Its removed assertions are the deletion, already reported.
                    current = String::from("unknown");
                }
                (None, None) => current = String::from("unknown"),
            }
            continue;
        }
        let previous = index.checked_sub(1).map_or("", |before| lines[before]);
        if line.starts_with("+++ ") && previous.starts_with("--- ") && !in_hunk && !body[index] {
            continue;
        }
        if line.starts_with("diff --git ") {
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
            if let Some(marker) = skip_marker(added) {
                findings.push(format!("{current}: added {marker}"));
            }
            if is_tautology(added) {
                findings.push(format!("{current}: added a tautological assertion"));
            }
            added_asserts += count_asserts(added);
        } else if let Some(removed) = line.strip_prefix('-') {
            removed_asserts += count_asserts(removed);
        }
    }
    flush_assert_delta(&current, removed_asserts, added_asserts, &mut findings);
    findings
}

/// The marker on `line` that stops a test from running, if it has one.
/// `#[ignore]` covers `#[ignore = "reason"]`, and a `cfg` that is never true
/// removes the test from the build.
fn skip_marker(line: &str) -> Option<&'static str> {
    let code = uncommented(line);
    let dense: String = code.chars().filter(|character| !character.is_whitespace()).collect();
    if dense.contains("#[ignore]") || dense.contains("#[ignore=") {
        return Some("#[ignore]");
    }
    if dense.contains("#[cfg(any())]") || dense.contains("#[cfg(not(test))]") {
        return Some("a cfg that removes the test");
    }
    [
        "@pytest.mark.skip",
        "@unittest.skip",
        "pytest.skip(",
        "it.skip(",
        "test.skip(",
        "describe.skip(",
        "t.Skip(",
        "@Disabled",
        "@Ignore",
    ]
    .iter()
    .any(|marker| dense.contains(marker))
    .then_some("a skip marker")
}

/// Whether `line` holds an assertion that cannot fail, however it is spaced.
fn is_tautology(line: &str) -> bool {
    let code = uncommented(line);
    let dense: String = code.chars().filter(|character| !character.is_whitespace()).collect();
    [
        "assert!(true)",
        "assert_eq!(1,1)",
        "assert_eq!(true,true)",
        "assert(true)",
        "assertTrue(True)",
    ]
    .iter()
    .any(|form| dense.contains(form))
        || code.trim().trim_end_matches(';') == "assert True"
}

/// `line` without a trailing `//` comment, or empty when the whole line is a
/// `//` or `#` comment. `#[` and `#!` start a Rust attribute, not a comment,
/// and `://` is part of a URL.
fn uncommented(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//")
        || (trimmed.starts_with('#') && !trimmed.starts_with("#[") && !trimmed.starts_with("#!"))
    {
        return "";
    }
    let mut from = 0;
    while let Some(found) = line[from..].find("//") {
        let at = from + found;
        if at == 0 || !line[..at].ends_with(':') {
            return &line[..at];
        }
        from = at + 2;
    }
    line
}

fn flush_assert_delta(path: &str, removed: i32, added: i32, findings: &mut Vec<String>) {
    if is_test_path(path) && removed > added {
        findings.push(format!("{path}: assertion count dropped by {}", removed - added));
    }
}

/// Whether `path` is a test file by its name: a `test`, `tests`, `spec`, or
/// `__tests__` directory, or a file name that starts with `test_` or
/// `tests.`, is `test.<ext>`, or ends with `_test`, `_tests`, `.test`,
/// `.spec`, or `Test` before its extension. `src/latest.rs` is not one.
fn is_test_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let Some((name, directories)) = parts.split_last() else {
        return false;
    };
    if directories.iter().any(|part| {
        matches!(part.to_lowercase().as_str(), "test" | "tests" | "spec" | "specs" | "__tests__")
    }) {
        return true;
    }
    let stem = name.split('.').next().unwrap_or(name);
    let lower_stem = stem.to_lowercase();
    let lower_name = name.to_lowercase();
    lower_stem == "test"
        || lower_stem == "tests"
        || lower_stem.starts_with("test_")
        || lower_stem.ends_with("_test")
        || lower_stem.ends_with("_tests")
        || lower_name.contains(".test.")
        || lower_name.contains(".spec.")
        || (stem.ends_with("Test") || stem.ends_with("Tests"))
}

fn count_asserts(line: &str) -> i32 {
    // A commented-out assertion does not run, so it is not one.
    let line = uncommented(line);
    if is_tautology(line) {
        return 0;
    }
    // Rust macros are counted one by one, so dropping one of two assertions
    // on a line shows. Other languages' `assert(` and `expect(` count the
    // line once.
    let macros = i32::try_from(assertion_count(line)).unwrap_or(i32::MAX);
    let other = i32::from(line.contains("assert(") || line.contains("expect("));
    macros.max(other)
}

#[cfg(test)]
mod tests {
    use super::{
        classify_failures, library_contract_example, load_contract, protected_diff_paths,
        scan_test_diff, verify, Requirement, VerifyRequest,
    };
    use beast_kernel::{CheckStatus, Verdict};
    use std::fs;

    fn protected(body: &str) -> super::Contract {
        load_contract(&format!("id = \"c\"\nprotect_tests = true\n{body}")).unwrap()
    }

    #[test]
    fn deleting_or_disabling_a_protected_test_is_weakening() {
        let deleted = "--- a/tests/api.rs\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-#[test]\n-fn t() { assert_eq!(f(), 3); }\n";
        assert_eq!(scan_test_diff(deleted), vec!["tests/api.rs: test file deleted"]);
        for (added, finding) in [
            ("#[ignore = \"flaky\"]", "#[ignore]"),
            ("#[cfg(any())]", "cfg"),
            ("    assert!( true );", "tautological"),
            ("@pytest.mark.skip(reason=\"later\")", "skip marker"),
        ] {
            let diff = format!(
                "--- a/tests/a.rs\n+++ b/tests/a.rs\n@@ -1 +1,2 @@\n fn t() {{}}\n+{added}\n"
            );
            let found = scan_test_diff(&diff);
            assert!(found.iter().any(|line| line.contains(finding)), "{added}: {found:?}");
        }
        // Commenting an assertion out removes it.
        let commented = "--- a/tests/a.rs\n+++ b/tests/a.rs\n@@ -1 +1 @@\n-    assert_eq!(f(), 3);\n+    // assert_eq!(f(), 3);\n";
        assert_eq!(scan_test_diff(commented), vec!["tests/a.rs: assertion count dropped by 1"]);
        // An added line whose text is `++ x;` does not end the file's scan.
        let tricky = "--- a/tests/a.rs\n+++ b/tests/a.rs\n@@ -1,2 +1,2 @@\n+++ x;\n-    assert_eq!(f(), 3);\n";
        assert_eq!(scan_test_diff(tricky), vec!["tests/a.rs: assertion count dropped by 1"]);
        // Files that only have `test` inside a longer word are not tests.
        let latest =
            "--- a/src/latest.rs\n+++ b/src/latest.rs\n@@ -1 +0,0 @@\n-    debug_assert!(x);\n";
        assert!(scan_test_diff(latest).is_empty());
        let verified = verify(VerifyRequest {
commands: None,
intent: None,
            workspace: std::path::Path::new("."),
            contract: &protected("[[requirements]]\ntype = \"command\"\nid = \"c\"\ncommand = \"exit 0\"\nexpect_exit = 0\n"),
            baseline_failures: &[],
            current_failures: &[],
            diff: Some(deleted),
        });
        assert_eq!(verified.verdict, Verdict::Rejected);
    }

    #[test]
    fn a_file_requirement_needs_text_and_a_file_inside_the_workspace() {
        let outside = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("o.txt"), "secret-outside").unwrap();
        fs::write(dir.path().join("README.md"), "hello").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path().join("o.txt"), dir.path().join("link.txt"))
            .unwrap();
        let outside_path = outside.path().join("o.txt").display().to_string();
        let name = outside.path().file_name().unwrap().to_string_lossy().to_string();
        for (path, text) in [
            ("README.md", ""),
            (outside_path.as_str(), "secret-outside"),
            (&format!("../{name}/o.txt"), "secret-outside"),
            ("link.txt", "secret-outside"),
        ] {
            let contract = load_contract(&format!(
                "id = \"c\"\n[[requirements]]\ntype = \"file_contains\"\nid = \"f\"\npath = \"{path}\"\ntext = \"{text}\"\n"
            ))
            .unwrap();
            let outcome = verify(VerifyRequest {
                commands: None,
                intent: None,
                workspace: dir.path(),
                contract: &contract,
                baseline_failures: &[],
                current_failures: &[],
                diff: None,
            });
            assert_ne!(outcome.verdict, Verdict::Verified, "{path:?} {text:?}");
            assert_eq!(outcome.checks[0].status, CheckStatus::Unmet, "{path:?}");
        }
    }

    #[test]
    fn a_diff_names_files_on_git_rename_and_binary_lines_and_keeps_spaces() {
        let binary = "diff --git a/src/api/schema.bin b/src/api/schema.bin\nBinary files a/src/api/schema.bin and b/src/api/schema.bin differ\n";
        assert_eq!(super::diff_files(binary), vec!["src/api/schema.bin"]);
        let renamed = "diff --git a/src/api/v1.rs b/src/legacy/v1.rs\nsimilarity index 100%\nrename from src/api/v1.rs\nrename to src/legacy/v1.rs\n";
        assert_eq!(super::diff_files(renamed), vec!["src/api/v1.rs", "src/legacy/v1.rs"]);
        let spaced = "--- a/src/my dir/x.rs\t\n+++ b/src/my dir/x.rs\t\n@@ -1 +1 @@\n-a\n+b\n";
        assert_eq!(super::diff_files(spaced), vec!["src/my dir/x.rs"]);
        let dated = "--- old/a.txt\t2026-01-01 00:00:00\n+++ new/a.txt\t2026-01-02 00:00:00\n";
        assert_eq!(super::diff_files(dated), vec!["new/a.txt", "old/a.txt"]);
        let quoted = "diff --git \"a/eval/holdout/caf\\303\\251.txt\" \"b/eval/holdout/caf\\303\\251.txt\"\nold mode 100644\nnew mode 100755\n";
        assert_eq!(protected_diff_paths(quoted).len(), 1);
        assert_eq!(
            protected_diff_paths("--- a/eval/holdout\n+++ b/eval/holdout\n"),
            vec!["eval/holdout"]
        );
        assert!(protected_diff_paths("--- a/src/websecurity/x.rs\n+++ b/src/websecurity/x.rs\n")
            .is_empty());
        assert_eq!(
            protected_diff_paths("--- a/security/p.toml\n+++ b/security/p.toml\n"),
            vec!["security/p.toml"]
        );
    }

    #[test]
    fn failure_names_keep_parametrised_ids_and_survive_colour() {
        let output = "FAILED tests/test_m.py::test_sub[a - b] - AssertionError\n\
FAILED tests/test_m.py::test_sub[a - c] - AssertionError: x - y\n\
ERROR tests/broken.py - ImportError: no module\n\
ERROR beast: storage: database is locked\n\
test tests::t ... \u{1b}[31mFAILED\u{1b}[0m\n";
        assert_eq!(
            super::failing_tests(output),
            vec![
                "tests/broken.py",
                "tests/test_m.py::test_sub[a - b]",
                "tests/test_m.py::test_sub[a - c]",
                "tests::t",
            ]
        );
    }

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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
    fn a_budget_table_loads_is_checked_and_combines_with_the_standing_ones() {
        let task =
            super::load_contract("id = \"t\"\n[budget]\nmax_tool_calls = 5\nmax_requests = 9\n")
                .unwrap();
        assert_eq!((task.budget.max_tool_calls, task.budget.max_requests), (Some(5), Some(9)));
        // A contract with no table, or an empty one, serializes as it always did.
        let plain = super::load_contract("id = \"p\"\n[budget]\n").unwrap();
        assert!(plain.budget.is_empty());
        assert!(!toml::to_string(&plain).unwrap().contains("budget"));
        assert!(toml::to_string(&task).unwrap().contains("max_tool_calls = 5"));

        // The smaller value of each field wins across the task's and standing ones.
        let mut with_standing = task.clone();
        with_standing.standing = vec![super::load_contract(
            "id = \"s\"\n[budget]\nmax_tool_calls = 2\nmax_wall_ms = 7\n",
        )
        .unwrap()];
        let limits = with_standing.budget_limits();
        assert_eq!(
            (limits.max_tool_calls, limits.max_requests, limits.max_wall_ms),
            (Some(2), Some(9), Some(7))
        );

        // A zero or unknown field is an error, in a standing contract too.
        let zero = super::load_contract("id = \"z\"\n[budget]\nmax_loop_turns = 0\n").unwrap_err();
        assert!(zero.contains("max_loop_turns is 0"), "{zero}");
        let unknown = super::load_contract("id = \"u\"\n[budget]\nmax_tool = 1\n").unwrap_err();
        assert!(unknown.contains("unknown field `max_tool`"), "{unknown}");
        let nested = super::load_contract(
            "id = \"n\"\n[[standing]]\nid = \"s\"\n[standing.budget]\nmax_requests = 0\n",
        )
        .unwrap_err();
        assert!(nested.contains("max_requests is 0"), "{nested}");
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
                commands: None,
                intent: None,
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
        // Every requirement is met now, and the scoped contract protects
        // tests. With no diff that check did not happen.
        let unchecked = run(&contract, None);
        assert_eq!(status(&unchecked, "api/schema"), Some(CheckStatus::Satisfied));
        assert_eq!(status(&unchecked, "test_integrity"), Some(CheckStatus::Skipped));
        assert_eq!(unchecked.verdict, Verdict::Incomplete);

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
            commands: None,
            intent: None,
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
                commands: None,
                intent: None,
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
    fn a_removed_and_an_added_line_inside_a_hunk_are_never_a_file_header() {
        // A SQL comment edited in place: the removed line is written `--- ...`
        // and the added one `+++ ...`, exactly like a file header.
        let diff = "--- a/tests/query_test.rs\n+++ b/tests/query_test.rs\n@@ -1,3 +1,2 @@\n--- eval/holdout/old note\n+++ src/new note\n-assert_eq!(rows, 3);\n context\n";
        let findings = scan_test_diff(diff);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].starts_with("tests/query_test.rs: "), "{findings:?}");
        assert!(protected_diff_paths(diff).is_empty(), "{:?}", protected_diff_paths(diff));
        // A second file of a plain `diff -u`, with no `diff --git` line
        // between the hunks, is still a new file.
        let two = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n--- a/tests/a_test.rs\n+++ b/tests/a_test.rs\n@@ -1 +0,0 @@\n-assert!(ok);\n";
        let findings = scan_test_diff(two);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].starts_with("tests/a_test.rs: "), "{findings:?}");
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
            commands: None,
            intent: None,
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
