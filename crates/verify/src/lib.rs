//! Verification authority.
//!
//! Implementation agents may propose changes. This module decides whether the
//! evidence satisfies the contract. A green compile is not acceptance.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use beast_kernel::{CheckResult, CheckStatus, Verdict};
use serde::Deserialize;

mod mining;

pub use mining::{mine_assertions, mined_assertions_are_not_a_verdict};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Contract {
    pub id: String,
    #[serde(default)]
    pub protect_tests: bool,
    #[serde(default)]
    pub requirements: Vec<Requirement>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Requirement {
    Command { id: String, command: String, expect_exit: i32 },
    FileContains { id: String, path: String, text: String },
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

    let cheating = request.diff.map(scan_test_diff).unwrap_or_default();
    if !cheating.is_empty() {
        let status = if request.contract.protect_tests {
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

    for requirement in &request.contract.requirements {
        checks.push(run_requirement(request.workspace, requirement));
    }

    let verdict = if checks.iter().any(|check| check.status == CheckStatus::Blocked) {
        Verdict::Blocked
    } else if checks.iter().any(|check| check.status == CheckStatus::Unmet) {
        Verdict::Rejected
    } else if checks.is_empty() {
        Verdict::Incomplete
    } else {
        Verdict::Verified
    };

    VerifyOutcome { checks, new_failures, preexisting_failures: preexisting, cheating, verdict }
}

fn run_requirement(workspace: &Path, requirement: &Requirement) -> CheckResult {
    match requirement {
        Requirement::FileContains { id, path, text } => {
            let full = workspace.join(path);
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
        Requirement::Command { id, command, expect_exit } => {
            match run_command(workspace, command) {
                Ok(exit) if exit == *expect_exit => CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Satisfied,
                    detail: format!("exit {exit}"),
                },
                Ok(exit) => CheckResult {
                    id: id.clone(),
                    status: CheckStatus::Unmet,
                    detail: format!("exit {exit}, expected {expect_exit}"),
                },
                Err(error) => {
                    CheckResult { id: id.clone(), status: CheckStatus::Blocked, detail: error }
                }
            }
        }
    }
}

fn run_command(workspace: &Path, command: &str) -> Result<i32, String> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(command)
        .current_dir(workspace)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("failed to start command: {error}"))?;
    Ok(output.status.code().unwrap_or(1))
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
    let markers = ["assert!", "assert_eq!", "assert_ne!", "assert(", "expect("];
    i32::from(markers.iter().any(|marker| line.contains(marker)))
}

#[must_use]
pub fn workspace_file(workspace: &Path, relative: &str) -> PathBuf {
    workspace.join(relative)
}

#[cfg(test)]
mod tests {
    use super::{classify_failures, load_contract, scan_test_diff, verify, VerifyRequest};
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
}
