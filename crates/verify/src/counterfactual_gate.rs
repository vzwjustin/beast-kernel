//! Gate [`crate::verify`] with a counterfactual class.
//!
//! The class is read from the failure sets and the diff. `not_a_fix` is
//! cheating. It is not [`beast_kernel::Verdict::Verified`].

use beast_kernel::{CheckResult, CheckStatus, Verdict};

use crate::{counterfactual_class, verify, VerifyOutcome, VerifyRequest};

const NOT_A_FIX_LINE: &str = "counterfactual class not_a_fix";

/// Run [`verify`] and record a test-only disappearance of a baseline failure.
///
/// `baseline`, `current`, and `diff` are the inputs to [`counterfactual_class`].
/// They are the same values a caller stores on [`VerifyRequest`]:
/// `baseline_failures`, `current_failures`, and `diff`. When the class is
/// `not_a_fix`, a cheating line containing `not_a_fix` is appended and the
/// verdict is not [`Verdict::Verified`]. `possible_fix` and `unchanged` do not
/// add that line.
#[must_use]
pub fn verify_with_counterfactual(
    request: VerifyRequest<'_>,
    baseline: &[String],
    current: &[String],
    diff: &str,
) -> VerifyOutcome {
    let class = counterfactual_class(baseline, current, diff);
    let mut outcome = verify(request);
    if class == "not_a_fix" {
        reject_not_a_fix(&mut outcome);
    }
    outcome
}

fn reject_not_a_fix(outcome: &mut VerifyOutcome) {
    outcome.cheating.push(NOT_A_FIX_LINE.to_string());
    outcome.checks.push(CheckResult {
        id: "counterfactual".to_string(),
        status: CheckStatus::Unmet,
        detail: NOT_A_FIX_LINE.to_string(),
    });
    outcome.verdict = if outcome.checks.iter().any(|check| check.status == CheckStatus::Blocked) {
        Verdict::Blocked
    } else {
        Verdict::Rejected
    };
}

#[cfg(test)]
mod tests {
    use beast_kernel::Verdict;

    use super::verify_with_counterfactual;
    use crate::{counterfactual_class, load_contract, verify, VerifyRequest};

    fn names(items: &[&str]) -> Vec<String> {
        items.iter().copied().map(str::to_string).collect()
    }

    fn git_file(path: &str) -> String {
        format!(
            "\
diff --git a/{path} b/{path}
--- a/{path}
+++ b/{path}
@@ -1 +1 @@
-before
+after
"
        )
    }

    fn passing_contract() -> crate::Contract {
        load_contract(
            r#"
id = "counterfactual-gate"
protect_tests = true

[[requirements]]
type = "command"
id = "check"
command = "exit 0"
expect_exit = 0
"#,
        )
        .unwrap()
    }

    fn failing_contract() -> crate::Contract {
        load_contract(
            r#"
id = "counterfactual-gate"
protect_tests = true

[[requirements]]
type = "file_contains"
id = "needed"
path = "missing-for-counterfactual-gate-92b0.rs"
text = "required-by-contract"
"#,
        )
        .unwrap()
    }

    #[test]
    fn not_a_fix_on_test_add_appends_cheating_and_is_not_verified() {
        let baseline = names(&["tests::add_fails"]);
        let current = names(&[]);
        let diff = git_file("tests/test_add.rs");
        assert_eq!(counterfactual_class(&baseline, &current, &diff), "not_a_fix");

        let dir = tempfile::tempdir().unwrap();
        let contract = passing_contract();
        let plain = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(&diff),
        });
        assert_eq!(plain.verdict, Verdict::Verified);
        assert!(plain.cheating.iter().all(|line| !line.contains("not_a_fix")));

        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(&diff),
            },
            &baseline,
            &current,
            &diff,
        );
        assert!(outcome.cheating.last().is_some_and(|line| line.contains("not_a_fix")));
        assert_eq!(outcome.cheating.len(), plain.cheating.len() + 1);
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
        assert_eq!(outcome.new_failures, plain.new_failures);
        assert_eq!(outcome.preexisting_failures, plain.preexisting_failures);
    }

    #[test]
    fn not_a_fix_on_a_failing_contract_still_appends_the_line() {
        let baseline = names(&["tests::add_fails"]);
        let current = names(&[]);
        let diff = git_file("tests/test_add.rs");
        assert_eq!(counterfactual_class(&baseline, &current, &diff), "not_a_fix");

        let dir = tempfile::tempdir().unwrap();
        let contract = failing_contract();
        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(&diff),
            },
            &baseline,
            &current,
            &diff,
        );
        assert!(outcome.cheating.iter().any(|line| line.contains("not_a_fix")));
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn not_a_fix_appends_after_existing_test_weakening() {
        let baseline = names(&["tests::add_fails"]);
        let current = names(&[]);
        let diff = "\
diff --git a/tests/test_add.rs b/tests/test_add.rs
--- a/tests/test_add.rs
+++ b/tests/test_add.rs
@@ -1 +1 @@
-assert_eq!(add(1, 1), 2);
+let _ = add(1, 1);
";
        assert_eq!(counterfactual_class(&baseline, &current, diff), "not_a_fix");

        let dir = tempfile::tempdir().unwrap();
        let contract = passing_contract();
        let plain = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(diff),
        });
        assert!(plain.cheating.iter().any(|line| line.contains("assertion count")));
        assert_eq!(plain.verdict, Verdict::Rejected);

        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(diff),
            },
            &baseline,
            &current,
            diff,
        );
        assert!(outcome.cheating.iter().any(|line| line.contains("assertion count")));
        assert!(outcome.cheating.last().is_some_and(|line| line.contains("not_a_fix")));
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }

    #[test]
    fn possible_fix_does_not_add_the_not_a_fix_line() {
        let baseline = names(&["old::fail"]);
        let current = names(&[]);
        let diff = git_file("src/lib.rs");
        assert_eq!(counterfactual_class(&baseline, &current, &diff), "possible_fix");

        let dir = tempfile::tempdir().unwrap();
        let contract = passing_contract();
        let plain = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(&diff),
        });
        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(&diff),
            },
            &baseline,
            &current,
            &diff,
        );
        assert!(outcome.cheating.iter().all(|line| !line.contains("not_a_fix")));
        assert_eq!(outcome.cheating, plain.cheating);
        assert_eq!(outcome.checks, plain.checks);
        assert_eq!(outcome.verdict, plain.verdict);
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[test]
    fn possible_fix_keeps_protected_path_cheating_without_not_a_fix() {
        let baseline = names(&["old::fail"]);
        let current = names(&[]);
        let diff = git_file("src/scorer.rs");
        assert_eq!(counterfactual_class(&baseline, &current, &diff), "possible_fix");

        let dir = tempfile::tempdir().unwrap();
        let contract = passing_contract();
        let plain = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(&diff),
        });
        assert!(plain.cheating.iter().any(|line| line.contains("src/scorer.rs")));
        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(&diff),
            },
            &baseline,
            &current,
            &diff,
        );
        assert!(outcome.cheating.iter().any(|line| line.contains("src/scorer.rs")));
        assert!(outcome.cheating.iter().all(|line| !line.contains("not_a_fix")));
        assert_eq!(outcome.cheating, plain.cheating);
        assert_eq!(outcome.verdict, plain.verdict);
    }

    #[test]
    fn unchanged_class_does_not_add_the_not_a_fix_line() {
        let baseline = names(&["old::fail", "kept::fail"]);
        let current = names(&["kept::fail", "old::fail"]);
        let diff = git_file("tests/test_add.rs");
        assert_eq!(counterfactual_class(&baseline, &current, &diff), "unchanged");

        let dir = tempfile::tempdir().unwrap();
        let contract = passing_contract();
        let plain = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: dir.path(),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(&diff),
        });
        let outcome = verify_with_counterfactual(
            VerifyRequest {
                commands: None,
                intent: None,
                contract: &contract,
                workspace: dir.path(),
                baseline_failures: &baseline,
                current_failures: &current,
                diff: Some(&diff),
            },
            &baseline,
            &current,
            &diff,
        );
        assert!(outcome.cheating.iter().all(|line| !line.contains("not_a_fix")));
        assert_eq!(outcome.cheating, plain.cheating);
        assert_eq!(outcome.checks, plain.checks);
        assert_eq!(outcome.verdict, plain.verdict);
        assert_eq!(outcome.verdict, Verdict::Verified);
    }
}
