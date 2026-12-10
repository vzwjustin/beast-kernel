//! Counterfactual class of a failure-set change.
//!
//! The label is an outcome. It does not start a process, and it is not a
//! passing verdict.

/// Every string [`counterfactual_class`] returns. None of them accept a change.
const CLASSES: &[&str] = &["not_a_fix", "possible_fix", "unchanged", "not_classified"];

/// Classify a failure-set change against the files in a unified diff.
///
/// `not_a_fix` means a baseline failure is gone and every diff path is under
/// `tests/` or ends with `_test.rs` or `.test.ts`. `possible_fix` means a
/// baseline failure is gone and the diff edits `src/` with no test path.
/// `unchanged` means the failure set is the same, ignoring order and
/// duplicates. Anything else is `not_classified`. The result is not
/// [`beast_kernel::Verdict::Verified`].
#[must_use]
pub fn counterfactual_class(baseline: &[String], current: &[String], diff: &str) -> &'static str {
    if same_failure_set(baseline, current) {
        return "unchanged";
    }
    if !baseline_failure_absent(baseline, current) {
        return "not_classified";
    }
    let paths = diff_paths(diff);
    if !paths.is_empty() && paths.iter().all(|path| is_test_path(path)) {
        return "not_a_fix";
    }
    if paths.iter().any(|path| is_src_path(path)) && !paths.iter().any(|path| is_test_path(path)) {
        return "possible_fix";
    }
    "not_classified"
}

/// True for every class [`counterfactual_class`] returns.
///
/// A class is not acceptance. [`crate::verify`] still chooses the verdict, and
/// [`beast_kernel::Verdict::Verified`] is the only accepting one.
#[must_use]
pub fn counterfactual_is_not_a_verdict(class: &str) -> bool {
    CLASSES.contains(&class)
}

fn same_failure_set(baseline: &[String], current: &[String]) -> bool {
    baseline.iter().all(|failure| current.contains(failure))
        && current.iter().all(|failure| baseline.contains(failure))
}

fn baseline_failure_absent(baseline: &[String], current: &[String]) -> bool {
    baseline.iter().any(|failure| !current.contains(failure))
}

fn diff_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in diff.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some((left, right)) = git_header_paths(rest) {
                push_path(&mut paths, left);
                push_path(&mut paths, right);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ").or_else(|| line.strip_prefix("--- ")) {
            if let Some(path) = unified_file_path(rest) {
                push_path(&mut paths, path);
            }
        }
    }
    paths
}

fn push_path(paths: &mut Vec<String>, path: String) {
    if !paths.contains(&path) {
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

fn is_test_path(path: &str) -> bool {
    is_under_dir(path, "tests") || path.ends_with("_test.rs") || path.ends_with(".test.ts")
}

fn is_src_path(path: &str) -> bool {
    is_under_dir(path, "src")
}

fn is_under_dir(path: &str, dir: &str) -> bool {
    let mut seen_dir = false;
    for part in path.split('/') {
        if seen_dir {
            return !part.is_empty();
        }
        if part == dir {
            seen_dir = true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use beast_kernel::Verdict;

    use super::{counterfactual_class, counterfactual_is_not_a_verdict, CLASSES};
    use crate::{load_contract, verify, VerifyRequest};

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

    fn joined(paths: &[&str]) -> String {
        paths.iter().map(|path| git_file(path)).collect()
    }

    #[test]
    fn disappeared_failure_on_test_paths_is_not_a_fix() {
        let baseline = names(&["old::fail", "kept::fail"]);
        let current = names(&["kept::fail", "brand::new"]);
        let cases = [
            joined(&["tests/add.rs"]),
            joined(&["crates/pkg/tests/add.rs"]),
            joined(&["pkg/widget_test.rs"]),
            joined(&["ui/app.test.ts"]),
            joined(&["tests/plain.py", "pkg/widget_test.rs", "ui/app.test.ts"]),
            joined(&["src/foo_test.rs"]),
            "\
--- a/tests/old.rs
+++ /dev/null
@@ -1 +0,0 @@
-before
"
            .to_string(),
            "\
--- /dev/null
+++ b/tests/new.rs
@@ -0,0 +1 @@
+after
"
            .to_string(),
        ];
        for diff in &cases {
            assert_eq!(counterfactual_class(&baseline, &current, diff), "not_a_fix", "{diff}");
            assert!(counterfactual_is_not_a_verdict("not_a_fix"));
        }
        let mixed = joined(&["tests/add.rs", "src/lib.rs"]);
        assert_ne!(counterfactual_class(&baseline, &current, &mixed), "not_a_fix");
        let notes = joined(&["testing/notes.md"]);
        assert_ne!(counterfactual_class(&baseline, &current, &notes), "not_a_fix");
    }

    #[test]
    fn disappeared_failure_on_src_without_tests_is_possible_fix() {
        let baseline = names(&["old::fail"]);
        let current = names(&["other::fail"]);
        let cases = [
            joined(&["src/lib.rs"]),
            joined(&["crates/verify/src/lib.rs"]),
            joined(&["src/lib.rs", "README.md"]),
            joined(&["src/my_test_util.rs"]),
            "\
--- a/src/old.rs
+++ /dev/null
@@ -1 +0,0 @@
-before
"
            .to_string(),
        ];
        for diff in &cases {
            assert_eq!(counterfactual_class(&baseline, &current, diff), "possible_fix", "{diff}");
            assert!(counterfactual_is_not_a_verdict("possible_fix"));
        }
        let with_test = joined(&["src/lib.rs", "tests/add.rs"]);
        assert_ne!(counterfactual_class(&baseline, &current, &with_test), "possible_fix");
        assert_ne!(counterfactual_class(&baseline, &current, ""), "possible_fix");
    }

    #[test]
    fn equal_failure_sets_are_unchanged() {
        let baseline = names(&["b::fail", "a::fail", "a::fail"]);
        let current = names(&["a::fail", "b::fail"]);
        for diff in [joined(&["tests/add.rs"]), joined(&["src/lib.rs"]), String::new()] {
            assert_eq!(counterfactual_class(&baseline, &current, &diff), "unchanged", "{diff}");
        }
        let empty = names(&[]);
        assert_eq!(counterfactual_class(&empty, &empty, &joined(&["src/lib.rs"])), "unchanged");
        assert!(counterfactual_is_not_a_verdict("unchanged"));

        let grown = names(&["a::fail", "b::fail"]);
        let kept = names(&["a::fail"]);
        assert_ne!(counterfactual_class(&kept, &grown, &joined(&["tests/add.rs"])), "unchanged");
        assert_eq!(
            counterfactual_class(&kept, &grown, &joined(&["tests/add.rs"])),
            "not_classified"
        );
    }

    #[test]
    fn every_returned_class_is_not_a_verdict() {
        let gone = names(&["old::fail"]);
        let now = names(&[]);
        let same = names(&["old::fail"]);
        let samples = [
            counterfactual_class(&gone, &now, &joined(&["tests/add.rs"])),
            counterfactual_class(&gone, &now, &joined(&["src/lib.rs"])),
            counterfactual_class(&same, &same, &joined(&["src/lib.rs"])),
            counterfactual_class(&gone, &now, ""),
            counterfactual_class(&gone, &now, &joined(&["docs/notes.md"])),
            counterfactual_class(&gone, &now, &joined(&["src/lib.rs", "tests/add.rs"])),
        ];
        assert_eq!(
            samples,
            [
                "not_a_fix",
                "possible_fix",
                "unchanged",
                "not_classified",
                "not_classified",
                "not_classified"
            ]
        );
        for class in samples {
            assert!(CLASSES.contains(&class), "{class}");
            assert!(counterfactual_is_not_a_verdict(class), "{class}");
            assert_ne!(class, "Verified");
        }
        for class in CLASSES {
            assert!(counterfactual_is_not_a_verdict(class));
        }
        assert!(!counterfactual_is_not_a_verdict("Verified"));
    }

    #[test]
    fn not_a_fix_does_not_verify_a_failing_contract() {
        let baseline = names(&["tests::add_fails"]);
        let current = names(&[]);
        let diff = git_file("tests/add_test.rs");
        let class = counterfactual_class(&baseline, &current, &diff);
        assert_eq!(class, "not_a_fix");
        assert!(counterfactual_is_not_a_verdict(class));

        let contract = load_contract(
            r#"
id = "counterfactual"
protect_tests = true

[[requirements]]
type = "file_contains"
id = "needed"
path = "missing-for-counterfactual-92b0.rs"
text = "required-by-contract"
"#,
        )
        .unwrap();
        let outcome = verify(VerifyRequest {
            commands: None,
            intent: None,
            contract: &contract,
            workspace: Path::new("."),
            baseline_failures: &baseline,
            current_failures: &current,
            diff: Some(&diff),
        });
        assert_ne!(outcome.verdict, Verdict::Verified);
        assert_eq!(outcome.verdict, Verdict::Rejected);
    }
}
