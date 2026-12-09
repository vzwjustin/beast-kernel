//! A stagnation signal read from test results: the same tests failing in
//! consecutive test runs of one leg.
//!
//! `ErrorStreak` compares the first 200 characters of a failing tool result,
//! and a test run's head is compile output and timings, so two runs that fail
//! the same tests rarely compare equal there. This reads the names of the
//! failing tests instead. It parses three output formats and nothing else:
//! libtest (`test a::b ... FAILED`), pytest (`FAILED path::name - reason`),
//! and `go test` (`--- FAIL: TestName (0.00s)`). A runner that prints another
//! format produces no names, so it produces no signal.

use std::collections::BTreeSet;

/// Consecutive test runs with the same failing tests before the model is told.
const WARN_AT: u32 = 3;

/// How many test names a note spells out.
const NAMES_IN_NOTE: usize = 3;

/// The names of the tests a test run's output reports as failed.
pub(crate) fn failing_tests(output: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... FAILED") {
                names.insert(name.trim().to_string());
            }
        } else if let Some(rest) = line.strip_prefix("FAILED ") {
            // `FAILED path::name - reason`: the name ends at the first space.
            if let Some(name) = rest.split_whitespace().next() {
                names.insert(name.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("--- FAIL: ") {
            // `--- FAIL: TestName (0.00s)`: the timing is not part of the name.
            if let Some(name) = rest.split_whitespace().next() {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// Whether a result without failing tests is a test run that finished clean.
/// Only such a result ends a streak: `ls` between two test runs does not.
fn passed_run(output: &str) -> bool {
    output.contains("test result: ok") || output.contains(" passed") || output.contains("\nPASS")
}

/// Counts consecutive test runs that fail exactly the same tests.
#[derive(Debug, Default)]
pub(crate) struct TestFailureStreak {
    last: BTreeSet<String>,
    runs: u32,
}

/// What a streak that reached `WARN_AT` calls for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SameFailures {
    pub tests: Vec<String>,
    pub runs: u32,
}

impl TestFailureStreak {
    /// Record a shell result. Returns a value once, when the streak reaches
    /// the warning count; it returns nothing for the runs after that.
    pub(crate) fn observe(&mut self, output: &str) -> Option<SameFailures> {
        let failing = failing_tests(output);
        if failing.is_empty() {
            if passed_run(output) {
                self.last.clear();
                self.runs = 0;
            }
            return None;
        }
        if failing == self.last {
            self.runs += 1;
        } else {
            self.last = failing;
            self.runs = 1;
        }
        (self.runs == WARN_AT)
            .then(|| SameFailures { tests: self.last.iter().cloned().collect(), runs: self.runs })
    }
}

/// The text appended to the result that reached the warning count.
pub(crate) fn note(hit: &SameFailures) -> String {
    let shown = hit.tests.iter().take(NAMES_IN_NOTE).cloned().collect::<Vec<_>>().join(", ");
    let more = hit.tests.len().saturating_sub(NAMES_IN_NOTE);
    let rest = if more > 0 { format!(" and {more} more") } else { String::new() };
    format!(
        "\n[harness] The same tests failed in {} test runs in a row: {shown}{rest}. The edits in between did not change which tests fail. Read what the first one asserts and check the assumption behind your change before editing again.",
        hit.runs
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIBTEST: &str = "running 3 tests\ntest a::ok ... ok\ntest a::b ... FAILED\ntest c::d ... FAILED\n\ntest result: FAILED. 1 passed; 2 failed\n";

    #[test]
    fn it_reads_failing_names_from_each_supported_format() {
        let names = failing_tests(LIBTEST);
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["a::b", "c::d"]);
        let pytest = "FAILED tests/test_x.py::test_y - AssertionError: 1 != 2\nFAILED tests/test_x.py::test_z\n";
        assert_eq!(
            failing_tests(pytest).into_iter().collect::<Vec<_>>(),
            ["tests/test_x.py::test_y", "tests/test_x.py::test_z"]
        );
        let go = "--- FAIL: TestAdd (0.00s)\n    add_test.go:9: got 3\nFAIL\n";
        assert_eq!(failing_tests(go).into_iter().collect::<Vec<_>>(), ["TestAdd"]);
        assert!(failing_tests("error[E0308]: mismatched types\n").is_empty());
    }

    #[test]
    fn it_warns_once_on_the_third_run_with_the_same_failures() {
        let mut streak = TestFailureStreak::default();
        assert_eq!(streak.observe(LIBTEST), None);
        // Timings and compile noise differ between runs; the names do not.
        let again = format!("Compiling x v0.1.0\n{LIBTEST}finished in 0.31s\n");
        assert_eq!(streak.observe(&again), None);
        let hit = streak.observe(LIBTEST).expect("third identical run warns");
        assert_eq!(hit.runs, 3);
        assert_eq!(hit.tests, ["a::b", "c::d"]);
        assert_eq!(streak.observe(LIBTEST), None, "the warning is given once");
    }

    #[test]
    fn a_different_set_a_passing_run_or_a_smaller_set_starts_over() {
        let mut streak = TestFailureStreak::default();
        streak.observe(LIBTEST);
        streak.observe(LIBTEST);
        // One test fixed: progress, so the count is 1 again.
        assert_eq!(streak.observe("test a::b ... FAILED\n"), None);
        assert_eq!(streak.observe("test a::b ... FAILED\n"), None);
        assert!(streak.observe("test a::b ... FAILED\n").is_some());
        // A clean run ends the streak.
        let mut streak = TestFailureStreak::default();
        streak.observe(LIBTEST);
        streak.observe(LIBTEST);
        assert_eq!(streak.observe("test result: ok. 3 passed; 0 failed\n"), None);
        assert_eq!(streak.observe(LIBTEST), None);
        assert_eq!(streak.observe(LIBTEST), None);
        assert!(streak.observe(LIBTEST).is_some());
    }

    #[test]
    fn a_command_that_is_not_a_test_run_does_not_end_a_streak() {
        let mut streak = TestFailureStreak::default();
        streak.observe(LIBTEST);
        streak.observe("src/lib.rs\nsrc/main.rs\n");
        streak.observe(LIBTEST);
        streak.observe("diff --git a/x b/x\n");
        assert!(streak.observe(LIBTEST).is_some());
    }

    #[test]
    fn the_note_names_a_few_tests_and_counts_the_rest() {
        let hit =
            SameFailures { tests: ["a", "b", "c", "d", "e"].map(String::from).to_vec(), runs: 3 };
        let text = note(&hit);
        assert!(text.contains("3 test runs in a row: a, b, c and 2 more."), "{text}");
        assert!(text.starts_with("\n[harness] "));
    }
}
