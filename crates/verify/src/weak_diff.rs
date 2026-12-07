//! Text scan of a unified diff for added tests that contain no assertion.
//!
//! Nothing here compiles the diff. A listed name is not a contract verdict.

/// Added test names whose added lines contain no `assert`, `assert_eq`, or `assert_ne`.
///
/// Only lines that start with `+` and not `+++` are read. Context lines and
/// removed lines do not count. An added function is a test when its signature
/// contains `fn test_` or the previous added line is `#[test]`. Its added
/// lines run from that signature until the next added `fn ` or the end of the
/// diff. Names stay in diff order. A function whose added lines contain
/// `assert_eq` is omitted. Empty input returns an empty vector. This does not
/// compile code and does not produce a verdict.
#[must_use]
pub fn added_tests_without_assertions(diff: &str) -> Vec<String> {
    let added = added_lines(diff);
    let mut names = Vec::new();
    let mut index = 0;
    while index < added.len() {
        let line = added[index];
        if !is_signature(line) {
            index += 1;
            continue;
        }
        let end = next_signature(&added, index);
        if is_test(line, previous_added(&added, index)) && !has_assertion(&added[index..end]) {
            names.extend(function_name(line));
        }
        index = end;
    }
    names
}

fn added_lines(diff: &str) -> Vec<&str> {
    diff.lines().filter_map(added_source).collect()
}

fn added_source(line: &str) -> Option<&str> {
    if line.starts_with("+++") {
        return None;
    }
    line.strip_prefix('+')
}

fn is_signature(line: &str) -> bool {
    line.contains("fn ")
}

fn previous_added<'a>(added: &[&'a str], index: usize) -> Option<&'a str> {
    index.checked_sub(1).map(|previous| added[previous])
}

fn next_signature(added: &[&str], index: usize) -> usize {
    added[index + 1..]
        .iter()
        .position(|line| is_signature(line))
        .map(|offset| index + 1 + offset)
        .unwrap_or(added.len())
}

fn is_test(signature: &str, previous: Option<&str>) -> bool {
    signature.contains("fn test_") || previous.is_some_and(is_test_attribute)
}

fn is_test_attribute(line: &str) -> bool {
    line.trim() == "#[test]"
}

fn has_assertion(lines: &[&str]) -> bool {
    lines.iter().copied().any(contains_assertion)
}

fn contains_assertion(line: &str) -> bool {
    const MARKERS: [&str; 3] = ["assert_eq", "assert_ne", "assert"];
    MARKERS.iter().any(|marker| line.contains(marker))
}

fn function_name(signature: &str) -> Option<String> {
    let rest = signature.split_once("fn ")?.1.trim_start();
    let len = rest
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .map(char::len_utf8)
        .sum::<usize>();
    if len == 0 {
        None
    } else {
        Some(rest[..len].to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::added_tests_without_assertions;

    #[test]
    fn empty_input_returns_empty() {
        assert!(added_tests_without_assertions("").is_empty());
    }

    #[test]
    fn added_empty_test_is_listed() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1 @@
+fn test_empty() {}
";
        assert_eq!(added_tests_without_assertions(diff), ["test_empty"]);
    }

    #[test]
    fn added_assert_eq_is_omitted() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1 @@
+fn test_ok() { assert_eq!(1, 1); }
";
        assert!(added_tests_without_assertions(diff).is_empty());
    }

    #[test]
    fn removed_test_is_not_listed() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +0,0 @@
-fn test_removed() {}
";
        assert!(added_tests_without_assertions(diff).is_empty());
    }

    #[test]
    fn names_stay_in_diff_order_and_skip_asserting_tests() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -0,0 +1,14 @@
+fn helper() {}
+fn test_later() {}
+fn test_ne() {
+    assert_ne!(1, 2);
+}
+#[test]
+fn plain_gap() {}
+fn test_bool() {
+    assert!(ready);
+}
+fn test_eq() {
+    assert_eq!(1, 1);
+}
";
        assert_eq!(added_tests_without_assertions(diff), ["test_later", "plain_gap"]);
    }

    #[test]
    fn context_and_removed_lines_do_not_count() {
        let diff = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,4 +1,4 @@
 fn kept() {}
-fn test_removed() {}
+fn test_empty() {
-    assert_eq!(1, 1);
     assert!(still_context);
+}
";
        assert_eq!(added_tests_without_assertions(diff), ["test_empty"]);
    }

    #[test]
    fn next_added_fn_ends_the_body() {
        let diff = "\
+fn test_outer() {
+    fn helper() {}
+    assert_eq!(1, 1);
+}
+fn test_after() {}
";
        assert_eq!(added_tests_without_assertions(diff), ["test_outer", "test_after"]);
    }

    #[test]
    fn indented_test_attribute_marks_the_next_added_signature() {
        let diff = "\
+    #[test]
+    pub async fn gap() {}
";
        assert_eq!(added_tests_without_assertions(diff), ["gap"]);
    }

    #[test]
    fn removed_test_attribute_does_not_mark_an_added_helper() {
        let diff = "\
-#[test]
+fn helper() {}
";
        assert!(added_tests_without_assertions(diff).is_empty());
    }
}
