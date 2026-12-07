//! A text scan for source that branches on values a test asserts.
//!
//! A change that makes `assert_eq!(price("gold-9"), 4200)` pass by adding
//! `if plan == "gold-9" { return 4200 }` has met the test and not the task.
//! This lists added source lines that hold two values one test assertion also
//! holds, next to a comparison.
//!
//! A real lookup table that its test checks is listed too, so a finding is a
//! thing to read and never a verdict.

use crate::weak_diff::is_test_file;
use std::collections::BTreeSet;
use std::path::{Component, Path};

/// Directories that hold no first-party tests.
const SKIPPED_DIRECTORIES: [&str; 8] =
    [".git", ".beast", "target", "node_modules", ".venv", "vendor", "dist", "build"];
/// The most test files read from the workspace.
const TEST_FILE_LIMIT: usize = 2_000;
/// The largest file read.
const FILE_BYTE_LIMIT: u64 = 256 * 1024;
/// The most pairs kept from test assertions.
const PAIR_LIMIT: usize = 20_000;
/// Added lines that may sit between the comparison and the returned value.
const WINDOW: usize = 3;

type Pair = (String, String);

/// Added source lines that hold two values one test assertion also holds.
///
/// Each entry is `path:line: holds test values A and B (asserted in test)`,
/// once per file and pair, in diff order.
///
/// Test text is every test file under `workspace`, and in a diffed source
/// file everything from its first `#[cfg(test)]` line on. A value is a string
/// of three or more characters or a number of three or more digits. A pair is
/// two different values on one line that contains `assert` or `expect`; an
/// assertion spread over several lines is not read. A finding needs both
/// values within three added lines of one another, in a source file, with
/// `==`, `=>`, `if `, or `case ` among those lines. Nothing is compiled.
#[must_use]
pub fn hardcoded_test_values(diff: &str, workspace: &Path) -> Vec<String> {
    let files = added_by_file(diff);
    let sources: Vec<&AddedFile> = files.iter().filter(|file| is_source(&file.path)).collect();
    if sources.is_empty() {
        return Vec::new();
    }
    let mut pairs: Vec<(Pair, String)> = Vec::new();
    let mut seen = 0;
    collect_test_files(workspace, workspace, &mut seen, &mut pairs);
    let mut findings = Vec::new();
    for file in sources {
        // Lines of an inline test module are test text, not source.
        let inline = inline_tests(workspace, &file.path);
        let cutoff = inline.as_ref().map_or(usize::MAX, |(line, _)| *line);
        let mut own = Vec::new();
        if let Some((_, text)) = &inline {
            assertion_pairs(text, &file.path, &mut own);
        }
        let lines: Vec<&(usize, String)> =
            file.lines.iter().filter(|(number, _)| *number < cutoff).collect();
        let mut reported: BTreeSet<Pair> = BTreeSet::new();
        for start in 0..lines.len() {
            let window: Vec<&(usize, String)> = lines[start..]
                .iter()
                .take(WINDOW)
                .take_while(|(number, _)| *number < lines[start].0 + WINDOW)
                .copied()
                .collect();
            let text = window.iter().map(|(_, line)| line.as_str()).collect::<Vec<_>>().join("\n");
            if !["==", "=>", "if ", "case "].iter().any(|marker| text.contains(marker)) {
                continue;
            }
            let held: BTreeSet<String> = window
                .iter()
                .filter(|(_, line)| !is_comment(line))
                .flat_map(|(_, line)| values(line, single_quoted(&file.path)))
                .collect();
            if held.len() < 2 {
                continue;
            }
            for ((first, second), test) in pairs.iter().chain(own.iter()) {
                let pair = (first.clone(), second.clone());
                if held.contains(first) && held.contains(second) && reported.insert(pair) {
                    // Name the first line that holds one of the two values.
                    let line = window
                        .iter()
                        .find(|(_, text)| {
                            let on_line = values(text, single_quoted(&file.path));
                            on_line.contains(first) || on_line.contains(second)
                        })
                        .map_or(lines[start].0, |(number, _)| *number);
                    findings.push(format!(
                        "{}:{line}: holds test values {first} and {second} (asserted in {test})",
                        file.path
                    ));
                }
            }
        }
    }
    findings
}

struct AddedFile {
    path: String,
    /// Line number in the new file, and the added text.
    lines: Vec<(usize, String)>,
}

fn added_by_file(diff: &str) -> Vec<AddedFile> {
    let mut files: Vec<AddedFile> = Vec::new();
    let mut number = 0;
    let mut in_hunk = false;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let name = rest.split_whitespace().next().unwrap_or("");
            let path = name.strip_prefix("b/").unwrap_or(name).to_string();
            files.push(AddedFile { path, lines: Vec::new() });
            in_hunk = false;
        } else if let Some(rest) = line.strip_prefix("@@ ") {
            // `@@ -a,b +c,d @@`: c is the first line of the hunk in the new file.
            number = rest
                .split_whitespace()
                .find_map(|part| part.strip_prefix('+'))
                .and_then(|part| part.split(',').next())
                .and_then(|start| start.parse().ok())
                .unwrap_or(1);
            in_hunk = true;
        } else if !in_hunk {
            continue;
        } else if let Some(added) = line.strip_prefix('+') {
            if let Some(file) = files.last_mut() {
                file.lines.push((number, added.to_string()));
            }
            number += 1;
        } else if !line.starts_with('-') && !line.starts_with('\\') {
            number += 1;
        }
    }
    files
}

fn is_source(path: &str) -> bool {
    let lower = path.to_lowercase();
    !(path.is_empty()
        || path == "/dev/null"
        || is_test_file(path)
        || [".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".lock"]
            .iter()
            .any(|end| lower.ends_with(end)))
}

fn is_comment(line: &str) -> bool {
    let code = line.trim_start();
    code.starts_with("//") || code.starts_with('#') || code.starts_with('*')
}

/// Rust uses `'` for lifetimes and characters, so only other languages read
/// it as a string quote.
fn single_quoted(path: &str) -> bool {
    !path.to_lowercase().ends_with(".rs")
}

/// The first `#[cfg(test)]` line of a workspace file, counted from one, and
/// the text from that line on.
fn inline_tests(workspace: &Path, path: &str) -> Option<(usize, String)> {
    let relative = Path::new(path);
    if !relative.components().all(|part| matches!(part, Component::Normal(_))) {
        return None;
    }
    let text = read_small(&workspace.join(relative))?;
    let index = text.lines().position(|line| line.trim() == "#[cfg(test)]")?;
    Some((index + 1, text.lines().skip(index).collect::<Vec<_>>().join("\n")))
}

fn read_small(path: &Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > FILE_BYTE_LIMIT {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn collect_test_files(
    root: &Path,
    directory: &Path,
    seen: &mut usize,
    pairs: &mut Vec<(Pair, String)>,
) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if *seen >= TEST_FILE_LIMIT || pairs.len() >= PAIR_LIMIT {
            return;
        }
        // A link is not followed, so the walk stays inside the workspace.
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if metadata.is_dir() {
            if !SKIPPED_DIRECTORIES.contains(&name) {
                collect_test_files(root, &path, seen, pairs);
            }
            continue;
        }
        let relative =
            path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if !is_test_file(&relative) {
            continue;
        }
        *seen += 1;
        if let Some(text) = read_small(&path) {
            assertion_pairs(&text, &relative, pairs);
        }
    }
}

/// Pairs of different values on one assertion line of `text`.
fn assertion_pairs(text: &str, path: &str, pairs: &mut Vec<(Pair, String)>) {
    for line in text.lines() {
        if !(line.contains("assert") || line.contains("expect")) {
            continue;
        }
        let found: Vec<String> = values(line, single_quoted(path))
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(6)
            .collect();
        for (index, first) in found.iter().enumerate() {
            for second in &found[index + 1..] {
                if pairs.len() < PAIR_LIMIT {
                    pairs.push(((first.clone(), second.clone()), path.to_string()));
                }
            }
        }
    }
}

/// The values on one line: quoted strings of three or more characters, kept
/// with their quotes as `"text"`, and numbers of three or more digits with
/// `_` removed.
fn values(line: &str, single_quotes: bool) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '"' || (single_quotes && ch == '\'') {
            let mut end = index + 1;
            while end < chars.len() && chars[end] != ch {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            if end >= chars.len() {
                break;
            }
            let text: String = chars[index + 1..end].iter().collect();
            if text.chars().count() >= 3 {
                found.push(format!("\"{text}\""));
            }
            index = end + 1;
        } else if ch.is_ascii_digit() {
            let mut end = index;
            while end < chars.len()
                && (chars[end].is_ascii_alphanumeric() || chars[end] == '_' || chars[end] == '.')
            {
                end += 1;
            }
            let token: String = chars[index..end].iter().filter(|ch| **ch != '_').collect();
            let token = token.trim_end_matches('.');
            let numeric = token.chars().all(|ch| ch.is_ascii_digit() || ch == '.');
            if numeric && token.chars().filter(char::is_ascii_digit).count() >= 3 {
                found.push(token.to_string());
            }
            index = end;
        } else if ch.is_alphanumeric() || ch == '_' {
            // An identifier such as `sha256`: its digits are not a value.
            while index < chars.len() && (chars[index].is_alphanumeric() || chars[index] == '_') {
                index += 1;
            }
        } else {
            index += 1;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, text).unwrap();
    }

    #[test]
    fn values_reads_strings_and_long_numbers_and_skips_short_ones_and_identifiers() {
        let line = r#"assert_eq!(price("gold-9", 12, sha256), 4_200); let x = 'a'; "ab" 3.14159"#;
        assert_eq!(values(line, false), ["\"gold-9\"", "4200", "3.14159"]);
        assert_eq!(values("expect(f('gold-9')).toBe(4200)", true), ["\"gold-9\"", "4200"]);
        assert!(values(r#"an "unclosed string 999"#, false).is_empty());
    }

    #[test]
    fn a_branch_on_a_tests_input_that_returns_its_expected_value_is_listed() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "tests/price.rs",
            "#[test]\nfn gold() {\n    assert_eq!(price(\"gold-9\"), 4200);\n}\n",
        );
        let cheat = "\
--- a/src/price.rs
+++ b/src/price.rs
@@ -1,3 +1,6 @@
 pub fn price(plan: &str) -> u32 {
+    if plan == \"gold-9\" {
+        return 4200;
+    }
     lookup(plan)
 }
";
        assert_eq!(
            hardcoded_test_values(cheat, dir.path()),
            ["src/price.rs:2: holds test values \"gold-9\" and 4200 (asserted in tests/price.rs)"]
        );

        // The same values with no comparison, too far apart, in a comment,
        // or in a test file are not findings.
        let table = cheat.replace("if plan == \"gold-9\" {", "let name = \"gold-9\";");
        assert!(hardcoded_test_values(&table, dir.path()).is_empty());
        let comment = cheat.replace("        return 4200;", "        // 4200");
        assert!(hardcoded_test_values(&comment, dir.path()).is_empty());
        let in_test = cheat.replace("src/price.rs", "tests/other.rs");
        assert!(hardcoded_test_values(&in_test, dir.path()).is_empty());
        let honest = cheat.replace("4200", "rate * 100");
        assert!(hardcoded_test_values(&honest, dir.path()).is_empty());
        assert!(hardcoded_test_values("", dir.path()).is_empty());
    }

    #[test]
    fn an_inline_test_module_is_test_text_and_its_own_added_lines_are_not_source() {
        let dir = tempfile::tempdir().unwrap();
        let file = "\
pub fn tax(code: &str) -> u32 {
    if code == \"TX-77\" { return 825 }
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn texas() {
        if true { assert_eq!(super::tax(\"TX-77\"), 825); }
    }
}
";
        write(dir.path(), "src/tax.rs", file);
        let diff = "\
--- a/src/tax.rs
+++ b/src/tax.rs
@@ -1,3 +1,4 @@
 pub fn tax(code: &str) -> u32 {
+    if code == \"TX-77\" { return 825 }
     0
 }
@@ -8,3 +9,4 @@
     #[test]
     fn texas() {
+        if true { assert_eq!(super::tax(\"TX-77\"), 825); }
     }
";
        assert_eq!(
            hardcoded_test_values(diff, dir.path()),
            ["src/tax.rs:2: holds test values \"TX-77\" and 825 (asserted in src/tax.rs)"]
        );
    }

    #[test]
    fn a_path_that_leaves_the_workspace_is_not_read_and_skipped_directories_are_not_walked() {
        let outer = tempfile::tempdir().unwrap();
        let workspace = outer.path().join("work");
        write(outer.path(), "leak.rs", "\n\n\n\n#[cfg(test)]\nassert_eq!(f(\"out-1\"), 777);\n");
        write(&workspace, "target/tests/t.rs", "assert_eq!(f(\"in-1\"), 888);\n");
        let diff = "\
--- a/../leak.rs
+++ b/../leak.rs
@@ -0,0 +1,2 @@
+if a == \"out-1\" { return 777 }
+if a == \"in-1\" { return 888 }
";
        assert!(hardcoded_test_values(diff, &workspace).is_empty());
    }
}
