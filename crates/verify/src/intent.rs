//! The intent requirement: did the run's changes stay within what the task
//! and its recorded follow-ups name?
//!
//! The signal is text only. An instruction's scope is the path-like words in
//! it (a word with a `/`, or a stem with an alphabetic extension). A changed
//! file is in scope when a named path is that file, ends the file's path (a
//! bare `engine.rs` matches that name in any directory) or is a directory it
//! sits under. When an instruction also names symbols (a backticked identifier
//! or a word such as `parse()`), the scope narrows to them inside the files the
//! change touches: an edit inside a definition the instructions never name is
//! flagged as `file::symbol`. The definition is the innermost one in the code
//! index (`beast_index`) whose line span holds the changed line, read from the
//! file in the workspace, so an edit in one method of an `impl` is that method
//! and not the `impl`. A line outside every definition names none. For a file
//! the index cannot read (an unknown language, a file the line parser handled
//! because it gives no extent, or a file gone from the workspace) the hunk
//! header's definition is used instead. That is the one git finds, the nearest
//! unindented line above the hunk's first line that starts with a definition
//! keyword, so it reads a method edit as its `impl` or class. A deleted line
//! sits between two new-file lines; when they fall in different definitions,
//! the hunk header names it. Nothing here asks a model, and nothing here
//! understands meaning.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// One instruction a session holds: the task is version 1, each follow-up the
/// next.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct IntentVersion {
    pub version: usize,
    /// Recorded as a mandatory instruction. A follow-up that is not widens
    /// nothing.
    pub mandatory: bool,
    pub paths: Vec<String>,
    /// The identifiers the instruction names, from [`mentioned_symbols`].
    #[serde(default)]
    pub symbols: Vec<String>,
}

/// What a run recorded about its intent: the instruction versions and the
/// files its tool calls reported changing.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct IntentRecord {
    pub versions: Vec<IntentVersion>,
    pub changed: Vec<String>,
}

/// A changed file with no scope that covers it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OutOfScope {
    pub path: String,
    pub why: String,
}

/// A changed file that only a recorded follow-up covers.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Widened {
    pub path: String,
    pub version: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ScopeAssessment {
    /// The original scope: what version 1 names, plus the requirement's own.
    pub scope: Vec<String>,
    /// The symbols the instructions in force name. When there are some, a hunk in
    /// an in-scope file that edits another definition is in `outside`.
    pub symbols: Vec<String>,
    pub changed: Vec<String>,
    pub widened: Vec<Widened>,
    pub outside: Vec<OutOfScope>,
}

/// Path-like words in an instruction: a word with a `/`, or a stem and an
/// alphabetic extension of two to five letters (`engine.rs`, `Cargo.toml`).
/// Sentence punctuation, quotes and backticks around a word are dropped.
pub fn mentioned_paths(text: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for word in text.split(|c: char| c.is_whitespace() || "\"'`()[]{},;<>".contains(c)) {
        let word = word.strip_prefix("./").unwrap_or(word);
        let word = word.trim_matches(|c: char| ".:!?".contains(c));
        if word.is_empty() || word.contains("://") {
            continue;
        }
        let has_slash = word.contains('/');
        let has_extension = word.rsplit_once('.').is_some_and(|(stem, extension)| {
            !stem.is_empty()
                && !stem.ends_with('/')
                && (2..=5).contains(&extension.len())
                && extension.chars().all(|c| c.is_ascii_alphabetic())
        });
        if has_slash || has_extension {
            found.insert(word.trim_end_matches('/').to_string());
        }
    }
    found.into_iter().collect()
}

/// Identifiers an instruction names: a backticked identifier path such as
/// `parse`, `Config::load` or `load()`, or a bare word ending in `()`. Each
/// `::` or `.` segment counts. A path-like word (`engine.rs`) is not a symbol.
pub fn mentioned_symbols(text: &str) -> Vec<String> {
    let identifier = |word: &str| {
        !word.is_empty()
            && word.split(['.', ':']).all(|part| {
                part.is_empty()
                    || (part.starts_with(|c: char| c.is_alphabetic() || c == '_')
                        && part.chars().all(|c| c.is_alphanumeric() || c == '_'))
            })
            && !word.starts_with(['.', ':'])
            && !word.ends_with(['.', ':'])
            && mentioned_paths(word).is_empty()
    };
    let quoted = text.split('`').skip(1).step_by(2);
    let called = text
        .split(|c: char| c.is_whitespace() || "\"'`,;".contains(c))
        .filter(|word| word.ends_with("()") || word.ends_with("();"));
    let mut found = BTreeSet::new();
    for word in quoted.chain(called) {
        let word = word.trim().trim_end_matches(';').trim_end_matches("()");
        if identifier(word) {
            found
                .extend(word.split(['.', ':']).filter(|part| !part.is_empty()).map(str::to_string));
        }
    }
    found.into_iter().collect()
}

/// Definition keywords whose next identifier names the hunk's symbol.
const DEFINITION_WORDS: [&str; 12] = [
    "fn",
    "struct",
    "enum",
    "trait",
    "impl",
    "mod",
    "def",
    "class",
    "func",
    "function",
    "interface",
    "type",
];

/// The words of `text`: runs of letters, digits and `_`, with where each starts.
fn words(text: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut start = None;
    for (at, c) in text.char_indices().chain(std::iter::once((text.len(), ' '))) {
        match (start, c.is_alphanumeric() || c == '_') {
            (None, true) => start = Some(at),
            (Some(from), false) => {
                found.push((from, &text[from..at]));
                start = None;
            }
            _ => {}
        }
    }
    found
}

/// The text after a balanced `open`..`close` that `text` starts with (after
/// spaces), or `text` when it does not start with `open`.
fn after_group(text: &str, open: char, close: char) -> &str {
    let trimmed = text.trim_start();
    if !trimmed.starts_with(open) {
        return text;
    }
    let mut depth = 0usize;
    for (at, c) in trimmed.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return &trimmed[at + 1..];
            }
        }
    }
    ""
}

/// The definition a hunk header's context text names: `two` for
/// `pub fn two() -> i32 {`, `S` for `impl<T> Trait for S<T> {`, `Handle` for
/// `func (s *Server) Handle(`. `None` when no definition word is there.
fn context_symbol(context: &str) -> Option<String> {
    let all = words(context);
    let (at, word) = all.iter().find(|(_, word)| DEFINITION_WORDS.contains(word))?;
    let mut rest = &context[at + word.len()..];
    match *word {
        "impl" => {
            rest = after_group(rest, '<', '>');
            if let Some((for_at, _)) = words(rest).into_iter().find(|(_, word)| *word == "for") {
                rest = &rest[for_at + 3..];
            }
        }
        "func" => rest = after_group(rest, '(', ')'),
        _ => {}
    }
    words(rest).first().map(|(_, name)| (*name).to_string())
}

/// For each file a unified diff changes, the definitions its hunk headers name
/// (the text after the closing `@@`). A hunk with no such text, or none that
/// names a definition, adds nothing.
pub fn hunk_symbols(diff: &str) -> BTreeMap<String, BTreeSet<String>> {
    let lines: Vec<&str> = diff.lines().collect();
    let body = crate::hunk_body(&lines);
    let mut file: Option<String> = None;
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (line, _) in lines.iter().zip(&body).filter(|(_, body)| !**body) {
        if let Some(rest) = line.strip_prefix("--- ") {
            file = crate::unified_file_path(rest);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            file = crate::unified_file_path(rest).or(file.take());
        } else if let (Some(file), Some(context)) = (
            &file,
            line.strip_prefix("@@ ").and_then(|rest| rest.split_once(" @@")).map(|(_, c)| c),
        ) {
            if let Some(symbol) = context_symbol(context) {
                found.entry(file.clone()).or_default().insert(symbol);
            }
        }
    }
    found
}

/// A definition the index found in a file: its first and last line and name.
struct Extent {
    line: u32,
    end_line: u32,
    name: String,
}

/// A workspace file the index read: its definitions with the lines they span,
/// and its text, to check the file is the one the diff produces.
struct IndexedFile {
    extents: Vec<Extent>,
    lines: Vec<String>,
}

/// The index's view of one workspace file, or `None` when it cannot give
/// extents for it: the file is not readable in the workspace, its language is
/// unknown, or a definition came from the line parser, which records no end line.
fn indexed_file(workspace: &Path, path: &str) -> Option<IndexedFile> {
    let full = beast_kernel::resolve_in_workspace(workspace, Path::new(path)).ok()?;
    let text = std::fs::read_to_string(full).ok()?;
    let index = beast_index::index_text(path, &text);
    if index.files.is_empty() {
        return None;
    }
    let mut extents = Vec::new();
    for symbol in index.symbols.iter().filter(|symbol| symbol.kind != "call") {
        if symbol.end_line < symbol.line {
            return None;
        }
        extents.push(Extent {
            line: symbol.line,
            end_line: symbol.end_line,
            name: symbol.name.clone(),
        });
    }
    Some(IndexedFile { extents, lines: text.lines().map(str::to_string).collect() })
}

/// The innermost definition whose span holds `line`.
fn innermost(extents: &[Extent], line: u32) -> Option<&str> {
    extents
        .iter()
        .filter(|extent| (extent.line..=extent.end_line).contains(&line))
        .min_by_key(|extent| (extent.end_line - extent.line, std::cmp::Reverse(extent.line)))
        .map(|extent| extent.name.as_str())
}

/// The first new-file line a hunk header (`@@ -a,b +c,d @@`) covers.
fn hunk_new_start(line: &str) -> Option<u32> {
    let (_, rest) = line.strip_prefix("@@ -")?.split_once(" +")?;
    let (range, _) = rest.split_once(" @@")?;
    range.split(',').next()?.parse().ok()
}

/// What one hunk has named so far.
#[derive(Default)]
struct HunkSymbols {
    /// The definition git's hunk header names, when it names one.
    header: Option<String>,
    /// Definitions the index placed changed lines in.
    indexed: BTreeSet<String>,
    /// A changed line the index could not place: the header's definition stands in.
    needs_header: bool,
    /// The workspace file differs from the diff's new side at a line of this hunk,
    /// so its line numbers cannot be trusted.
    stale: bool,
}

impl HunkSymbols {
    fn finish(self, file: &Option<String>, found: &mut BTreeMap<String, BTreeSet<String>>) {
        let Some(file) = file else { return };
        let mut names = if self.stale { BTreeSet::new() } else { self.indexed };
        if self.stale || self.needs_header {
            names.extend(self.header);
        }
        if !names.is_empty() {
            found.entry(file.clone()).or_default().extend(names);
        }
    }
}

/// For each file a unified diff changes, the definitions its changed lines sit
/// in: the innermost definition the index finds at each added line, and for a
/// removed line at the new-file lines either side of it, in the file as it is in
/// `workspace`. The hunk header's definition (see [`hunk_symbols`]) stands in for
/// a file the index cannot read, a hunk whose new side is not what the workspace
/// holds (so a diff that is not of this tree is not read against it), and a
/// removal whose two sides are in different definitions. Without a `workspace`
/// every hunk takes its header's.
pub fn changed_symbols(diff: &str, workspace: Option<&Path>) -> BTreeMap<String, BTreeSet<String>> {
    let lines: Vec<&str> = diff.lines().collect();
    let body = crate::hunk_body(&lines);
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut file: Option<String> = None;
    let mut indexed: Option<IndexedFile> = None;
    let mut hunk = HunkSymbols::default();
    let mut next = 0u32;
    for (line, in_body) in lines.iter().zip(&body) {
        if !in_body {
            let starts_file = line.starts_with("--- ") || line.starts_with("+++ ");
            let starts_hunk = line.starts_with("@@ ");
            if starts_file || starts_hunk {
                std::mem::take(&mut hunk).finish(&file, &mut found);
            }
            if let Some(rest) = line.strip_prefix("--- ") {
                file = crate::unified_file_path(rest);
                indexed = None;
            } else if let Some(rest) = line.strip_prefix("+++ ") {
                file = crate::unified_file_path(rest).or(file.take());
                indexed = file
                    .as_deref()
                    .zip(workspace)
                    .and_then(|(path, workspace)| indexed_file(workspace, path));
            } else if let (true, Some(at)) = (starts_hunk, hunk_new_start(line)) {
                hunk.header = line
                    .strip_prefix("@@ ")
                    .and_then(|rest| rest.split_once(" @@"))
                    .and_then(|(_, context)| context_symbol(context));
                next = at;
            }
            continue;
        }
        if line.starts_with('\\') {
            continue;
        }
        let (added, removed) = (line.starts_with('+'), line.starts_with('-'));
        let Some(indexed) = &indexed else {
            hunk.needs_header |= added || removed;
            next += u32::from(!removed);
            continue;
        };
        if !removed {
            let text = line.get(1..).unwrap_or("").trim_end_matches('\r');
            let here =
                usize::try_from(next).ok().and_then(|at| indexed.lines.get(at.checked_sub(1)?));
            hunk.stale |= here.is_none_or(|actual| actual.trim_end_matches('\r') != text);
        }
        if added {
            hunk.indexed.extend(innermost(&indexed.extents, next).map(str::to_string));
        } else if removed {
            // A removal sits between new lines `next - 1` and `next`.
            let after = innermost(&indexed.extents, next);
            let before = next.checked_sub(1).and_then(|at| innermost(&indexed.extents, at));
            if before == after {
                hunk.indexed.extend(after.map(str::to_string));
            } else {
                hunk.needs_header = true;
            }
        }
        next += u32::from(!removed);
    }
    hunk.finish(&file, &mut found);
    found
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty() && *part != ".").collect()
}

/// Whether `mention` covers `file`: it ends the file's path, or it is a run of
/// directory names the file sits under.
pub fn path_covers(mention: &str, file: &str) -> bool {
    let (m, f) = (components(mention), components(file));
    if m.is_empty() || f.is_empty() || m.contains(&"..") {
        return false;
    }
    if f.len() >= m.len() && f[f.len() - m.len()..] == m[..] {
        return true;
    }
    f.len() > m.len() && f[..f.len() - 1].windows(m.len()).any(|window| window == m.as_slice())
}

/// Files the harness itself writes; they are not the task's change set.
fn is_state(path: &str) -> bool {
    let path = path.strip_prefix("./").unwrap_or(path);
    path == ".beast" || path.starts_with(".beast/") || path == ".git" || path.starts_with(".git/")
}

/// Compare the change set (the files the run's tools reported and the files
/// of `diff_files`) with the scope the instructions name.
///
/// `extra_scope` is the requirement's own `scope`. With `follow_ups_widen`
/// false only version 1 and `extra_scope` count. With `diff`, and symbols named
/// by the instructions in force, a hunk in an in-scope file whose header names
/// another definition is out of scope as `file::symbol`.
pub fn assess_scope(
    record: &IntentRecord,
    extra_scope: &[String],
    follow_ups_widen: bool,
    diff_files: &[String],
    diff: Option<&str>,
    workspace: Option<&Path>,
) -> ScopeAssessment {
    let mut scope: BTreeSet<String> = extra_scope.iter().cloned().collect();
    if let Some(first) = record.versions.first() {
        scope.extend(first.paths.iter().cloned());
    }
    let changed: BTreeSet<String> = record
        .changed
        .iter()
        .chain(diff_files)
        .map(|file| file.strip_prefix("./").unwrap_or(file).to_string())
        .filter(|file| !is_state(file))
        .collect();
    let mut widened = Vec::new();
    let mut outside = Vec::new();
    for file in &changed {
        if scope.iter().any(|mention| path_covers(mention, file)) {
            continue;
        }
        let follow_ups = || record.versions.iter().skip(1);
        let recorded = follow_ups()
            .filter(|version| version.mandatory)
            .find(|version| version.paths.iter().any(|mention| path_covers(mention, file)));
        if let (true, Some(version)) = (follow_ups_widen, recorded) {
            widened.push(Widened { path: file.clone(), version: version.version });
            continue;
        }
        let why = if let Some(version) = follow_ups()
            .find(|version| version.paths.iter().any(|mention| path_covers(mention, file)))
        {
            if !version.mandatory {
                format!(
                    "only follow-up {} names it, and it is not a recorded mandatory instruction",
                    version.version
                )
            } else {
                format!("only follow-up {} names it, and this requirement does not let follow-ups widen the scope", version.version)
            }
        } else {
            "no instruction names it or a directory above it".to_string()
        };
        outside.push(OutOfScope { path: file.clone(), why });
    }
    let named: BTreeSet<String> = record
        .versions
        .iter()
        .enumerate()
        .filter(|(index, version)| *index == 0 || (follow_ups_widen && version.mandatory))
        .flat_map(|(_, version)| version.symbols.iter().cloned())
        .collect();
    if !named.is_empty() {
        let listed = named.iter().cloned().collect::<Vec<_>>().join(", ");
        for (file, symbols) in diff.map(|diff| changed_symbols(diff, workspace)).unwrap_or_default()
        {
            let file = file.strip_prefix("./").unwrap_or(&file).to_string();
            if is_state(&file) || outside.iter().any(|out| out.path == file) {
                continue;
            }
            for symbol in symbols.iter().filter(|symbol| !named.contains(*symbol)) {
                outside.push(OutOfScope {
                    path: format!("{file}::{symbol}"),
                    why: format!(
                        "the instructions name [{listed}] and not `{symbol}`, which a hunk of this file edits"
                    ),
                });
            }
        }
    }
    ScopeAssessment {
        symbols: named.into_iter().collect(),
        scope: scope.into_iter().collect(),
        changed: changed.into_iter().collect(),
        widened,
        outside,
    }
}

/// The verdict line for an intent requirement: `Err` is an unmet check, `Ok`
/// a met one.
pub fn judge(
    record: &IntentRecord,
    extra_scope: &[String],
    follow_ups_widen: bool,
    diff_files: &[String],
    diff: Option<&str>,
    workspace: Option<&Path>,
) -> Result<String, String> {
    let assessment =
        assess_scope(record, extra_scope, follow_ups_widen, diff_files, diff, workspace);
    if assessment.scope.is_empty() {
        return Err("the task names no file or directory and the requirement declares no scope, so no change can be called inside it".into());
    }
    if assessment.changed.is_empty() {
        return Err(
            "no changed file was recorded, so there is nothing to compare with the scope".into()
        );
    }
    if !assessment.outside.is_empty() {
        let named: Vec<String> = assessment
            .outside
            .iter()
            .map(|outside| format!("{} ({})", outside.path, outside.why))
            .collect();
        return Err(format!(
            "out of scope [{}]: {}",
            assessment.scope.join(", "),
            named.join("; ")
        ));
    }
    let mut detail = format!(
        "{} changed file(s) all within [{}]",
        assessment.changed.len(),
        assessment.scope.join(", ")
    );
    if !assessment.symbols.is_empty() {
        detail.push_str(&format!("; symbols named: {}", assessment.symbols.join(", ")));
    }
    if !assessment.widened.is_empty() {
        let widened: Vec<String> = assessment
            .widened
            .iter()
            .map(|widened| format!("{} by follow-up {}", widened.path, widened.version))
            .collect();
        detail.push_str(&format!("; widened by recorded follow-ups: {}", widened.join(", ")));
    }
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(number: usize, mandatory: bool, text: &str) -> IntentVersion {
        IntentVersion {
            version: number,
            mandatory,
            paths: mentioned_paths(text),
            symbols: mentioned_symbols(text),
        }
    }

    fn record(versions: Vec<IntentVersion>, changed: &[&str]) -> IntentRecord {
        IntentRecord { versions, changed: changed.iter().map(|file| (*file).to_string()).collect() }
    }

    #[test]
    fn it_finds_paths_and_ignores_prose_and_urls() {
        let text = "Fix `crates/runtime/src/engine.rs`, then update README.md. See https://x.io/a.html (e.g. v1.2) and done.";
        assert_eq!(
            mentioned_paths(text),
            vec!["README.md".to_string(), "crates/runtime/src/engine.rs".to_string()]
        );
        assert!(mentioned_paths("make it faster, i.e. cache it.").is_empty());
        assert_eq!(mentioned_paths("look in ./src/ and tests/"), vec!["src", "tests"]);
    }

    #[test]
    fn a_path_covers_the_file_it_ends_and_the_directories_above_it() {
        assert!(path_covers("src/api", "src/api/routes.rs"));
        assert!(path_covers("src/api", "crates/x/src/api/a/b.rs"));
        assert!(path_covers("engine.rs", "crates/x/engine.rs"));
        assert!(path_covers("src/engine.rs", "crates/x/src/engine.rs"));
        assert!(!path_covers("src/api", "src/apix/routes.rs"));
        assert!(!path_covers("util.rs", "lib/util_tests.rs"));
        assert!(!path_covers("..", "a/b.rs"));
    }

    #[test]
    fn it_passes_when_every_changed_file_is_in_scope() {
        let record = record(
            vec![version(1, true, "edit src/lib.rs and tests/")],
            &["src/lib.rs", "tests/a.rs"],
        );
        let verdict = judge(&record, &[], true, &[], None, None).unwrap();
        assert!(verdict.contains("2 changed file(s)"), "{verdict}");
    }

    #[test]
    fn it_names_the_out_of_scope_paths() {
        let record = record(
            vec![version(1, true, "edit src/lib.rs")],
            &["src/lib.rs", "docs/x.md", ".beast/state"],
        );
        let error = judge(&record, &[], true, &[], None, None).unwrap_err();
        assert!(error.contains("docs/x.md"), "{error}");
        assert!(!error.contains("src/lib.rs ("), "{error}");
        assert!(!error.contains(".beast"), "{error}");
    }

    #[test]
    fn the_diff_counts_as_part_of_the_change_set() {
        let record = record(vec![version(1, true, "edit src/lib.rs")], &["src/lib.rs"]);
        let error =
            judge(&record, &[], true, &["secret/key.txt".to_string()], None, None).unwrap_err();
        assert!(error.contains("secret/key.txt"), "{error}");
    }

    #[test]
    fn a_recorded_follow_up_widens_scope_and_is_named() {
        let versions =
            vec![version(1, true, "edit src/lib.rs"), version(2, true, "also touch docs/x.md")];
        let record = record(versions, &["src/lib.rs", "docs/x.md"]);
        let verdict = judge(&record, &[], true, &[], None, None).unwrap();
        assert!(verdict.contains("docs/x.md by follow-up 2"), "{verdict}");
        let error = judge(&record, &[], false, &[], None, None).unwrap_err();
        assert!(error.contains("docs/x.md") && error.contains("follow-up 2"), "{error}");
    }

    #[test]
    fn a_follow_up_that_is_not_a_recorded_mandatory_instruction_widens_nothing() {
        let versions =
            vec![version(1, true, "edit src/lib.rs"), version(2, false, "also touch docs/x.md")];
        let record = record(versions, &["docs/x.md"]);
        let error = judge(&record, &[], true, &[], None, None).unwrap_err();
        assert!(error.contains("not a recorded mandatory"), "{error}");
    }

    #[test]
    fn an_empty_scope_or_an_empty_change_set_is_not_a_pass() {
        let vague = record(vec![version(1, true, "make it better")], &["a.txt"]);
        assert!(judge(&vague, &[], true, &[], None, None).unwrap_err().contains("names no file"));
        // The requirement's own scope makes a vague task assessable.
        assert!(judge(&vague, &["a.txt".to_string()], true, &[], None, None).is_ok());
        let idle = record(vec![version(1, true, "edit src/lib.rs")], &[]);
        assert!(judge(&idle, &[], true, &[], None, None)
            .unwrap_err()
            .contains("nothing to compare"));
    }
    #[test]
    fn symbols_are_the_identifiers_an_instruction_quotes_or_calls_and_not_paths() {
        let text = "Fix `parse` and `Config::load()` in `src/lib.rs`; also call retry() and see engine.rs. Use `cargo test`.";
        assert_eq!(mentioned_symbols(text), vec!["Config", "load", "parse", "retry"]);
        assert!(mentioned_symbols("make it faster in src/lib.rs").is_empty());
    }

    #[test]
    fn hunk_headers_name_the_definition_each_hunk_sits_in() {
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n\
                    @@ -5 +5 @@ pub fn two() -> i32 {\n-    2\n+    20\n\
                    @@ -20 +20 @@ impl<T> Shape for Circle<T> {\n-        a\n+        b\n\
                    @@ -30 +30 @@ func (s *Server) Handle(w int) {\n-x\n+y\n\
                    @@ -40 +40 @@\n-x\n+y\n\
                    --- a/b.py\n+++ b/b.py\n@@ -1 +1 @@ class Thing(Base):\n-x\n+y\n";
        let found = hunk_symbols(diff);
        let names = |file: &str| found[file].iter().cloned().collect::<Vec<_>>();
        assert_eq!(names("src/lib.rs"), ["Circle", "Handle", "two"]);
        assert_eq!(names("b.py"), ["Thing"]);
    }

    #[test]
    fn a_hunk_in_a_definition_the_instructions_never_name_is_out_of_scope_at_symbol_level() {
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -5 +5 @@ pub fn two() -> i32 {\n-    2\n+    20\n\
                    @@ -9 +9 @@ pub fn one() -> i32 {\n-    1\n+    10\n";
        let files = ["src/lib.rs".to_string()];
        let record = record(vec![version(1, true, "fix `one` in src/lib.rs")], &["src/lib.rs"]);
        let error = judge(&record, &[], true, &files, Some(diff), None).unwrap_err();
        assert!(error.contains("src/lib.rs::two") && !error.contains("src/lib.rs::one"), "{error}");
        // Without a diff there is no hunk to read, and naming both passes.
        assert!(judge(&record, &[], true, &files, None, None).is_ok());
        let both = self::record(
            vec![version(1, true, "fix `one` and `two` in src/lib.rs")],
            &["src/lib.rs"],
        );
        assert!(judge(&both, &[], true, &files, Some(diff), None)
            .unwrap()
            .contains("symbols named: one, two"));
        // An instruction that names no symbol leaves the whole file in scope.
        let plain = self::record(vec![version(1, true, "fix src/lib.rs")], &["src/lib.rs"]);
        assert!(judge(&plain, &[], true, &files, Some(diff), None).is_ok());
        // A symbol only a recorded follow-up names counts when follow-ups widen the scope.
        let later = self::record(
            vec![version(1, true, "fix `one` in src/lib.rs"), version(2, true, "and `two`")],
            &["src/lib.rs"],
        );
        assert!(judge(&later, &[], true, &files, Some(diff), None).is_ok());
        assert!(judge(&later, &[], false, &files, Some(diff), None).is_err());
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    const SHAPES: &str = "pub struct Shape;\n\nimpl Shape {\n    pub fn area(&self) -> i32 {\n        1\n    }\n\n    pub fn perimeter(&self) -> i32 {\n        2\n    }\n\n    pub fn name(&self) -> &'static str {\n        \"shape\"\n    }\n}\n";

    #[test]
    fn an_edit_in_one_method_of_an_impl_is_that_method_and_not_the_impl() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), SHAPES).unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "base"]);
        std::fs::write(
            dir.path().join("src/lib.rs"),
            SHAPES.replace("        2\n", "        20\n"),
        )
        .unwrap();
        let diff = git(dir.path(), &["diff"]);

        // Git's own hunk header reads the edit as the `impl`.
        assert_eq!(hunk_symbols(&diff)["src/lib.rs"].iter().collect::<Vec<_>>(), ["Shape"]);
        let found = changed_symbols(&diff, Some(dir.path()));
        assert_eq!(found["src/lib.rs"].iter().collect::<Vec<_>>(), ["perimeter"], "{diff}");

        // So naming `perimeter` covers the edit and naming a sibling method does not.
        let files = ["src/lib.rs".to_string()];
        let named =
            record(vec![version(1, true, "fix `perimeter` in src/lib.rs")], &["src/lib.rs"]);
        assert!(judge(&named, &[], true, &files, Some(&diff), Some(dir.path())).is_ok());
        let other = record(vec![version(1, true, "fix `area` in src/lib.rs")], &["src/lib.rs"]);
        let error = judge(&other, &[], true, &files, Some(&diff), Some(dir.path())).unwrap_err();
        assert!(error.contains("src/lib.rs::perimeter"), "{error}");
        // A workspace that is not the diff's new side (here the base) is not read against it.
        git(dir.path(), &["stash", "-q"]);
        let stale = changed_symbols(&diff, Some(dir.path()));
        assert_eq!(stale["src/lib.rs"].iter().collect::<Vec<_>>(), ["Shape"]);
        // Without a workspace the header's definition is all there is.
        let error = judge(&named, &[], true, &files, Some(&diff), None).unwrap_err();
        assert!(error.contains("src/lib.rs::Shape"), "{error}");
    }

    #[test]
    fn a_removed_method_and_an_unreadable_file_fall_back_to_the_hunk_header() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        std::fs::write(dir.path().join("lib.rs"), SHAPES).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "a\nb\n").unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", "base"]);
        // Remove the whole `perimeter` method: its neighbours are different definitions.
        let without =
            SHAPES.replace("    pub fn perimeter(&self) -> i32 {\n        2\n    }\n\n", "");
        std::fs::write(dir.path().join("lib.rs"), without).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "a\nc\n").unwrap();
        let diff = git(dir.path(), &["diff"]);
        let found = changed_symbols(&diff, Some(dir.path()));
        assert!(found["lib.rs"].contains("Shape") || found["lib.rs"].contains("area"), "{found:?}");
        assert!(!found.contains_key("notes.txt"), "{found:?}");
        // A language the index does not read takes the header's definition.
        let ruby = format!("class Thing\n{}  def last\n    1\n  end\nend\n", "  # x\n".repeat(12));
        std::fs::write(dir.path().join("thing.rb"), &ruby).unwrap();
        git(dir.path(), &["add", "thing.rb"]);
        git(dir.path(), &["commit", "-q", "-m", "ruby"]);
        std::fs::write(dir.path().join("thing.rb"), ruby.replace("    1\n", "    2\n")).unwrap();
        let diff = git(dir.path(), &["diff", "--", "thing.rb"]);
        let found = changed_symbols(&diff, Some(dir.path()));
        assert_eq!(found["thing.rb"].iter().collect::<Vec<_>>(), ["Thing"], "{diff}");
    }
}
