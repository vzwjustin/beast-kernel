//! The code index as a tool of the run.
//!
//! The index is a tree-sitter parse of the workspace's Rust, Python,
//! TypeScript, and Go files. A model can ask it where a name is defined or
//! called, or which files import a file, without reading those files. It can
//! also rank definitions by how well their words match a task description
//! (`search`); that is lexical word matching, not semantic search, and it runs
//! only when asked: nothing ranks or prefetches symbols into a run's context.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use beast_tools::ToolOutput;
use serde_json::{json, Value};

pub(crate) const CODE_INDEX: &str = "code_index";

pub(crate) const DESCRIPTION: &str =
    "Ask the code index instead of reading files. query \"definitions\" lists where name is \
     defined, \"callers\" lists where name is called, \"impact\" lists the files that import \
     the file named by name, and \"source\" returns the text of each definition of name, from \
     its first line to the last line of its syntax node (at most 120 lines each, five definitions), \
     without its doc comment. Each other answer line is file:line name. A callers line for a call \
     through a path, such as math::add(1, 2), ends with (path math::add); a method call such as \
     obj.add() ends with (method, receiver type unknown), because the index does not know which \
     type's add it reaches. A Python or TypeScript call through a module bound by an import that \
     names an indexed file, such as mod.add() after from pkg import mod, ends with (path mod.add, \
     resolved to pkg/mod.py). Calls inside standard macros such as assert_eq! and println! are \
     recorded; calls inside other macros, and calls through helpers, closures or dynamic \
     dispatch, are not, so an empty callers answer does not show that nothing calls the name. \
     query \"search\" takes a task description in name, such as \"retry failed provider requests \
     with backoff\", and returns the definitions whose name, path, or comment share its words, best \
     first (limit, default 10, at most 50). Each line gives the score and its parts: name, path, \
     doc, callers (call sites with the same name), and dirty (the file has uncommitted changes). \
     A definition in test code (a #[cfg(test)] module, a #[test] function, a tests directory) \
     ranks lower unless the task mentions tests; its line says so. It is lexical word \
     matching, not semantic search: a definition that does not use the words is not found.";

/// The most lines one answer returns.
const ANSWER_LINES: usize = 200;
/// The most lines of one definition a `source` answer returns, and the most
/// definitions it returns.
const SOURCE_LINES: usize = 120;
const SOURCE_DEFINITIONS: usize = 5;
/// How many hits a `search` answer returns by default, and at most.
const SEARCH_DEFAULT: usize = 10;
const SEARCH_MAX: usize = 50;

/// Rank the definitions of `index` against the task description `task` and
/// return one explained line per hit, led by a line that says what the ranking
/// is. `Err` when `task` holds no word to search for. The paths that `git
/// status` lists as changed come from one `git` call; when it is unavailable
/// no hit gets the dirty bonus and the first line says so.
fn search_lines(
    workspace: &Path,
    index: &beast_index::CodeIndex,
    task: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    if beast_index::query_terms(task).is_empty() {
        return Err("search needs a task description with at least one searchable word".into());
    }
    let dirty: Option<BTreeSet<String>> =
        beast_tools::dirty_paths(workspace).map(|paths| paths.into_iter().collect());
    let options = beast_index::RankOptions {
        limit: limit.clamp(1, SEARCH_MAX),
        root: Some(workspace),
        dirty: dirty.as_ref(),
    };
    let ranked = beast_index::rank_symbols(index, task, &options);
    if ranked.is_empty() {
        return Ok(Vec::new());
    }
    let mut lines = vec![format!(
        "lexical word match over symbol names, paths, and comments (not semantic search){}; \
         test code ranks lower unless the task mentions tests; each line shows its score parts",
        if dirty.is_none() { "; git status unavailable, so no dirty bonus" } else { "" }
    )];
    lines.extend(ranked.iter().map(beast_index::RankedSymbol::explain));
    Ok(lines)
}

/// Ranked symbol search for a task description over a fresh index of
/// `workspace`: what `beast code-search` prints. Lexical word matching only.
pub fn code_search(
    workspace: &Path,
    task: &str,
    limit: usize,
) -> beast_kernel::Result<Vec<String>> {
    let index = crate::index_workspace(workspace)?;
    search_lines(workspace, &index, task, limit).map_err(beast_kernel::BeastError::Invalid)
}

pub(crate) fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "definitions, callers, impact, source, or search"},
            "name": {"type": "string", "description": "A symbol name, for impact a file path, for search a task description"},
            "limit": {"type": "integer", "description": "For search, the most hits to return (default 10, at most 50)"},
        },
        "required": ["query", "name"],
    })
}

/// Parsed files kept for the life of the process, one cache per workspace, so
/// the next question parses only the files that changed since the last one.
fn caches() -> &'static Mutex<HashMap<PathBuf, beast_index::IndexCache>> {
    static CACHES: OnceLock<Mutex<HashMap<PathBuf, beast_index::IndexCache>>> = OnceLock::new();
    CACHES.get_or_init(Mutex::default)
}

/// The index of `workspace`, parsing only what changed since the last call
/// for that workspace. Every file is still read and hashed, so an edit made
/// between two calls is always seen.
fn current_index(workspace: &Path) -> Result<beast_index::CodeIndex, String> {
    let options = crate::index_options(workspace).map_err(|error| error.to_string())?;
    let mut caches = caches().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache = caches.entry(workspace.to_path_buf()).or_default();
    beast_index::index_path_cached_with(workspace, cache, &options).map(|cached| cached.index)
}

/// Answer one question from an index of `workspace` that is current when the
/// call starts. It reads source files, so it is safe to
/// call off the async thread. A `search` query also makes one read-only `git
/// status` call to find files with uncommitted changes.
pub(crate) fn handle(workspace: &Path, arguments: &Value) -> ToolOutput {
    if let Some(problem) = beast_tools::schema_error(CODE_INDEX, &schema(), arguments) {
        return ToolOutput::error(problem);
    }
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    let (query, name) = (text("query"), text("name"));
    let index = match current_index(workspace) {
        Ok(index) => index,
        Err(error) => {
            return ToolOutput::error(format!("the workspace could not be indexed: {error}"))
        }
    };
    let hits = match query {
        "definitions" => beast_index::definitions_named(&index, name),
        "callers" => beast_index::callers_of(&index, name),
        "impact" => beast_index::impact(&index, name),
        "source" => {
            let mut answers =
                beast_index::definition_sources(&index, workspace, name, SOURCE_LINES);
            if answers.len() > SOURCE_DEFINITIONS {
                let more = answers.len() - SOURCE_DEFINITIONS;
                answers.truncate(SOURCE_DEFINITIONS);
                answers.push(format!("[{more} more definitions not shown]"));
            }
            answers
        }
        "search" => {
            let limit = arguments
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(SEARCH_DEFAULT, |n| usize::try_from(n).unwrap_or(SEARCH_MAX));
            match search_lines(workspace, &index, name, limit) {
                Ok(lines) => lines,
                Err(problem) => return ToolOutput::error(problem),
            }
        }
        other => {
            return ToolOutput::error(format!(
                "unknown query \"{other}\": use definitions, callers, impact, source, or search"
            ))
        }
    };
    let content = if hits.is_empty() {
        format!("no match for {query} of {name} in the index")
    } else {
        let mut lines: Vec<String> = hits.iter().take(ANSWER_LINES).cloned().collect();
        if hits.len() > ANSWER_LINES {
            lines.push(format!("[{} more not shown]", hits.len() - ANSWER_LINES));
        }
        lines.join("\n")
    };
    ToolOutput { content, is_error: false, exit_code: Some(0), files_touched: vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_with_sources() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .arg("init")
            .output()
            .expect("git binary is missing");
        assert!(status.status.success());
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/retry.rs"),
            "/// Retry a failed provider request after a backoff delay.\n\
             pub fn retry_request() {}\n\n\
             pub fn send() {\n    retry_request();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("src/draw.rs"), "pub fn paint_screen() {}\n").unwrap();
        dir
    }

    fn ask(workspace: &Path, query: &str, name: &str, limit: Option<u64>) -> ToolOutput {
        let mut arguments = json!({"query": query, "name": name});
        if let Some(limit) = limit {
            arguments["limit"] = json!(limit);
        }
        handle(workspace, &arguments)
    }

    #[test]
    fn search_ranks_definitions_for_a_task_and_explains_each_score() {
        let dir = workspace_with_sources();
        let out = ask(dir.path(), "search", "retry failed provider requests with backoff", None);
        assert!(!out.is_error, "{}", out.content);
        let lines: Vec<&str> = out.content.lines().collect();
        assert!(lines[0].contains("not semantic search"), "{}", out.content);
        assert!(!lines[0].contains("git status unavailable"), "{}", out.content);
        assert!(
            lines[1].starts_with("src/retry.rs:2 retry_request (fn) score "),
            "{}",
            out.content
        );
        // `send` is in the file src/retry.rs, so it matches on its path alone and
        // ranks below the name match; `paint_screen` shares no word and is absent.
        assert_eq!(lines.len(), 3, "{}", out.content);
        assert!(lines[2].starts_with("src/retry.rs:4 send (fn)"), "{}", out.content);
        assert!(lines[2].contains("name 0.00") && lines[2].ends_with("matched retry[path]"));
        assert!(lines[1].contains("name ") && !lines[1].contains("name 0.00"), "{}", out.content);
        assert!(lines[1].contains("doc ") && !lines[1].contains("doc 0.00"), "{}", out.content);
        assert!(lines[1].contains("(1 call site(s) by name)"), "{}", out.content);
        // The sources are untracked, so git lists them as changed.
        assert!(lines[1].contains("dirty 0.50"), "{}", out.content);
    }

    #[test]
    fn search_ranks_production_code_above_the_test_named_after_it_unless_asked_for_tests() {
        let dir = workspace_with_sources();
        std::fs::write(
            dir.path().join("src/queue.rs"),
            "pub fn drain_queue() {}\n\n\
             #[cfg(test)]\n\
             mod tests {\n\
             \x20   #[test]\n\
             \x20   fn drain_queue_removes_every_queued_job_and_reports_the_count() {}\n\
             }\n",
        )
        .unwrap();
        let task = "drain the queue and remove every queued job";
        let out = ask(dir.path(), "search", task, None);
        assert!(!out.is_error, "{}", out.content);
        let lines: Vec<&str> = out.content.lines().collect();
        assert!(lines[0].contains("test code ranks lower"), "{}", out.content);
        assert!(lines[1].starts_with("src/queue.rs:1 drain_queue (fn)"), "{}", out.content);
        let test_line = lines
            .iter()
            .find(|line| line.contains("drain_queue_removes_every_queued_job"))
            .unwrap_or_else(|| panic!("{}", out.content));
        assert!(test_line.contains("; test code, word-match parts x0.30;"), "{test_line}");

        // A task that is about tests is not demoted.
        let out =
            ask(dir.path(), "search", "test that drains the queue and removes every job", None);
        let lines: Vec<&str> = out.content.lines().collect();
        assert!(lines[1].contains("drain_queue_removes_every_queued_job"), "{}", out.content);
        assert!(!out.content.contains("test code, word-match"), "{}", out.content);
    }

    #[test]
    fn search_honours_limit_and_reports_misses_and_bad_input_as_the_other_queries_do() {
        let dir = workspace_with_sources();
        let limited = ask(dir.path(), "search", "request screen", Some(1));
        assert!(!limited.is_error, "{}", limited.content);
        assert_eq!(limited.content.lines().count(), 2, "{}", limited.content);
        let miss = ask(dir.path(), "search", "zebra", None);
        assert!(!miss.is_error && miss.content.contains("no match for search of zebra"));
        let blank = ask(dir.path(), "search", "the of", None);
        assert!(blank.is_error && blank.content.contains("searchable word"), "{}", blank.content);
        let unknown = ask(dir.path(), "rank", "x", None);
        assert!(unknown.is_error && unknown.content.contains("or search"), "{}", unknown.content);
        let bad_limit =
            handle(dir.path(), &json!({"query": "search", "name": "request", "limit": "three"}));
        assert!(bad_limit.is_error, "{}", bad_limit.content);
    }
}
