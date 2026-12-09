//! The code index as a tool of the run.
//!
//! The index is a tree-sitter parse of the workspace's Rust, Python,
//! TypeScript, and Go files. A model can ask it where a name is defined or
//! called, or which files import a file, without reading those files.

use std::collections::HashMap;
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
     dispatch, are not, so an empty callers answer does not show that nothing calls the name.";

/// The most lines one answer returns.
const ANSWER_LINES: usize = 200;
/// The most lines of one definition a `source` answer returns, and the most
/// definitions it returns.
const SOURCE_LINES: usize = 120;
const SOURCE_DEFINITIONS: usize = 5;

pub(crate) fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "definitions, callers, impact, or source"},
            "name": {"type": "string", "description": "A symbol name, or for impact a file path"},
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
    let mut caches = caches().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache = caches.entry(workspace.to_path_buf()).or_default();
    beast_index::index_path_cached(workspace, cache).map(|cached| cached.index)
}

/// Answer one question from an index of `workspace` that is current when the
/// call starts. It reads source files and runs no process, so it is safe to
/// call off the async thread.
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
        other => {
            return ToolOutput::error(format!(
                "unknown query \"{other}\": use definitions, callers, impact, or source"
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
