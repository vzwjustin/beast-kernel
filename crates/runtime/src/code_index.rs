//! The code index as a tool of the run.
//!
//! The index is a tree-sitter parse of the workspace's Rust, Python,
//! TypeScript, and Go files. A model can ask it where a name is defined or
//! called, or which files import a file, without reading those files.

use std::path::Path;

use beast_tools::ToolOutput;
use serde_json::{json, Value};

pub(crate) const CODE_INDEX: &str = "code_index";

pub(crate) const DESCRIPTION: &str =
    "Ask the code index instead of reading files. query \"definitions\" lists where name is \
     defined, \"callers\" lists where name is called, and \"impact\" lists the files that import \
     the file named by name. Each answer line is file:line name. Only a call written as a bare \
     name, such as add(1, 2), is recorded: a method call, a call through a path such as \
     math::add(1, 2), and a call inside a macro such as println! are not, so an empty callers \
     answer does not show that nothing calls the name.";

/// The most lines one answer returns.
const ANSWER_LINES: usize = 200;

pub(crate) fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "definitions, callers, or impact"},
            "name": {"type": "string", "description": "A symbol name, or for impact a file path"},
        },
        "required": ["query", "name"],
    })
}

/// Answer one question from a fresh index of `workspace`. It reads source
/// files and runs no process, so it is safe to call off the async thread.
pub(crate) fn handle(workspace: &Path, arguments: &Value) -> ToolOutput {
    if let Some(problem) = beast_tools::schema_error(CODE_INDEX, &schema(), arguments) {
        return ToolOutput::error(problem);
    }
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    let (query, name) = (text("query"), text("name"));
    let index = match beast_index::index_path(workspace) {
        Ok(index) => index,
        Err(error) => {
            return ToolOutput::error(format!("the workspace could not be indexed: {error}"))
        }
    };
    let hits = match query {
        "definitions" => beast_index::definitions_named(&index, name),
        "callers" => beast_index::callers_of(&index, name),
        "impact" => beast_index::impact(&index, name),
        other => {
            return ToolOutput::error(format!(
                "unknown query \"{other}\": use definitions, callers, or impact"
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
