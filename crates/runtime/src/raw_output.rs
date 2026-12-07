//! The full text of shell output that a filter shortened.
//!
//! A filter keeps the transcript small. What it dropped is stored once, as a
//! `tool_output_raw` event, and the model can ask for it with the
//! `tool_output` tool instead of running the command again.

use beast_kernel::{Event, Result};
use beast_store::Store;
use beast_tools::ToolOutput;
use serde_json::{json, Value};

pub(crate) const TOOL_OUTPUT: &str = "tool_output";

pub(crate) const DESCRIPTION: &str =
    "Read the full output of an earlier shell call whose result was shortened. \
     id is the id named in that result. contains keeps only the lines that hold the text.";

const EVENT: &str = "tool_output_raw";

/// The most characters one answer returns.
const ANSWER_LIMIT: usize = 16_000;

pub(crate) fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {"type": "string", "description": "The call id named in the shortened result"},
            "contains": {"type": "string", "description": "Keep only lines that contain this text"},
        },
        "required": ["id"],
    })
}

/// The line added to a shortened result so the model knows how to get the rest.
pub(crate) fn pointer(id: &str, full: usize, kept: usize) -> String {
    format!(
        "\n[harness] output shortened from {full} to {kept} bytes. Full text: call {TOOL_OUTPUT} with id \"{id}\""
    )
}

/// The line added instead when the session's allowance is spent.
pub(crate) fn not_kept(full: usize, kept: usize) -> String {
    format!(
        "\n[harness] output shortened from {full} to {kept} bytes. The full text was not kept: this session's stored-output allowance is spent. Run the command again with a narrower filter to see more"
    )
}

/// Bytes of full output the session already holds.
fn held(events: &[Event]) -> u64 {
    events
        .iter()
        .filter(|event| event.kind == EVENT)
        .filter_map(|event| event.payload.get("output").and_then(Value::as_str))
        .map(|text| text.len() as u64)
        .sum()
}

/// Store the text a filter shortened, unless that would take the session past
/// `allowance` bytes. `raw` is already redacted. Returns whether it was stored.
pub(crate) fn record(
    store: &Store,
    session_id: &str,
    id: &str,
    raw: &str,
    allowance: u64,
) -> Result<bool> {
    if held(&store.events(session_id)?) + raw.len() as u64 > allowance {
        return Ok(false);
    }
    store.append_event(session_id, EVENT, json!({"id": id, "output": raw}))?;
    Ok(true)
}

/// The stored full output of call `id`, if a filter shortened it.
pub(crate) fn stored(events: &[Event], id: &str) -> Option<String> {
    events
        .iter()
        .rev()
        .filter(|event| event.kind == EVENT)
        .find(|event| event.payload.get("id").and_then(Value::as_str) == Some(id))
        .and_then(|event| event.payload.get("output").and_then(Value::as_str))
        .map(String::from)
}

/// Answer one `tool_output` call from the session's own events.
pub(crate) fn handle(store: &Store, session_id: &str, arguments: &Value) -> Result<ToolOutput> {
    if let Some(problem) = beast_tools::schema_error(TOOL_OUTPUT, &schema(), arguments) {
        return Ok(ToolOutput::error(problem));
    }
    let id = arguments.get("id").and_then(Value::as_str).unwrap_or("");
    let Some(raw) = stored(&store.events(session_id)?, id) else {
        return Ok(ToolOutput::error(format!(
            "no stored output for call {id}: only a shell result that was shortened has one"
        )));
    };
    let needle = arguments.get("contains").and_then(Value::as_str).unwrap_or("");
    let mut text = if needle.is_empty() {
        raw
    } else {
        raw.lines().filter(|line| line.contains(needle)).collect::<Vec<_>>().join("\n")
    };
    if text.is_empty() {
        text = format!("no line of that output contains {needle:?}");
    }
    if text.chars().count() > ANSWER_LIMIT {
        let total = text.chars().count();
        text = text.chars().take(ANSWER_LIMIT).collect();
        text.push_str(&format!(
            "\n[harness] first {ANSWER_LIMIT} of {total} characters. Use contains to narrow it"
        ));
    }
    Ok(ToolOutput { content: text, is_error: false, exit_code: Some(0), files_touched: vec![] })
}
