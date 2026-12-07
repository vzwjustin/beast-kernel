//! The hypothesis ledger in the run loop.
//!
//! The model proposes, supports, and rejects hypotheses through the
//! `hypothesis` tool. Each change is one `hypothesis` event, so the ledger is
//! rebuilt from the session's hash chain and survives a resume. A hypothesis
//! may cite one workspace file. The runtime hashes that file, and a later
//! change to it rejects the hypothesis through a `watch` event. Open and
//! supported hypotheses are part of the compiled context.

use std::path::Path;

use beast_context::{
    apply_watch, component_from_text, Component, HypothesisLedger, HypothesisStatus, Trust,
};
use beast_kernel::{resolve_in_workspace, Event, Result};
use beast_store::Store;
use beast_tools::ToolOutput;
use serde_json::{json, Value};

/// Name of the tool and of the event kind.
pub(crate) const HYPOTHESIS: &str = "hypothesis";

pub(crate) const DESCRIPTION: &str =
    "Track a working hypothesis. action is propose, support, or reject. \
     propose takes id, statement, and an optional path the claim depends on. \
     reject takes id and reason. A change to the cited file rejects the hypothesis.";

/// The arguments the tool takes, as sent to a provider and checked on a call.
pub(crate) fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["propose", "support", "reject"]},
            "id": {"type": "string"},
            "statement": {"type": "string", "description": "For propose"},
            "path": {"type": "string", "description": "For propose: a file the claim depends on"},
            "reason": {"type": "string", "description": "For reject"},
        },
        "required": ["action", "id"],
    })
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

/// Apply one recorded change. An event that no longer applies is skipped, so
/// a replay never fails on its own history.
fn replay(ledger: &mut HypothesisLedger, payload: &Value) {
    let id = text(payload, "id");
    let _ = match text(payload, "action") {
        "propose" => ledger.insert(id, text(payload, "statement")).and_then(|()| {
            match text(payload, "cite") {
                "" => Ok(()),
                citation => ledger.cite(id, citation),
            }
        }),
        "support" => ledger.support(id),
        "reject" => ledger.reject(id, text(payload, "reason")),
        "watch" => apply_watch(
            ledger,
            text(payload, "path"),
            text(payload, "old_hash"),
            text(payload, "new_hash"),
        )
        .map(|_| ()),
        _ => Ok(()),
    };
}

/// The ledger a session's events describe.
pub(crate) fn ledger_from_events(events: &[Event]) -> HypothesisLedger {
    let mut ledger = HypothesisLedger::new();
    for event in events.iter().filter(|event| event.kind == HYPOTHESIS) {
        replay(&mut ledger, &event.payload);
    }
    ledger
}

fn status_word(status: HypothesisStatus) -> &'static str {
    match status {
        HypothesisStatus::Open => "open",
        HypothesisStatus::Supported => "supported",
        HypothesisStatus::Rejected => "rejected",
    }
}

/// Open and supported hypotheses as context components. They are the model's
/// own claims, so they carry model trust and are never mandatory.
pub(crate) fn components(events: &[Event]) -> Vec<Component> {
    ledger_from_events(events)
        .for_prompt()
        .into_iter()
        .map(|hypothesis| {
            let key = format!("hypothesis:{}", hypothesis.id);
            let body = format!(
                "hypothesis {} ({}): {}",
                hypothesis.id,
                status_word(hypothesis.status),
                hypothesis.statement
            );
            let mut component = component_from_text(&key, &key, Trust::Model, false, &body);
            component.kind = "Hypothesis".into();
            component
        })
        .collect()
}

/// Every hypothesis of a session with its status and evidence.
pub(crate) fn report(events: &[Event]) -> Value {
    ledger_from_events(events)
        .all()
        .iter()
        .map(|hypothesis| {
            json!({
                "id": hypothesis.id,
                "statement": hypothesis.statement,
                "status": status_word(hypothesis.status),
                "evidence": hypothesis.evidence,
            })
        })
        .collect()
}

fn file_hash(workspace: &Path, relative: &str) -> String {
    std::fs::read(workspace.join(relative))
        .map(|bytes| crate::fingerprint(&bytes))
        .unwrap_or_else(|_| "missing".to_string())
}

/// `path@hash` for a file inside the workspace. The runtime computes the
/// hash. The model never supplies it.
fn citation(workspace: &Path, path: &str) -> std::result::Result<String, String> {
    let full = resolve_in_workspace(workspace, Path::new(path))?;
    let root = workspace.canonicalize().map_err(|error| error.to_string())?;
    let relative = full
        .strip_prefix(&root)
        .map_err(|_| format!("{path} is outside the workspace"))?
        .to_string_lossy()
        .replace('\\', "/");
    if !full.is_file() {
        return Err(format!("{relative} is not a file"));
    }
    Ok(format!("{relative}@{}", file_hash(workspace, &relative)))
}

/// Run one `hypothesis` tool call. A refused change writes no event.
pub(crate) fn handle(
    store: &Store,
    session_id: &str,
    workspace: &Path,
    arguments: &Value,
) -> Result<ToolOutput> {
    if let Some(problem) = beast_tools::schema_error(HYPOTHESIS, &schema(), arguments) {
        return Ok(ToolOutput::error(problem));
    }
    let mut ledger = ledger_from_events(&store.events(session_id)?);
    let id = text(arguments, "id");
    if id.is_empty() {
        return Ok(ToolOutput::error("hypothesis requires id"));
    }
    let action = text(arguments, "action");
    let mut payload = json!({"action": action, "id": id});
    let outcome = match action {
        "propose" => {
            let statement = text(arguments, "statement");
            if statement.is_empty() {
                return Ok(ToolOutput::error("propose requires statement"));
            }
            payload["statement"] = json!(statement);
            match text(arguments, "path") {
                "" => {}
                path => match citation(workspace, path) {
                    Ok(cite) => payload["cite"] = json!(cite),
                    Err(error) => return Ok(ToolOutput::error(error)),
                },
            }
            ledger.insert(id, statement)
        }
        // A rejected claim stays rejected. Its evidence may cite a file that
        // has since changed, so the model proposes a new one instead.
        "support"
            if ledger
                .get(id)
                .is_some_and(|hypothesis| hypothesis.status == HypothesisStatus::Rejected) =>
        {
            return Ok(ToolOutput::error(format!(
                "hypothesis {id} was rejected; propose a new one"
            )));
        }
        "support" => ledger.support(id),
        "reject" => {
            let reason = text(arguments, "reason");
            payload["reason"] = json!(reason);
            ledger.reject(id, reason)
        }
        _ => return Ok(ToolOutput::error("action must be propose, support, or reject")),
    };
    if let Err(error) = outcome {
        return Ok(ToolOutput::error(error.to_string()));
    }
    store.append_event(session_id, HYPOTHESIS, payload)?;
    Ok(ToolOutput {
        content: format!("hypothesis {id}: {action} recorded"),
        is_error: false,
        exit_code: Some(0),
        files_touched: vec![],
    })
}

/// Reject every live hypothesis whose cited file no longer has the cited
/// hash. Each changed file is one `watch` event. Returns the rejected ids.
pub(crate) fn apply_watches(
    store: &Store,
    session_id: &str,
    workspace: &Path,
) -> Result<Vec<String>> {
    let mut ledger = ledger_from_events(&store.events(session_id)?);
    let mut cited: Vec<(String, String)> = ledger
        .for_prompt()
        .into_iter()
        .flat_map(|hypothesis| hypothesis.evidence.iter())
        .filter_map(|item| item.rsplit_once('@'))
        .map(|(path, hash)| (path.to_string(), hash.to_string()))
        .collect();
    cited.sort();
    cited.dedup();
    let mut rejected = Vec::new();
    for (path, old_hash) in cited {
        let new_hash = file_hash(workspace, &path);
        if new_hash == old_hash {
            continue;
        }
        let before: Vec<String> =
            ledger.for_prompt().into_iter().map(|hypothesis| hypothesis.id.clone()).collect();
        if apply_watch(&mut ledger, &path, &old_hash, &new_hash).unwrap_or(0) == 0 {
            continue;
        }
        store.append_event(
            session_id,
            HYPOTHESIS,
            json!({"action": "watch", "path": path, "old_hash": old_hash, "new_hash": new_hash}),
        )?;
        rejected.extend(before.into_iter().filter(|id| {
            ledger.get(id).is_some_and(|hypothesis| hypothesis.status == HypothesisStatus::Rejected)
        }));
    }
    Ok(rejected)
}
