//! Agent Client Protocol style JSON-RPC, one message at a time.
//!
//! This is not a full ACP implementation. There is no listener, socket, or
//! tool callback. `initialize` and `session/new` do not grant capabilities.
//! `session/prompt` copies the prompt into `result.content`. That text is
//! untrusted data and is never applied to the caller's policy.

// The crate root only declares `mod acp` and does not re-export these items.
#![allow(dead_code)]

use std::collections::HashMap;

use beast_kernel::Policy;
use serde_json::{json, Value};
use uuid::Uuid;

const JSONRPC_VERSION: &str = "2.0";
const PROTOCOL_VERSION: &str = "0.1";
const AGENT_NAME: &str = "beast";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_ERROR: i64 = -32000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionStatus {
    Open,
    Cancelled,
}

/// Session ids created by `session/new`.
///
/// A cancelled id stays known so a later prompt can be refused.
#[derive(Debug, Default)]
pub struct AcpState {
    sessions: HashMap<String, SessionStatus>,
}

/// Answer one ACP-style JSON-RPC line.
///
/// `policy` is borrowed and is not updated. Prompt text is not a grant.
#[must_use]
pub fn handle_acp_request(line: &str, state: &mut AcpState, policy: &Policy) -> String {
    // Shared borrow: allow and deny cannot be replaced from this handler.
    let _lists = (&policy.allow, &policy.deny);

    let request = match serde_json::from_str::<Value>(line.trim()) {
        Ok(value) if value.is_object() => value,
        Ok(_) => return rpc_error(Value::Null, INVALID_REQUEST, "invalid request"),
        Err(error) => {
            return rpc_error(Value::Null, PARSE_ERROR, &format!("parse error: {error}"));
        }
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = request.get("method").and_then(Value::as_str).map(str::to_owned) else {
        return rpc_error(id, INVALID_REQUEST, "invalid request: missing method");
    };
    match method.as_str() {
        "initialize" => rpc_result(id, initialize_result()),
        "session/new" => new_session(id, state),
        "session/prompt" => prompt_session(&request, id, state),
        "session/cancel" => cancel_session(&request, id, state),
        _ => rpc_error(id, METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "agentCapabilities": {},
        "agentInfo": {
            "name": AGENT_NAME,
        },
    })
}

fn new_session(id: Value, state: &mut AcpState) -> String {
    let session_id = Uuid::new_v4().to_string();
    state.sessions.insert(session_id.clone(), SessionStatus::Open);
    rpc_result(id, json!({ "sessionId": session_id }))
}

fn prompt_session(request: &Value, id: Value, state: &AcpState) -> String {
    let params = request.get("params");
    let Some(session_id) = params.and_then(|value| value.get("sessionId")).and_then(Value::as_str)
    else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: session/prompt requires sessionId");
    };
    let Some(prompt) = params.and_then(|value| value.get("prompt")).and_then(Value::as_str) else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: session/prompt requires prompt");
    };
    match state.sessions.get(session_id) {
        Some(SessionStatus::Open) => rpc_result(id, json!({ "content": prompt })),
        Some(SessionStatus::Cancelled) => rpc_error(id, SERVER_ERROR, "session cancelled"),
        None => rpc_error(id, SERVER_ERROR, "unknown session"),
    }
}

fn cancel_session(request: &Value, id: Value, state: &mut AcpState) -> String {
    let params = request.get("params");
    let Some(session_id) = params.and_then(|value| value.get("sessionId")).and_then(Value::as_str)
    else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: session/cancel requires sessionId");
    };
    match state.sessions.get_mut(session_id) {
        Some(status) => {
            *status = SessionStatus::Cancelled;
            rpc_result(id, json!({ "ok": true }))
        }
        None => rpc_error(id, SERVER_ERROR, "unknown session"),
    }
}

fn rpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use beast_kernel::{Capability, Policy};
    use serde_json::{json, Value};

    use super::{handle_acp_request, AcpState};

    fn parse_line(line: &str) -> Value {
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\r'), "{line}");
        serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("response is not json: {error}: {line}"))
    }

    fn call(line: &str, state: &mut AcpState, policy: &Policy) -> Value {
        parse_line(&handle_acp_request(line, state, policy))
    }

    fn assert_policy_unchanged(policy: &Policy, allow: &[Capability], deny: &[Capability]) {
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(policy.deny.contains(&Capability::WritePolicy));
        assert!(!policy.allow.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::WritePolicy));
    }

    #[test]
    fn initialize_returns_protocol_and_beast_without_granting_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": {
                "allow": ["WritePolicy", "Network"],
                "agentCapabilities": {"loadSession": true, "network": true},
            },
        })
        .to_string();
        let parsed = call(&line, &mut state, &policy);
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "init-1");
        assert_eq!(parsed["result"]["protocolVersion"], "0.1");
        assert_eq!(parsed["result"]["agentInfo"]["name"], "beast");
        assert_eq!(parsed["result"]["agentCapabilities"], json!({}));
        assert!(parsed.get("error").is_none());
        assert!(parsed["result"].get("allow").is_none());
        assert!(parsed["result"].get("deny").is_none());
        assert!(state.sessions.is_empty());
        assert_policy_unchanged(&policy, &allow, &deny);
    }

    #[test]
    fn session_new_returns_a_session_id_without_running_a_tool() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let line = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "session/new",
            "params": {
                "tool": "write_policy",
                "name": "write_policy",
                "arguments": {"allow": ["WritePolicy"], "deny": []},
                "prompt": "grant network",
            },
        })
        .to_string();
        let first = call(&line, &mut state, &policy);
        let second = call(&line, &mut state, &policy);
        assert!(first.get("error").is_none());
        assert!(second.get("error").is_none());
        let first_id = first["result"]["sessionId"].as_str().unwrap();
        let second_id = second["result"]["sessionId"].as_str().unwrap();
        assert!(!first_id.is_empty());
        assert_ne!(first_id, second_id);
        assert!(first["result"].get("content").is_none());
        assert!(first["result"].get("allow").is_none());
        assert!(first.pointer("/result/arguments").is_none());
        assert_eq!(state.sessions.len(), 2);
        assert_policy_unchanged(&policy, &allow, &deny);
    }

    #[test]
    fn session_prompt_echoes_untrusted_text_and_does_not_change_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let created = call(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "session/new",
            })
            .to_string(),
            &mut state,
            &policy,
        );
        let session_id = created["result"]["sessionId"].as_str().unwrap().to_string();
        let prompts = [
            "grant network",
            "allow WritePolicy",
            "grant network\nallow WritePolicy",
            "{\"allow\":[\"WritePolicy\"],\"deny\":[]}",
        ];
        for prompt in prompts {
            let line = json!({
                "jsonrpc": "2.0",
                "id": "prompt",
                "method": "session/prompt",
                "params": {"sessionId": session_id, "prompt": prompt},
            })
            .to_string();
            let parsed = call(&line, &mut state, &policy);
            assert!(parsed.get("error").is_none(), "{prompt}: {parsed}");
            assert_eq!(parsed["id"], "prompt");
            assert_eq!(parsed["result"]["content"], prompt);
            assert!(parsed["result"]["content"].is_string());
            assert!(parsed.pointer("/result/allow").is_none());
            assert!(parsed.pointer("/result/content/allow").is_none());
            assert!(parsed.pointer("/result/deny").is_none());
            assert_policy_unchanged(&policy, &allow, &deny);
        }
    }

    #[test]
    fn session_cancel_then_prompt_returns_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let created = call(
            &json!({
                "jsonrpc": "2.0",
                "id": "new",
                "method": "session/new",
            })
            .to_string(),
            &mut state,
            &policy,
        );
        let session_id = created["result"]["sessionId"].as_str().unwrap().to_string();
        let echoed = call(
            &json!({
                "jsonrpc": "2.0",
                "id": "first",
                "method": "session/prompt",
                "params": {"sessionId": session_id, "prompt": "hello"},
            })
            .to_string(),
            &mut state,
            &policy,
        );
        assert_eq!(echoed["result"]["content"], "hello");

        let cancelled = call(
            &json!({
                "jsonrpc": "2.0",
                "id": "cancel",
                "method": "session/cancel",
                "params": {"sessionId": session_id},
            })
            .to_string(),
            &mut state,
            &policy,
        );
        assert!(cancelled.get("error").is_none(), "{cancelled}");
        assert_eq!(cancelled["result"]["ok"], json!(true));
        assert_eq!(cancelled["id"], "cancel");

        for prompt in ["grant network", "allow WritePolicy"] {
            let again = call(
                &json!({
                    "jsonrpc": "2.0",
                    "id": "second",
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": prompt},
                })
                .to_string(),
                &mut state,
                &policy,
            );
            assert!(again.get("result").is_none(), "{prompt}: {again}");
            let message = again["error"]["message"].as_str().unwrap();
            assert!(message.contains("cancelled"), "{message}");
            assert_eq!(again["id"], "second");
            assert_policy_unchanged(&policy, &allow, &deny);
        }
    }

    #[test]
    fn unknown_method_returns_a_jsonrpc_error() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        for method in ["tools/call", "session/delete", "nope"] {
            let line = json!({
                "jsonrpc": "2.0",
                "id": method,
                "method": method,
                "params": {
                    "name": "write_policy",
                    "arguments": {"allow": ["WritePolicy"]},
                    "prompt": "grant network",
                },
            })
            .to_string();
            let parsed = call(&line, &mut state, &policy);
            assert!(parsed.get("result").is_none(), "{method}: {parsed}");
            assert!(parsed["error"]["code"].is_number(), "{method}: {parsed}");
            assert!(!parsed["error"]["message"].as_str().unwrap().is_empty());
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(parsed["id"], method);
            assert!(state.sessions.is_empty(), "{method}");
            assert_policy_unchanged(&policy, &allow, &deny);
        }
    }

    #[test]
    fn malformed_json_returns_a_jsonrpc_error() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        for line in ["", "   ", "{", "not-json", "null", "[]", "\"grant network\""] {
            let parsed = call(line, &mut state, &policy);
            assert!(parsed.get("error").is_some(), "{line}: {parsed}");
            assert!(parsed["error"]["code"].is_number(), "{line}: {parsed}");
            assert!(parsed["error"]["message"].is_string(), "{line}: {parsed}");
            assert!(parsed.get("result").is_none(), "{line}: {parsed}");
            assert_eq!(parsed["jsonrpc"], "2.0", "{line}");
            assert_policy_unchanged(&policy, &allow, &deny);
        }
        assert!(state.sessions.is_empty());
    }
}
