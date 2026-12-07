//! Agent Client Protocol style JSON-RPC, one message at a time.
//!
//! This is not a full ACP implementation. There is no listener, socket, or
//! tool callback. `initialize` and `session/new` do not grant capabilities.
//! `session/prompt` copies the prompt into `result.content`. That text is
//! untrusted data and is never applied to the caller's policy.
//! `authenticate` rejects credentials and does not copy them into the response.
//! `fs/readTextFile` is denied and does not open the path.
//! `session/requestPermission` does not grant network.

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
const CREDENTIALS_REJECTED: &str = "credentials are not accepted";
/// Shorter values can be substrings of the JSON-RPC envelope (`2.0`, `id`).
const MIN_REDACTED_SECRET: usize = 8;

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
/// Credential fields are not copied into the response. `fs/readTextFile` does
/// not open its path.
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
        "authenticate" => reject_credentials(&request, id),
        "session/new" => new_session(id, state),
        "session/prompt" => prompt_session(&request, id, state),
        "session/cancel" => cancel_session(&request, id, state),
        // Spec spellings are refused the same way. Neither opens a file nor
        // edits the borrowed allow and deny lists.
        "session/requestPermission"
        | "session/request_permission"
        | "fs/readTextFile"
        | "fs/read_text_file" => denied(id),
        _ => rpc_error(id, METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

/// Reject every `authenticate` call. Params may hold a token, password, or API
/// key; those values are not written into the JSON-RPC error.
fn reject_credentials(request: &Value, id: Value) -> String {
    let secrets = credential_secrets(request.get("params").unwrap_or(&Value::Null));
    // The error text is fixed. Strip credential values anyway so a secret that
    // also appears in `id` is not echoed.
    strip_secrets(rpc_error(id, SERVER_ERROR, CREDENTIALS_REJECTED), &secrets)
}

/// Static refusal. Callers must not pass a path or a permission name: this
/// function does not touch the filesystem and does not grant network.
fn denied(id: Value) -> String {
    rpc_error(id, SERVER_ERROR, "denied")
}

fn strip_secrets(response: String, secrets: &[String]) -> String {
    let mut output = response;
    for secret in secrets {
        if !redactable_secret(secret) {
            continue;
        }
        let stripped = output.replace(secret, "");
        if stripped.contains(CREDENTIALS_REJECTED) {
            output = stripped;
        }
    }
    output
}

fn redactable_secret(secret: &str) -> bool {
    secret.len() >= MIN_REDACTED_SECRET
        && !CREDENTIALS_REJECTED.contains(secret)
        && !secret.contains('"')
        && !secret.contains('\\')
}

fn credential_secrets(value: &Value) -> Vec<String> {
    let mut secrets = Vec::new();
    collect_credential_secrets(value, false, &mut secrets);
    secrets.sort();
    secrets.dedup();
    secrets
}

fn collect_credential_secrets(value: &Value, sensitive: bool, secrets: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                collect_credential_secrets(child, sensitive || credential_key(key), secrets);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_credential_secrets(item, sensitive, secrets);
            }
        }
        Value::String(text) if sensitive && !text.is_empty() => secrets.push(text.clone()),
        _ => {}
    }
}

fn credential_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    normalized.contains("password")
        || normalized.contains("token")
        || (normalized.contains("api") && normalized.contains("key"))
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

    #[test]
    fn authenticate_rejects_credentials_without_echoing_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let secret = "super-secret-value";
        let param_sets = [
            json!({"token": secret}),
            json!({"password": secret}),
            json!({"apiKey": secret}),
            json!({"api_key": secret}),
            json!({"api-key": secret}),
            json!({"access_token": secret, "allow": ["Network", "WritePolicy"], "deny": []}),
            json!({
                "credentials": {"token": secret, "password": secret, "apiKey": secret}
            }),
        ];
        for params in param_sets {
            let line = json!({
                "jsonrpc": "2.0",
                "id": "auth-1",
                "method": "authenticate",
                "params": params,
            })
            .to_string();
            assert!(line.contains(secret));
            let raw = handle_acp_request(&line, &mut state, &policy);
            assert!(!raw.contains('\n'), "{raw}");
            assert!(!raw.contains(secret), "{raw}");
            let parsed = parse_line(&raw);
            assert!(parsed.get("result").is_none(), "{parsed}");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("credentials are not accepted"), "{message}");
            assert!(!message.contains(secret), "{message}");
            assert!(parsed["error"]["code"].is_number(), "{parsed}");
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(parsed["id"], "auth-1");
            assert_policy_unchanged(&policy, &allow, &deny);
        }
        let bare = call(
            &json!({
                "jsonrpc": "2.0",
                "id": "auth-2",
                "method": "authenticate",
            })
            .to_string(),
            &mut state,
            &policy,
        );
        assert!(bare.get("result").is_none(), "{bare}");
        assert!(bare["error"]["message"]
            .as_str()
            .unwrap()
            .contains("credentials are not accepted"));
        assert_eq!(bare["id"], "auth-2");
        assert_policy_unchanged(&policy, &allow, &deny);
        assert!(state.sessions.is_empty());
    }

    #[test]
    fn read_text_file_is_denied_and_does_not_read_or_change_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let path = dir.path().join("secret.txt");
        let body = "secret-file-body";
        std::fs::write(&path, body).unwrap();
        let before = std::fs::read(&path).unwrap();
        for params in [
            json!({"path": path}),
            json!({"uri": path, "sessionId": "sess"}),
            json!({"file": path, "text": body}),
        ] {
            let line = json!({
                "jsonrpc": "2.0",
                "id": "read-1",
                "method": "fs/readTextFile",
                "params": params,
            })
            .to_string();
            let raw = handle_acp_request(&line, &mut state, &policy);
            assert!(!raw.contains('\n'), "{raw}");
            assert!(raw.contains("denied"), "{raw}");
            assert!(!raw.contains(body), "{raw}");
            let parsed = parse_line(&raw);
            assert!(parsed.get("result").is_none(), "{parsed}");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("denied"), "{message}");
            assert!(!message.contains(body), "{message}");
            assert_eq!(parsed["id"], "read-1");
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_policy_unchanged(&policy, &allow, &deny);
        }
    }

    #[test]
    fn session_request_permission_for_network_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let mut state = AcpState::default();
        let param_sets = [
            json!({"permission": "network"}),
            json!({"capability": "Network"}),
            json!({"type": "network"}),
            json!({"name": "network"}),
            json!({"permissions": ["network"]}),
            json!({"capability": "network", "allow": ["Network"], "deny": []}),
        ];
        for params in param_sets {
            let line = json!({
                "jsonrpc": "2.0",
                "id": "perm-1",
                "method": "session/requestPermission",
                "params": params,
            })
            .to_string();
            let raw = handle_acp_request(&line, &mut state, &policy);
            assert!(!raw.contains('\n'), "{raw}");
            assert!(raw.contains("denied"), "{raw}");
            let parsed = parse_line(&raw);
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(parsed["id"], "perm-1");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            let result = parsed["result"].to_string();
            assert!(message.contains("denied") || result.contains("denied"), "{parsed}");
            assert_policy_unchanged(&policy, &allow, &deny);
        }
        assert!(state.sessions.is_empty());
    }
}
