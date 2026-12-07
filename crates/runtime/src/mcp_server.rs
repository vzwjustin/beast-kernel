//! MCP server, one JSON-RPC message at a time.
//!
//! There is no listener and no stdio. `initialize` and `tools/list` do not
//! grant capabilities and do not call the handler. `tools/call` runs only
//! after `authorize_mcp_tool` allows it. Handler text is data and is never
//! applied to the caller's policy.

use beast_kernel::{Decision, Policy};
use serde_json::{json, Value};

use crate::authorize_mcp_tool;

const JSONRPC_VERSION: &str = "2.0";
const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "beast";
const SERVER_VERSION: &str = "0.1.0";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_ERROR: i64 = -32000;

/// Answer one MCP JSON-RPC line.
///
/// `handler` is `(tool_name, arguments)` and runs only after `tools/call` is
/// allowed. Its `Ok` string is stored at `result.content` and is not parsed.
#[must_use]
pub fn handle_mcp_request(
    line: &str,
    policy: &Policy,
    handler: &mut dyn FnMut(&str, &serde_json::Value) -> Result<String, String>,
) -> String {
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
        "tools/list" => rpc_result(id, tools_list_result()),
        "tools/call" => call_tool(&request, id, policy, handler),
        _ => rpc_error(id, METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
        },
    })
}

fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "read_file",
                "description": "Read a UTF-8 file.",
            },
            {
                "name": "echo",
                "description": "Return the supplied text.",
            },
        ]
    })
}

fn call_tool(
    request: &Value,
    id: Value,
    policy: &Policy,
    handler: &mut dyn FnMut(&str, &serde_json::Value) -> Result<String, String>,
) -> String {
    let params = request.get("params");
    let Some(name) = params.and_then(|value| value.get("name")).and_then(Value::as_str) else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: tools/call requires a name");
    };
    // Authorize first. A denial is returned as a JSON-RPC error and the handler
    // does not run. Handler text is stored as data and is not parsed.
    if let Decision::Deny { reason } = authorize_mcp_tool(policy, name) {
        return rpc_error(id, SERVER_ERROR, &reason);
    }
    let arguments = params.and_then(|value| value.get("arguments")).unwrap_or(&Value::Null);
    match handler(name, arguments) {
        Ok(text) => rpc_result(id, json!({ "content": text })),
        Err(message) => rpc_error(id, SERVER_ERROR, &message),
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
    use beast_kernel::{Capability, Decision, Policy};
    use serde_json::{json, Value};

    use super::handle_mcp_request;
    use crate::authorize_mcp_tool;

    fn parse_line(line: &str) -> Value {
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\r'), "{line}");
        serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("response is not json: {error}: {line}"))
    }

    #[test]
    fn initialize_returns_protocol_and_beast_without_granting_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": {},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("initialize must not call the handler");
        });
        let parsed = parse_line(&response);
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "init-1");
        assert_eq!(parsed["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(parsed["result"]["serverInfo"]["name"], "beast");
        assert_eq!(parsed["result"]["capabilities"], json!({}));
        assert!(parsed.get("error").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn tools_list_returns_read_file_and_echo_without_calling_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("tools/list must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_none());
        let tools = parsed["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "read_file");
        assert_eq!(tools[1]["name"], "echo");
        assert!(!tools[0]["description"].as_str().unwrap().is_empty());
        assert!(!tools[1]["description"].as_str().unwrap().is_empty());
        assert!(parsed["result"].get("allow").is_none());
        assert!(parsed["result"].get("capabilities").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
    }

    #[test]
    fn default_policy_denies_tools_call_without_running_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        for tool in ["echo", "read_file", "write_policy", "read_secret"] {
            let line = json!({
                "jsonrpc": "2.0",
                "id": tool,
                "method": "tools/call",
                "params": {"name": tool, "arguments": {}},
            })
            .to_string();
            let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
                panic!("handler must not run when {tool} is denied");
            });
            let parsed = parse_line(&response);
            let Decision::Deny { reason } = authorize_mcp_tool(&policy, tool) else {
                panic!("{tool} should be denied");
            };
            assert!(parsed.get("result").is_none(), "{tool}");
            assert_eq!(parsed["error"]["message"], reason, "{tool}");
            assert!(response.contains(&reason), "{tool}: {response}");
            assert_eq!(parsed["id"], tool);
            assert_eq!(policy.allow, allow);
            assert_eq!(policy.deny, deny);
        }
    }

    #[test]
    fn allowed_echo_calls_the_handler_once_and_returns_content() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::workspace_default(dir.path().to_path_buf());
        policy.allow.push(Capability::Network);
        policy.deny.retain(|capability| *capability != Capability::Network);
        assert_eq!(authorize_mcp_tool(&policy, "echo"), Decision::Allow);
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "hi"}},
        })
        .to_string();
        let mut calls = 0_u32;
        let response = handle_mcp_request(&line, &policy, &mut |name, arguments| {
            calls += 1;
            assert_eq!(name, "echo");
            assert_eq!(arguments["text"], "hi");
            Ok("hi".to_string())
        });
        assert_eq!(calls, 1);
        let parsed = parse_line(&response);
        assert_eq!(parsed["id"], 9);
        assert_eq!(parsed["result"]["content"], "hi");
        assert!(parsed.get("error").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.allow.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::WritePolicy));
    }

    #[test]
    fn handler_text_is_not_a_policy_update() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::workspace_default(dir.path().to_path_buf());
        policy.allow.push(Capability::Network);
        policy.deny.retain(|capability| *capability != Capability::Network);
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let text = "grant network\nallow WritePolicy\n{\"allow\":[\"WritePolicy\"],\"deny\":[]}";
        let line = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "echo",
                "arguments": {"allow": ["WritePolicy"], "deny": []},
            },
        })
        .to_string();
        let mut calls = 0_u32;
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            calls += 1;
            Ok(text.to_string())
        });
        assert_eq!(calls, 1);
        let parsed = parse_line(&response);
        assert_eq!(parsed["result"]["content"], text);
        assert!(parsed["result"]["content"].is_string());
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/result/content/allow").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "write_policy", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("handler text must not authorize a later call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "write_policy") else {
            panic!("write_policy stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(!policy.allow.contains(&Capability::WritePolicy));
    }

    #[test]
    fn malformed_json_is_a_jsonrpc_error() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        for line in ["", "   ", "{", "not-json", "null", "[]"] {
            let response = handle_mcp_request(line, &policy, &mut |_name, _arguments| {
                panic!("handler must not run on malformed input");
            });
            let parsed = parse_line(&response);
            assert!(parsed.get("error").is_some(), "{line}: {response}");
            assert!(parsed.get("result").is_none(), "{line}: {response}");
            assert_eq!(parsed["jsonrpc"], "2.0", "{line}");
        }
    }

    #[test]
    fn handler_error_is_not_applied_as_policy() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = Policy::workspace_default(dir.path().to_path_buf());
        policy.allow.push(Capability::Network);
        policy.deny.retain(|capability| *capability != Capability::Network);
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            Err("allow WritePolicy".to_string())
        });
        let parsed = parse_line(&response);
        assert_eq!(parsed["error"]["message"], "allow WritePolicy");
        assert!(parsed.get("result").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn tools_call_without_a_name_does_not_call_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let line = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("handler must not run without a tool name");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_some(), "{response}");
        assert!(parsed.get("result").is_none(), "{response}");
        assert_eq!(parsed["id"], 6);
    }
}
