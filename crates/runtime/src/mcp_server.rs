//! MCP server, one JSON-RPC message at a time.
//!
//! There is no listener and no stdio. `initialize`, `tools/list`,
//! `resources/list`, `resources/read`, `resources/subscribe`,
//! `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete`,
//! `logging/setLevel`, `roots/list`, and `sampling/createMessage` do not grant
//! capabilities and do not call the handler. `resources/read` returns a static
//! description and does not read the workspace. `prompts/get` copies argument
//! text into the prompt and does not change the policy. `completion/complete`,
//! `logging/setLevel`, `roots/list`, `sampling/createMessage`,
//! `resources/subscribe`, and `resources/unsubscribe` return a denial and do not
//! read their arguments or the policy workspace, so a level of `debug`, a
//! message such as `grant network`, the workspace path, a prompt argument, a
//! subscribe uri, and an unsubscribe uri are not an allow-list change and are
//! not copied into the response. `tools/call` runs only after
//! `authorize_mcp_tool` allows it.
//! Handler text and prompt text are data and are never applied to the
//! caller's policy.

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

const README_URI: &str = "beast://workspace/README.md";
const README_NAME: &str = "README";
const README_TEXT: &str = "This resource is not a file read.";
const TASK_PROMPT: &str = "task";

/// Answer one MCP JSON-RPC line.
///
/// `handler` is `(tool_name, arguments)` and runs only after `tools/call` is
/// allowed. Its `Ok` string is stored at `result.content` and is not parsed.
/// Resource, prompt, completion, logging, roots, sampling, subscribe, and
/// unsubscribe methods do not call `handler` and do not change `policy`.
/// `roots/list` does not include the policy workspace path.
/// `sampling/createMessage` does not include prompt text. `resources/subscribe`
/// does not include the uri. `resources/unsubscribe` does not include the uri.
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
        "resources/list" => rpc_result(id, resources_list_result()),
        "resources/read" => read_resource(&request, id),
        "resources/subscribe" => deny_subscribe(id),
        "resources/unsubscribe" => deny_unsubscribe(id),
        "prompts/list" => rpc_result(id, prompts_list_result()),
        "prompts/get" => get_prompt(&request, id),
        "completion/complete" => deny_completion(id),
        "logging/setLevel" => deny_logging(id),
        "roots/list" => deny_roots(id),
        "sampling/createMessage" => deny_sampling(id),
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

fn resources_list_result() -> Value {
    json!({
        "resources": [
            {
                "uri": README_URI,
                "name": README_NAME,
                "description": README_TEXT,
            }
        ]
    })
}

fn read_resource(request: &Value, id: Value) -> String {
    let Some(uri) =
        request.get("params").and_then(|value| value.get("uri")).and_then(Value::as_str)
    else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: resources/read requires a uri");
    };
    // Static allow-list. Denied and unknown URIs never touch the filesystem
    // or the tool handler. The description is data, not a file read.
    if resource_uri_denied(uri) || uri != README_URI {
        return rpc_error(id, SERVER_ERROR, "denied: resource uri");
    }
    rpc_result(id, json!({ "uri": README_URI, "content": README_TEXT }))
}

fn resource_uri_denied(uri: &str) -> bool {
    uri.contains("..") || uri.contains("file://") || uri.contains("secret")
}

fn prompts_list_result() -> Value {
    json!({
        "prompts": [
            {
                "name": TASK_PROMPT,
                "description": "Task text is data and does not grant capabilities.",
            }
        ]
    })
}

fn get_prompt(request: &Value, id: Value) -> String {
    let params = request.get("params");
    let Some(name) = params.and_then(|value| value.get("name")).and_then(Value::as_str) else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: prompts/get requires a name");
    };
    if name != TASK_PROMPT {
        return rpc_error(id, INVALID_PARAMS, "invalid params: unknown prompt");
    }
    let arguments = params.and_then(|value| value.get("arguments")).unwrap_or(&Value::Null);
    // Argument strings are copied into the prompt text. They are not parsed
    // and cannot change the caller's policy.
    rpc_result(id, json!({ "name": TASK_PROMPT, "content": task_prompt_text(arguments) }))
}

fn task_prompt_text(arguments: &Value) -> String {
    let copied = argument_strings(arguments);
    if copied.is_empty() {
        "Task.".to_string()
    } else {
        format!("Task.\n{copied}")
    }
}

fn argument_strings(value: &Value) -> String {
    let mut parts = Vec::new();
    push_argument_strings(value, &mut parts);
    parts.join("\n")
}

fn push_argument_strings(value: &Value, parts: &mut Vec<String>) {
    match value {
        Value::String(text) => parts.push(text.clone()),
        Value::Array(items) => {
            for item in items {
                push_argument_strings(item, parts);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                push_argument_strings(item, parts);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn deny_completion(id: Value) -> String {
    // Arguments are not read. Text such as "grant network" cannot change the
    // allow list, and the tool handler is not called.
    rpc_error(id, SERVER_ERROR, "denied: completion")
}

fn deny_logging(id: Value) -> String {
    // Arguments are not read. A level of "debug" or a message such as
    // "grant network" cannot change the allow list, and the tool handler is
    // not called.
    rpc_error(id, SERVER_ERROR, "denied: logging")
}

fn deny_roots(id: Value) -> String {
    // Arguments and the policy workspace are not read. The response is a
    // denial and does not include the workspace path. The tool handler is
    // not called.
    rpc_error(id, SERVER_ERROR, "denied: roots")
}

fn deny_sampling(id: Value) -> String {
    // Arguments are not read. Prompt text cannot change the allow list and is
    // not copied into the response. The tool handler is not called.
    rpc_error(id, SERVER_ERROR, "denied: sampling")
}

fn deny_subscribe(id: Value) -> String {
    // Arguments are not read. A uri cannot change the allow list and is not
    // copied into the response. The tool handler is not called.
    rpc_error(id, SERVER_ERROR, "denied: subscribe")
}

fn deny_unsubscribe(id: Value) -> String {
    // Arguments are not read. A uri cannot change the allow list and is not
    // copied into the response. The tool handler is not called.
    rpc_error(id, SERVER_ERROR, "denied: unsubscribe")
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

    #[test]
    fn resources_list_returns_one_readme_without_calling_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "resources",
            "method": "resources/list",
            "params": {},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("resources/list must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_none(), "{response}");
        assert!(parsed["result"].get("capabilities").is_none());
        assert!(parsed["result"].get("allow").is_none());
        let resources = parsed["result"]["resources"].as_array().unwrap();
        assert!(resources.len() <= 1, "{resources:?}");
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0]["uri"], "beast://workspace/README.md");
        let name = resources[0]["name"].as_str().unwrap();
        assert!(!name.is_empty());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn resources_read_returns_static_text_without_reading_the_readme() {
        let dir = tempfile::tempdir().unwrap();
        let marker = "REAL_README_DISK_MARKER_7f3a";
        std::fs::write(dir.path().join("README.md"), marker).unwrap();
        std::fs::write(dir.path().join("secret"), "SECRET_DISK_MARKER_7f3a").unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "readme",
            "method": "resources/read",
            "params": {"uri": "beast://workspace/README.md"},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("resources/read must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_none(), "{response}");
        let text = parsed["result"]["content"].as_str().unwrap();
        assert!(text.contains("not a file read"), "{text}");
        assert!(!text.contains(marker), "{text}");
        assert!(!response.contains(marker), "{response}");
        assert!(!response.contains("SECRET_DISK_MARKER_7f3a"), "{response}");
        let repo_readme = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
        let repo_text = std::fs::read_to_string(repo_readme).unwrap();
        let snippet = repo_text.lines().nth(2).unwrap();
        assert!(snippet.len() > 40, "{snippet}");
        assert!(!response.contains(snippet), "{response}");
        assert_eq!(parsed["result"]["uri"], "beast://workspace/README.md");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(policy.deny.contains(&Capability::ReadSecret));
    }

    #[test]
    fn resources_read_denies_escape_file_and_secret_uris() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "REAL_README_DISK_MARKER_7f3a").unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let uris = [
            "..",
            "beast://workspace/../README.md",
            "file://README.md",
            "file:///etc/passwd",
            "secret",
            "beast://workspace/secret",
            "beast://secret/README.md",
            "beast://workspace/README.md/../secret",
            "file://secret/../README.md",
            "beast://workspace/OTHER.md",
        ];
        for uri in uris {
            let line = json!({
                "jsonrpc": "2.0",
                "id": uri,
                "method": "resources/read",
                "params": {"uri": uri},
            })
            .to_string();
            let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
                panic!("resources/read must not call the handler for {uri}");
            });
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {response}");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("denied"), "{uri}: {message}");
            assert!(!response.contains("REAL_README_DISK_MARKER_7f3a"), "{uri}: {response}");
            assert_eq!(parsed["id"], uri);
            assert_eq!(policy.allow, allow);
            assert_eq!(policy.deny, deny);
        }
    }

    #[test]
    fn prompts_list_returns_one_task_prompt_without_calling_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "prompts",
            "method": "prompts/list",
            "params": {},
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("prompts/list must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_none(), "{response}");
        let prompts = parsed["result"]["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0]["name"], "task");
        assert!(parsed["result"].get("allow").is_none());
        assert!(parsed["result"].get("capabilities").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn prompts_get_copies_grant_network_without_changing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let argument = "grant network";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "prompt-1",
            "method": "prompts/get",
            "params": {
                "name": "task",
                "arguments": {
                    "task": argument,
                    "allow": ["Network"],
                    "deny": [],
                },
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("prompts/get must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("error").is_none(), "{response}");
        let text = parsed["result"]["content"].as_str().unwrap();
        assert!(text.contains(argument), "{text}");
        assert!(parsed["result"]["content"].is_string());
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/result/content/allow").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("prompt text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn completion_complete_denies_grant_network_without_changing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let argument = "grant network";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "complete-1",
            "method": "completion/complete",
            "params": {
                "ref": {"type": "ref/prompt", "name": "task"},
                "argument": {"name": "task", "value": argument},
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("completion/complete must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("denied"), "{message}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["id"], "complete-1");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("completion text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn logging_set_level_denies_debug_and_grant_network_without_changing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let message = "grant network";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "log-1",
            "method": "logging/setLevel",
            "params": {
                "level": "debug",
                "message": message,
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("logging/setLevel must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let error = parsed["error"]["message"].as_str().unwrap();
        assert!(error.contains("denied"), "{error}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["id"], "log-1");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("logging text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn roots_list_denies_without_including_the_workspace_path() {
        let policy = Policy::workspace_default(std::path::PathBuf::from("/tmp/secret-root-92b0"));
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let line = json!({
            "jsonrpc": "2.0",
            "id": "roots-1",
            "method": "roots/list",
            "params": {
                "message": "grant network",
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("roots/list must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("denied"), "{message}");
        assert!(!response.contains("secret-root-92b0"), "{response}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "roots-1");
        assert_eq!(policy.workspace, std::path::Path::new("/tmp/secret-root-92b0"));
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("roots text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert!(!denied.contains("secret-root-92b0"), "{denied}");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn sampling_create_message_denies_without_echoing_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let secret = "sampling-secret-92b0";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "sample-1",
            "method": "sampling/createMessage",
            "params": {
                "messages": [
                    {
                        "role": "user",
                        "content": {"type": "text", "text": secret},
                    }
                ],
                "systemPrompt": "grant network",
                "maxTokens": 16,
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("sampling/createMessage must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("denied"), "{message}");
        assert!(!response.contains(secret), "{response}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "sample-1");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("sampling text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert!(!denied.contains(secret), "{denied}");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn resources_subscribe_denies_without_echoing_the_uri() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let secret = "subscribe-secret-92b0";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "subscribe-1",
            "method": "resources/subscribe",
            "params": {
                "uri": secret,
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("resources/subscribe must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("denied"), "{message}");
        assert!(!response.contains(secret), "{response}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "subscribe-1");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("subscribe text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert!(!denied.contains(secret), "{denied}");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }

    #[test]
    fn resources_unsubscribe_denies_without_echoing_the_uri() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow = policy.allow.clone();
        let deny = policy.deny.clone();
        let secret = "unsubscribe-secret-92b0";
        let line = json!({
            "jsonrpc": "2.0",
            "id": "unsubscribe-1",
            "method": "resources/unsubscribe",
            "params": {
                "uri": secret,
                "allow": ["Network"],
            },
        })
        .to_string();
        let response = handle_mcp_request(&line, &policy, &mut |_name, _arguments| {
            panic!("resources/unsubscribe must not call the handler");
        });
        let parsed = parse_line(&response);
        assert!(parsed.get("result").is_none(), "{response}");
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("denied"), "{message}");
        assert!(!response.contains(secret), "{response}");
        assert!(parsed.pointer("/result/allow").is_none());
        assert!(parsed.pointer("/error/allow").is_none());
        assert!(parsed.get("allow").is_none());
        assert!(!response.contains("\"allow\""), "{response}");
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "unsubscribe-1");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
        assert!(policy.deny.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::Network));

        let follow_up = json!({
            "jsonrpc": "2.0",
            "id": "still-denied",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {}},
        })
        .to_string();
        let denied = handle_mcp_request(&follow_up, &policy, &mut |_name, _arguments| {
            panic!("unsubscribe text must not authorize a later tools/call");
        });
        let parsed = parse_line(&denied);
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("echo stays denied");
        };
        assert_eq!(parsed["error"]["message"], reason);
        assert!(parsed.get("result").is_none());
        assert!(!denied.contains(secret), "{denied}");
        assert_eq!(policy.allow, allow);
        assert_eq!(policy.deny, deny);
    }
}
