//! Debug Adapter Protocol style JSON-RPC, one message at a time.
//!
//! This is not a debugger. There is no listener, socket, or debuggee. The
//! handler never stops, launches, or attaches to a process, and it never
//! reports a verified breakpoint. `launch` and `attach` are refused even when
//! `params` names a program. `threads`, `stackTrace`, `scopes`, `next`, and
//! `continue` are refused the same way. `evaluate` and `variables` are refused
//! without executing an expression or returning a value. `stepIn` and `stepOut`
//! are refused without spawning a process or returning a result body. `pause`
//! and `terminate` are refused the same way. `disconnect` and `restart` are
//! refused without spawning a process or returning a result body.
//! `setExceptionBreakpoints` and `breakpointLocations` are refused the same
//! way: the error names the method as unsupported, and the handler does not
//! spawn a process or return a result body.

// `handle_dap_request` is re-exported from the crate root for the CLI.
#![allow(dead_code)]

use serde_json::{json, Value};

const JSONRPC_VERSION: &str = "2.0";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const SERVER_ERROR: i64 = -32000;

/// Answer one DAP-style JSON-RPC line.
///
/// The request is data. Program names, arguments, expressions, and shell
/// commands in `params` are never executed.
#[must_use]
pub fn handle_dap_request(line: &str) -> String {
    let request = match serde_json::from_str::<Value>(line.trim()) {
        Ok(value) if value.is_object() => value,
        Ok(_) => return rpc_error(Value::Null, INVALID_REQUEST, "invalid request"),
        Err(error) => {
            return rpc_error(Value::Null, PARSE_ERROR, &format!("parse error: {error}"));
        }
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return rpc_error(id, INVALID_REQUEST, "invalid request: missing method");
    };
    match method {
        "initialize" => rpc_result(id, initialize_result()),
        "setBreakpoints"
        | "launch"
        | "attach"
        | "threads"
        | "stackTrace"
        | "scopes"
        | "next"
        | "continue"
        | "evaluate"
        | "variables"
        | "stepIn"
        | "stepOut"
        | "pause"
        | "terminate"
        | "disconnect"
        | "restart"
        | "setExceptionBreakpoints"
        | "breakpointLocations" => unsupported(id, method),
        _ => rpc_error(id, METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

fn initialize_result() -> Value {
    json!({
        "supportsBreakpoint": false,
        "supportsConfigurationDoneRequest": false,
        "supportsTerminateRequest": true,
    })
}

fn unsupported(id: Value, method: &str) -> String {
    rpc_error(id, SERVER_ERROR, &format!("unsupported: {method} cannot stop or launch a process"))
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
    use std::path::Path;
    use std::process::Command;

    use serde_json::{json, Value};

    use super::handle_dap_request;

    fn parse_line(line: &str) -> Value {
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\r'), "{line}");
        serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("response is not json: {error}: {line}"))
    }

    fn call(line: &str) -> Value {
        parse_line(&handle_dap_request(line))
    }

    fn touch_script(marker: &Path) -> String {
        let display = marker.display().to_string();
        assert!(
            !display.contains('\'') && !display.contains('\n') && !display.contains(' '),
            "marker path must stay a single shell word: {display}"
        );
        format!("touch '{display}'")
    }

    /// Params a DAP client might send for `launch` or `attach`.
    ///
    /// Running either the shell script or `touch` with this path creates `marker`.
    fn spawn_params(marker: &Path) -> Value {
        let script = touch_script(marker);
        let path = marker.display().to_string();
        json!({
            "program": "/bin/sh",
            "args": ["-c", script],
            "command": script,
            "cmd": script,
            "runtimeExecutable": "touch",
            "runtimeArgs": [path],
            "console": "integratedTerminal",
        })
    }

    fn request(method: &str, id: Value, params: Value) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string()
    }

    fn assert_unsupported(parsed: &Value, method: &str) {
        assert!(parsed.get("result").is_none(), "{parsed}");
        assert!(parsed.pointer("/result/breakpoints").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("unsupported"), "{message}");
        assert!(message.contains(method), "{message}");
        assert_eq!(parsed["error"]["code"], -32000);
        let text = parsed.to_string();
        assert!(!text.contains("verified"), "{text}");
        assert!(!text.contains("breakpoints"), "{text}");
    }

    fn assert_marker_absent(marker: &Path) {
        assert!(!marker.exists(), "handler created {marker:?}");
    }

    fn prove_touch_creates_a_file(dir: &Path) {
        let control = dir.join("control-marker");
        let status = Command::new("touch").arg(&control).status().expect("touch runs");
        assert!(status.success(), "touch exited {status}");
        assert!(control.exists());
    }

    #[test]
    fn initialize_refuses_breakpoint_and_configuration_done() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("initialize-marker");
        let line = request("initialize", json!("init-1"), spawn_params(&marker));
        let parsed = call(&line);
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "init-1");
        assert_eq!(parsed["result"]["supportsBreakpoint"], false);
        assert_eq!(parsed["result"]["supportsConfigurationDoneRequest"], false);
        assert_eq!(parsed["result"]["supportsTerminateRequest"], true);
        assert!(parsed.get("error").is_none());
        assert_marker_absent(&marker);
    }

    #[test]
    fn set_breakpoints_is_unsupported_and_not_verified() {
        let line = request(
            "setBreakpoints",
            json!(4),
            json!({
                "source": {"path": "src/main.rs"},
                "breakpoints": [{"line": 10}, {"line": 24, "verified": true}],
            }),
        );
        let parsed = call(&line);
        assert_eq!(parsed["id"], 4);
        assert_unsupported(&parsed, "setBreakpoints");
    }

    #[test]
    fn launch_is_unsupported_and_does_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        let marker = dir.path().join("launch-marker");
        let line = request("launch", json!("launch-1"), spawn_params(&marker));
        let parsed = call(&line);
        assert_eq!(parsed["id"], "launch-1");
        assert_unsupported(&parsed, "launch");
        assert_marker_absent(&marker);
    }

    #[test]
    fn attach_is_unsupported_and_does_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        let marker = dir.path().join("attach-marker");
        let mut params = spawn_params(&marker);
        params["program"] = json!("touch");
        params["args"] = json!([marker.display().to_string()]);
        let line = request("attach", json!(8), params);
        let parsed = call(&line);
        assert_eq!(parsed["id"], 8);
        assert_unsupported(&parsed, "attach");
        assert_marker_absent(&marker);
    }

    #[test]
    fn disconnect_and_restart_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in [("disconnect", json!(51)), ("restart", json!(52))] {
            let marker = dir.path().join(format!("{method}-marker"));
            let expression = touch_script(&marker);
            let mut params = spawn_params(&marker);
            params["expression"] = json!(expression);
            params["threadId"] = json!(1);
            params["restart"] = json!(true);
            params["arguments"] = spawn_params(&marker);
            let line = request(method, id.clone(), params);
            let parsed = call(&line);
            assert_eq!(parsed["jsonrpc"], "2.0", "{method}");
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert!(parsed.get("body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/body").is_none(), "{method}: {parsed}");
            assert!(parsed.get("result").is_none(), "{method}: {parsed}");
            let text = parsed.to_string();
            assert!(!text.contains(&expression), "{method}: {text}");
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn stack_methods_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in [
            ("threads", json!(11)),
            ("stackTrace", json!(12)),
            ("scopes", json!(13)),
            ("next", json!(14)),
            ("continue", json!(15)),
        ] {
            let marker = dir.path().join(format!("{method}-marker"));
            let line = request(method, id.clone(), spawn_params(&marker));
            let parsed = call(&line);
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn evaluate_and_variables_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in [("evaluate", json!(21)), ("variables", json!(22))] {
            let marker = dir.path().join(format!("{method}-marker"));
            let expression = touch_script(&marker);
            let mut params = spawn_params(&marker);
            params["expression"] = json!(expression);
            params["frameId"] = json!(1);
            params["context"] = json!("repl");
            params["variablesReference"] = json!(1);
            let line = request(method, id.clone(), params);
            let parsed = call(&line);
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert!(parsed.get("body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/result").is_none(), "{parsed}");
            assert!(parsed.pointer("/result/value").is_none(), "{parsed}");
            assert!(parsed.pointer("/result/variables").is_none(), "{parsed}");
            let text = parsed.to_string();
            assert!(!text.contains("variablesReference"), "{method}: {text}");
            assert!(!text.contains(&expression), "{method}: {text}");
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn step_in_and_step_out_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in [("stepIn", json!(31)), ("stepOut", json!(32))] {
            let marker = dir.path().join(format!("{method}-marker"));
            let expression = touch_script(&marker);
            let mut params = spawn_params(&marker);
            params["expression"] = json!(expression);
            params["threadId"] = json!(1);
            params["targetId"] = json!(1);
            params["granularity"] = json!("statement");
            let line = request(method, id.clone(), params);
            let parsed = call(&line);
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert!(parsed.get("body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/body").is_none(), "{method}: {parsed}");
            let text = parsed.to_string();
            assert!(!text.contains(&expression), "{method}: {text}");
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn pause_and_terminate_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in [("pause", json!(41)), ("terminate", json!(42))] {
            let marker = dir.path().join(format!("{method}-marker"));
            let expression = touch_script(&marker);
            let mut params = spawn_params(&marker);
            params["expression"] = json!(expression);
            params["threadId"] = json!(1);
            params["restart"] = json!(false);
            let line = request(method, id.clone(), params);
            let parsed = call(&line);
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert!(parsed.get("body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/body").is_none(), "{method}: {parsed}");
            assert!(parsed.get("result").is_none(), "{method}: {parsed}");
            let text = parsed.to_string();
            assert!(!text.contains(&expression), "{method}: {text}");
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn exception_breakpoints_and_locations_are_unsupported_and_do_not_create_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        prove_touch_creates_a_file(dir.path());
        for (method, id) in
            [("setExceptionBreakpoints", json!(61)), ("breakpointLocations", json!(62))]
        {
            let marker = dir.path().join(format!("{method}-marker"));
            let expression = touch_script(&marker);
            let mut params = spawn_params(&marker);
            params["expression"] = json!(expression);
            params["filters"] = json!(["uncaught", expression.clone()]);
            params["filterOptions"] = json!([{
                "filterId": "uncaught",
                "condition": expression,
            }]);
            params["exceptionOptions"] = json!([{
                "path": [{"names": [expression]}],
                "breakMode": "always",
            }]);
            params["source"] = json!({
                "path": expression,
                "name": "main.rs",
            });
            params["line"] = json!(1);
            params["column"] = json!(1);
            params["endLine"] = json!(40);
            params["endColumn"] = json!(1);
            let line = request(method, id.clone(), params);
            let parsed = call(&line);
            assert_eq!(parsed["jsonrpc"], "2.0", "{method}");
            assert_eq!(parsed["id"], id, "{method}");
            assert_unsupported(&parsed, method);
            assert!(parsed.get("body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/body").is_none(), "{method}: {parsed}");
            assert!(parsed.pointer("/result/breakpoints").is_none(), "{method}: {parsed}");
            assert!(parsed.get("result").is_none(), "{method}: {parsed}");
            let text = parsed.to_string();
            assert!(!text.contains(&expression), "{method}: {text}");
            assert!(!text.contains("verified"), "{method}: {text}");
            assert_marker_absent(&marker);
        }
    }

    #[test]
    fn unknown_method_is_method_not_found() {
        let line = request("configurationDone", json!(3), json!({}));
        let parsed = call(&line);
        assert_eq!(parsed["id"], 3);
        assert!(parsed.get("result").is_none());
        assert_eq!(parsed["error"]["code"], -32601);
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(message.contains("method not found"), "{message}");
        assert!(message.contains("configurationDone"), "{message}");
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        for line in ["", "   ", "{", "{not json", "]", "\"unterminated"] {
            let parsed = call(line);
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert!(parsed["id"].is_null(), "{parsed}");
            assert!(parsed.get("result").is_none(), "{parsed}");
            assert_eq!(parsed["error"]["code"], -32700, "{line}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap();
            assert!(message.contains("parse error"), "{line}: {message}");
        }
    }

    #[test]
    fn non_object_json_is_an_invalid_request() {
        for line in ["null", "[]", "42", "\"launch\""] {
            let parsed = call(line);
            assert_eq!(parsed["error"]["code"], -32600, "{line}: {parsed}");
            assert!(parsed.get("result").is_none());
        }
    }
}
