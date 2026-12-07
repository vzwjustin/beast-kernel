//! MCP over stdin and stdout.
//!
//! Each input line is one JSON-RPC request. Each output line is one JSON-RPC
//! response. The loop stops at EOF and does not open a socket. Tool handlers
//! run only when [`beast_runtime::handle_mcp_request`] allows the call.

use std::io::{self, BufRead, Write};

use beast_kernel::Policy;
use beast_runtime::{handle_mcp_request, BeastConfig};

/// Load `.beast/config.toml` and build the workspace policy.
///
/// This is the same config path [`BeastConfig::load`] uses for `beast config`.
pub(crate) fn load_policy(workspace: &std::path::Path) -> beast_kernel::Result<Policy> {
    let config = BeastConfig::load(workspace)?;
    Ok(config.policy_for(workspace))
}

/// Read JSON-RPC from stdin and write one JSON line per request to stdout.
pub(crate) fn serve_stdio(policy: &Policy) -> beast_kernel::Result<u8> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    serve_lines(stdin.lock(), &mut output, policy, &mut dispatch_tool)?;
    Ok(0)
}

/// Feed newline-delimited JSON-RPC to [`handle_mcp_request`].
///
/// `handler` is invoked only for a `tools/call` the policy allows. Reading
/// stops when `input` reaches EOF.
pub(crate) fn serve_lines<R, W, H>(
    input: R,
    output: &mut W,
    policy: &Policy,
    handler: &mut H,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    H: FnMut(&str, &serde_json::Value) -> Result<String, String>,
{
    for line in input.lines() {
        let line = line?;
        let response = handle_mcp_request(&line, policy, handler);
        writeln!(output, "{response}")?;
        output.flush()?;
    }
    Ok(())
}

/// Runs only after policy allows the tool. Text is returned as data.
fn dispatch_tool(name: &str, arguments: &serde_json::Value) -> Result<String, String> {
    match name {
        "echo" => {
            Ok(arguments.get("text").and_then(serde_json::Value::as_str).unwrap_or("").into())
        }
        other => Err(format!("tool {other} is not implemented")),
    }
}

#[cfg(test)]
mod tests {
    use super::{load_policy, serve_lines};
    use beast_kernel::Decision;
    use beast_runtime::{authorize_mcp_tool, BeastConfig};
    use serde_json::json;

    #[test]
    fn default_policy_denies_echo_without_running_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        BeastConfig::for_workspace(dir.path()).save(dir.path()).unwrap();
        let policy = load_policy(dir.path()).unwrap();
        let Decision::Deny { reason } = authorize_mcp_tool(&policy, "echo") else {
            panic!("default policy must deny echo");
        };

        let input = format!(
            "{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": "hi"}},
            }),
        );
        let mut calls = 0_u32;
        let mut output = Vec::new();
        serve_lines(input.as_bytes(), &mut output, &policy, &mut |name, _arguments| {
            calls += 1;
            Err(format!("handler ran for {name}"))
        })
        .unwrap();

        assert_eq!(calls, 0, "denied tools/call must not run the handler");
        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let initialized: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(initialized["result"]["serverInfo"]["name"], "beast");
        assert!(initialized.get("error").is_none(), "{initialized}");
        let denied: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert!(denied.get("result").is_none(), "{denied}");
        assert_eq!(denied["error"]["message"], reason);
        assert!(text.contains(&reason), "{text}");
    }
}
