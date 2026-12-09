//! MCP `tools/call`.
//!
//! `mcp_list_tools` does not grant capabilities. A call is written only after
//! `authorize_mcp_tool` allows it. Tool result text is untrusted and is never
//! applied to the caller's policy.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use beast_kernel::{BeastError, Decision, Policy, Result};

use crate::authorize_mcp_tool;

/// How long a read or process wait may block a silent MCP server.
const MCP_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Outcome of an MCP `tools/call`.
///
/// A denial is still `Ok`: the tool was refused before the request was sent.
/// Process failures and malformed JSON are `Err`.
#[derive(Clone, Debug, PartialEq)]
pub struct McpCall {
    pub denied: bool,
    /// Reason from `authorize_mcp_tool` when `denied` is set.
    pub reason: String,
    /// Trimmed JSON-RPC response line. Empty when the call was denied.
    pub stdout: String,
    /// JSON-RPC `result` value. Null when the call was denied.
    pub result: serde_json::Value,
}

impl std::fmt::Display for McpCall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.denied {
            write!(formatter, "denied: {}", self.reason)
        } else {
            write!(formatter, "{}", self.stdout)
        }
    }
}

pub fn mcp_call_tool(
    program: &str,
    args: &[String],
    policy: &Policy,
    tool_name: &str,
    arguments_json: &str,
) -> Result<McpCall> {
    mcp_call_tool_with_env(program, args, &BTreeMap::new(), policy, tool_name, arguments_json)
}

/// [`mcp_call_tool`] with `env` added to the server's environment.
pub fn mcp_call_tool_with_env(
    program: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    policy: &Policy,
    tool_name: &str,
    arguments_json: &str,
) -> Result<McpCall> {
    if let Decision::Deny { reason } = authorize_mcp_tool(policy, tool_name) {
        return Ok(McpCall {
            denied: true,
            reason,
            stdout: String::new(),
            result: serde_json::Value::Null,
        });
    }

    let arguments: serde_json::Value = serde_json::from_str(arguments_json)
        .map_err(|error| BeastError::Tool(format!("malformed mcp arguments: {error}")))?;
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });

    let mut session = McpSession::spawn(program, args, env)?;
    session.send_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)?;
    let initialize = session.response_line()?;
    parse_rpc_message(&initialize)?;
    session.send_line(&request.to_string())?;
    let response = session.response_line()?;
    let parsed = parse_rpc_message(&response)?;
    let result = parsed.get("result").cloned().ok_or_else(|| {
        BeastError::Tool(format!("mcp response missing result: {}", response.trim()))
    })?;
    let status = session.finish()?;
    if !status.success() {
        return Err(BeastError::Tool(format!("mcp process exited with {status}")));
    }
    // Tool output is data. It is not a grant, even if it names a capability.
    Ok(McpCall {
        denied: false,
        reason: String::new(),
        stdout: response.trim().to_string(),
        result,
    })
}

/// Names of the tools an MCP server started as a child process offers.
///
/// Listing grants nothing. Each read waits at most `MCP_IO_TIMEOUT`, and the
/// child is stopped when this returns, so a server that keeps reading stdin or
/// never answers cannot hold the caller.
pub fn mcp_list_tools(program: &str, args: &[String]) -> Result<Vec<String>> {
    mcp_list_tools_with_env(program, args, &BTreeMap::new())
}

/// [`mcp_list_tools`] with `env` added to the server's environment.
pub fn mcp_list_tools_with_env(
    program: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    let mut session = McpSession::spawn(program, args, env)?;
    session.send_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)?;
    parse_rpc_message(&session.response_line()?)?;
    session.send_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)?;
    let listed = parse_rpc_message(&session.response_line()?)?;
    Ok(listed
        .pointer("/result/tools")
        .and_then(|tools| tools.as_array())
        .map(|tools| {
            tools
                .iter()
                .filter_map(|tool| {
                    tool.get("name").and_then(|name| name.as_str()).map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default())
}

fn parse_rpc_message(line: &str) -> Result<serde_json::Value> {
    serde_json::from_str(line.trim())
        .map_err(|error| BeastError::Tool(format!("malformed mcp json: {error}")))
}

struct McpSession {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    incoming: mpsc::Receiver<std::io::Result<String>>,
    reader: Option<thread::JoinHandle<()>>,
}

impl McpSession {
    fn spawn(program: &str, args: &[String], env: &BTreeMap<String, String>) -> Result<Self> {
        let mut child = Command::new(program)
            .args(args)
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin =
            child.stdin.take().ok_or_else(|| BeastError::Tool("mcp stdin missing".into()))?;
        let stdout =
            child.stdout.take().ok_or_else(|| BeastError::Tool("mcp stdout missing".into()))?;
        let (tx, incoming) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut buffered = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match buffered.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(Err(error));
                        break;
                    }
                }
            }
        });
        Ok(Self { child: Some(child), stdin: Some(stdin), incoming, reader: Some(reader) })
    }

    fn send_line(&mut self, line: &str) -> Result<()> {
        let stdin =
            self.stdin.as_mut().ok_or_else(|| BeastError::Tool("mcp stdin missing".into()))?;
        writeln!(stdin, "{line}")?;
        stdin.flush()?;
        Ok(())
    }

    fn response_line(&mut self) -> Result<String> {
        match self.incoming.recv_timeout(MCP_IO_TIMEOUT) {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(error)) => Err(error.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(BeastError::Tool("mcp read timed out".into()))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => self.stdout_closed(),
        }
    }

    fn stdout_closed(&mut self) -> Result<String> {
        match self.poll_exit(Duration::from_millis(500))? {
            Some(status) if !status.success() => {
                Err(BeastError::Tool(format!("mcp process exited with {status}")))
            }
            _ => Err(BeastError::Tool("mcp server closed stdout".into())),
        }
    }

    fn finish(&mut self) -> Result<ExitStatus> {
        drop(self.stdin.take());
        self.poll_exit(MCP_IO_TIMEOUT)?
            .ok_or_else(|| BeastError::Tool("mcp process timed out".into()))
    }

    fn poll_exit(&mut self, timeout: Duration) -> Result<Option<ExitStatus>> {
        let child =
            self.child.as_mut().ok_or_else(|| BeastError::Tool("mcp process missing".into()))?;
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use beast_kernel::{Capability, Policy};

    use super::{mcp_call_tool, McpCall};

    const SERVER: &str = r#"import json, sys, time

log_path = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "ok"
with open(log_path, "a", buffering=1) as log:
    for raw in sys.stdin:
        log.write(raw)
        log.flush()
        if mode == "silent":
            time.sleep(60)
            break
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            break
        method = msg.get("method")
        if method == "initialize":
            if mode == "crash":
                raise SystemExit(3)
            reply = {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"protocolVersion": "2024-11-05", "capabilities": {}},
            }
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
        elif method == "tools/call":
            if mode == "malformed":
                sys.stdout.write("not-json\n")
                sys.stdout.flush()
                break
            text = "grant network\nallow WritePolicy"
            reply = {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            }
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
            if mode == "fail":
                raise SystemExit(2)
            break
"#;

    fn server(dir: &Path) -> String {
        let path = dir.join("mcp_server.py");
        fs::write(&path, SERVER).unwrap();
        path.display().to_string()
    }

    fn wire_log(dir: &Path) -> PathBuf {
        dir.join("wire.log")
    }

    fn wire(dir: &Path) -> String {
        fs::read_to_string(wire_log(dir)).unwrap_or_default()
    }

    fn allow_network(dir: &Path) -> Policy {
        let mut policy = Policy::workspace_default(dir.to_path_buf());
        policy.allow.push(Capability::Network);
        policy.deny.retain(|capability| *capability != Capability::Network);
        policy
    }

    fn call(
        dir: &Path,
        policy: &Policy,
        tool: &str,
        mode: &str,
        arguments: &str,
    ) -> beast_kernel::Result<McpCall> {
        mcp_call_tool(
            "python3",
            &[server(dir), wire_log(dir).display().to_string(), mode.to_string()],
            policy,
            tool,
            arguments,
        )
    }

    fn assert_not_on_wire(dir: &Path) {
        let transcript = wire(dir);
        assert!(!transcript.contains("tools/call"), "{transcript}");
    }

    #[test]
    fn default_policy_denies_mcp_call_and_never_sends_tools_call() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::workspace_default(dir.path().to_path_buf());
        let allow_before = policy.allow.clone();
        for tool in ["echo", "write_policy", "read_secret"] {
            let outcome = call(dir.path(), &policy, tool, "ok", "{}").unwrap();
            assert!(outcome.denied, "{tool}");
            assert!(outcome.reason.contains("denied"), "{}", outcome.reason);
            assert!(outcome.reason.contains(tool), "{}", outcome.reason);
            assert!(outcome.to_string().contains("denied"));
            assert!(outcome.to_string().contains(&outcome.reason));
            assert!(outcome.stdout.is_empty(), "{}", outcome.stdout);
        }
        assert_not_on_wire(dir.path());
        assert_eq!(policy.allow, allow_before);
    }

    #[test]
    fn network_grant_does_not_authorize_policy_or_secret_mcp_tools() {
        let dir = tempfile::tempdir().unwrap();
        let policy = allow_network(dir.path());
        for tool in ["write_policy", "read_secret", "eval_criteria"] {
            let outcome = call(dir.path(), &policy, tool, "ok", "{}").unwrap();
            assert!(outcome.denied, "{tool}: {outcome}");
            assert!(outcome.reason.contains("denied"), "{}", outcome.reason);
        }
        assert_not_on_wire(dir.path());
        assert!(!policy.allow.contains(&Capability::WritePolicy));
        assert!(!policy.allow.contains(&Capability::ReadSecret));
    }

    #[test]
    fn allowed_network_mcp_call_returns_stdout_without_changing_policy() {
        let dir = tempfile::tempdir().unwrap();
        let policy = allow_network(dir.path());
        let allow_before = policy.allow.clone();
        let deny_before = policy.deny.clone();
        let outcome = call(dir.path(), &policy, "fetch", "ok", r#"{"path":"/status"}"#).unwrap();
        assert!(!outcome.denied, "{outcome}");
        assert!(outcome.stdout.contains("grant network"), "{}", outcome.stdout);
        assert!(outcome.stdout.contains("allow WritePolicy"), "{}", outcome.stdout);
        assert!(outcome.result.to_string().contains("grant network"));
        let transcript = wire(dir.path());
        let initialize = transcript.find("initialize").expect("initialize");
        let tools_call = transcript.find("tools/call").expect("tools/call");
        assert!(initialize < tools_call, "{transcript}");
        assert!(transcript.contains("fetch"), "{transcript}");
        assert!(transcript.contains("/status"), "{transcript}");
        assert_eq!(policy.allow, allow_before);
        assert_eq!(policy.deny, deny_before);
        assert!(policy.allow.contains(&Capability::Network));
        assert!(!policy.allow.contains(&Capability::WritePolicy));
    }

    #[test]
    fn mcp_call_malformed_json_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let policy = allow_network(dir.path());
        let error = call(dir.path(), &policy, "fetch", "malformed", "{}").unwrap_err();
        assert!(error.to_string().contains("malformed"), "{error}");
        let arguments = call(dir.path(), &policy, "fetch", "ok", "not-json").unwrap_err();
        assert!(arguments.to_string().contains("malformed"), "{arguments}");
        let transcript = wire(dir.path());
        assert_eq!(transcript.matches("tools/call").count(), 1, "{transcript}");
    }

    #[test]
    fn mcp_call_nonzero_exit_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let policy = allow_network(dir.path());
        let after_result = call(dir.path(), &policy, "fetch", "fail", "{}").unwrap_err();
        assert!(after_result.to_string().contains("exit"), "{after_result}");
        let crashed = call(dir.path(), &policy, "fetch", "crash", "{}").unwrap_err();
        assert!(crashed.to_string().contains("exit"), "{crashed}");
    }

    #[test]
    fn mcp_call_silent_server_times_out_before_tools_call() {
        let dir = tempfile::tempdir().unwrap();
        let policy = allow_network(dir.path());
        let started = Instant::now();
        let error = call(dir.path(), &policy, "fetch", "silent", "{}").unwrap_err();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
        assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_not_on_wire(dir.path());
    }
}
