//! `beast lsp` driven as an editor would: the real binary, stdio pipes, and
//! `Content-Length` framed JSON-RPC, against a temporary workspace with Rust,
//! Python and TypeScript files.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const RUST: &str = "pub fn helper(a: i32) -> i32 {\n    a + 1\n}\n\npub struct Widget {\n    pub size: i32,\n}\n\npub fn caller() {\n    let s = \"\u{1F600}\"; helper(2);\n    let _ = helper(3);\n}\n";
const PYTHON: &str = "def helper(x):\n    return x\n\n\nclass Widget:\n    def total(self):\n        return helper(1)\n";
const TYPESCRIPT: &str = "export function helper(x: number): number {\n  return x;\n}\nexport const widget = helper(4);\n";

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    replies: Receiver<Value>,
    next_id: i64,
    root: PathBuf,
}

impl Client {
    fn spawn(workspace: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
            .arg("--workspace")
            .arg(workspace)
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("beast binary");
        let stdin = child.stdin.take();
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let (sender, replies) = mpsc::channel();
        std::thread::spawn(move || {
            while let Some(message) = read_frame(&mut stdout) {
                if sender.send(message).is_err() {
                    break;
                }
            }
        });
        Self { child, stdin, replies, next_id: 0, root: workspace.canonicalize().unwrap() }
    }

    fn send(&mut self, message: &Value) {
        let body = message.to_string();
        let stdin = self.stdin.as_mut().expect("stdin open");
        write!(stdin, "Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    /// Send a request and wait for the reply that carries its id.
    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let reply = self
                .replies
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|_| panic!("no reply to {method}"));
            if reply["id"] == id {
                assert_eq!(reply["jsonrpc"], "2.0");
                return reply;
            }
        }
    }

    fn uri(&self, relative: &str) -> String {
        format!("file://{}/{relative}", self.root.display())
    }

    fn at(&self, relative: &str, line: u64, character: u64) -> Value {
        json!({
            "textDocument": { "uri": self.uri(relative) },
            "position": { "line": line, "character": character },
        })
    }

    fn initialize(&mut self) -> Value {
        let reply = self.request(
            "initialize",
            json!({ "processId": null, "rootUri": "file:///nowhere", "capabilities": {} }),
        );
        self.notify("initialized", json!({}));
        reply
    }

    /// Close stdin and return the exit code once the process stops.
    fn finish(mut self) -> Option<i32> {
        drop(self.stdin.take());
        let start = Instant::now();
        loop {
            match self.child.try_wait().expect("try_wait") {
                Some(status) => return status.code(),
                None if start.elapsed() > Duration::from_secs(10) => {
                    let _ = self.child.kill();
                    panic!("beast lsp did not stop");
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    fn shutdown_and_exit(mut self) -> Option<i32> {
        let reply = self.request("shutdown", Value::Null);
        assert!(reply["result"].is_null() && reply.get("error").is_none(), "{reply}");
        self.notify("exit", Value::Null);
        self.finish()
    }
}

fn read_frame(reader: &mut impl BufRead) -> Option<Value> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.parse::<usize>().ok();
        }
    }
    let mut body = vec![0; length?];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in
        [("src/lib.rs", RUST), ("app/calc.py", PYTHON), ("web/index.ts", TYPESCRIPT)]
    {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    dir
}

fn snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                files.push((name, fs::read(&path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

fn range(line: u64, start: u64, end: u64) -> Value {
    json!({
        "start": { "line": line, "character": start },
        "end": { "line": line, "character": end },
    })
}

fn locations(reply: &Value) -> Vec<(String, Value)> {
    assert!(reply.get("error").is_none(), "{reply}");
    reply["result"]
        .as_array()
        .unwrap_or_else(|| panic!("not a list: {reply}"))
        .iter()
        .map(|item| (item["uri"].as_str().unwrap().to_string(), item["range"].clone()))
        .collect()
}

#[test]
fn initialize_advertises_what_the_server_answers_and_nothing_else() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    let reply = client.initialize();
    let result = &reply["result"];
    assert_eq!(result["serverInfo"]["name"], "beast");
    let capabilities = result["capabilities"].as_object().unwrap();
    for key in [
        "documentSymbolProvider",
        "workspaceSymbolProvider",
        "definitionProvider",
        "referencesProvider",
        "hoverProvider",
    ] {
        assert_eq!(capabilities[key], json!(true), "{key}");
    }
    assert_eq!(capabilities["positionEncoding"], "utf-16");
    for key in [
        "completionProvider",
        "renameProvider",
        "diagnosticProvider",
        "textDocumentSync",
        "codeActionProvider",
        "documentHighlightProvider",
    ] {
        assert!(!capabilities.contains_key(key), "{key} is advertised but not implemented");
    }
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn definition_finds_the_definition_in_the_cursors_language() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    client.initialize();

    // Line 9 holds an emoji before the call: `helper` is UTF-16 columns
    // 18..24 there, and bytes 20..26. Column 20 is inside it by UTF-16 only.
    let reply = client.request("textDocument/definition", client.at("src/lib.rs", 9, 20));
    assert_eq!(locations(&reply), [(client.uri("src/lib.rs"), range(0, 7, 13))]);

    let reply = client.request("textDocument/definition", client.at("app/calc.py", 6, 17));
    assert_eq!(locations(&reply), [(client.uri("app/calc.py"), range(0, 4, 10))]);

    let reply = client.request("textDocument/definition", client.at("web/index.ts", 3, 24));
    assert_eq!(locations(&reply), [(client.uri("web/index.ts"), range(0, 16, 22))]);

    // A class defined in one language is not found from another's identifier.
    let reply = client.request("textDocument/definition", client.at("app/calc.py", 4, 8));
    assert_eq!(locations(&reply), [(client.uri("app/calc.py"), range(4, 6, 12))]);
    let reply = client.request("textDocument/definition", client.at("src/lib.rs", 4, 12));
    assert_eq!(locations(&reply), [(client.uri("src/lib.rs"), range(4, 11, 17))]);

    // Whitespace and a position past the end of the file name no symbol.
    let reply = client.request("textDocument/definition", client.at("src/lib.rs", 1, 0));
    assert_eq!(reply["result"], json!([]));
    let reply = client.request("textDocument/definition", client.at("src/lib.rs", 99, 0));
    assert_eq!(reply["result"], json!([]));
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn references_return_the_recorded_call_sites_with_utf16_columns() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    client.initialize();

    let mut params = client.at("src/lib.rs", 0, 9);
    params["context"] = json!({ "includeDeclaration": false });
    let reply = client.request("textDocument/references", params.clone());
    assert_eq!(
        locations(&reply),
        [
            (client.uri("src/lib.rs"), range(9, 18, 24)),
            (client.uri("src/lib.rs"), range(10, 12, 18)),
        ]
    );

    params["context"] = json!({ "includeDeclaration": true });
    let reply = client.request("textDocument/references", params);
    let found = locations(&reply);
    assert_eq!(found.len(), 3, "{reply}");
    assert_eq!(found[0], (client.uri("src/lib.rs"), range(0, 7, 13)));

    let mut params = client.at("app/calc.py", 0, 5);
    params["context"] = json!({ "includeDeclaration": false });
    let reply = client.request("textDocument/references", params);
    assert_eq!(locations(&reply), [(client.uri("app/calc.py"), range(6, 15, 21))]);

    let mut params = client.at("web/index.ts", 0, 18);
    params["context"] = json!({ "includeDeclaration": false });
    let reply = client.request("textDocument/references", params);
    assert_eq!(locations(&reply), [(client.uri("web/index.ts"), range(3, 22, 28))]);
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn hover_shows_the_signature_and_the_file_location() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    client.initialize();

    let reply = client.request("textDocument/hover", client.at("src/lib.rs", 10, 14));
    let value = reply["result"]["contents"]["value"].as_str().unwrap();
    assert_eq!(reply["result"]["contents"]["kind"], "markdown");
    assert!(value.contains("```rust\npub fn helper(a: i32) -> i32\n```"), "{value}");
    assert!(value.contains("src/lib.rs:1"), "{value}");
    assert_eq!(reply["result"]["range"], range(10, 12, 18));

    let reply = client.request("textDocument/hover", client.at("app/calc.py", 6, 17));
    let value = reply["result"]["contents"]["value"].as_str().unwrap();
    assert!(value.contains("```python\ndef helper(x):\n```"), "{value}");
    assert!(value.contains("app/calc.py:1"), "{value}");

    let reply = client.request("textDocument/hover", client.at("web/index.ts", 3, 24));
    let value = reply["result"]["contents"]["value"].as_str().unwrap();
    assert!(value.contains("export function helper(x: number): number"), "{value}");
    assert!(value.contains("web/index.ts:1"), "{value}");

    let reply = client.request("textDocument/hover", client.at("src/lib.rs", 1, 0));
    assert!(reply["result"].is_null() && reply.get("error").is_none(), "{reply}");
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn symbols_come_from_the_index_for_all_three_languages() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    client.initialize();

    let reply = client.request("workspace/symbol", json!({ "query": "widget" }));
    let items = reply["result"].as_array().unwrap();
    let find = |container: &str| {
        items
            .iter()
            .find(|item| item["containerName"] == container && item["name"] == "Widget")
            .unwrap_or_else(|| panic!("no Widget in {container}: {reply}"))
    };
    let rust = find("src/lib.rs");
    assert_eq!(rust["kind"], 23, "struct");
    assert_eq!(rust["location"]["uri"], client.uri("src/lib.rs"));
    assert_eq!(rust["location"]["range"], range(4, 11, 17));
    let python = find("app/calc.py");
    assert_eq!(python["kind"], 5, "class");
    assert_eq!(python["location"]["range"], range(4, 6, 12));

    let reply = client.request("workspace/symbol", json!({ "query": "no_such_name" }));
    assert_eq!(reply["result"], json!([]));

    let reply = client.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": client.uri("src/lib.rs") } }),
    );
    let names: Vec<&str> =
        reply["result"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["helper", "Widget", "caller"], "{reply}");
    let reply = client.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": client.uri("web/index.ts") } }),
    );
    assert!(reply["result"].as_array().unwrap().iter().any(|s| s["name"] == "helper"), "{reply}");
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn files_outside_the_workspace_are_refused_and_nothing_is_written() {
    let dir = workspace();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.rs");
    fs::write(&secret, "pub fn zz_outside_marker() {}\n").unwrap();
    fs::create_dir(dir.path().join("src/deep")).unwrap();
    std::os::unix::fs::symlink(&secret, dir.path().join("src/link.rs")).unwrap();
    let before = snapshot(dir.path());
    let outside_before = snapshot(outside.path());

    let mut client = Client::spawn(dir.path());
    client.initialize();
    let uris = [
        format!("file://{}", secret.display()),
        format!("file://{}/src/deep/../../../{}", dir.path().display(), "secret.rs"),
        format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
        client.uri("src/link.rs"),
    ];
    for method in [
        "textDocument/documentSymbol",
        "textDocument/definition",
        "textDocument/references",
        "textDocument/hover",
    ] {
        for uri in &uris {
            let reply = client.request(
                method,
                json!({
                    "textDocument": { "uri": uri },
                    "position": { "line": 0, "character": 8 },
                }),
            );
            assert!(reply.get("result").is_none(), "{method} {uri}: {reply}");
            assert_eq!(reply["error"]["code"], -32602, "{method} {uri}: {reply}");
            assert!(
                reply["error"]["message"].as_str().unwrap().contains("outside workspace"),
                "{method} {uri}: {reply}"
            );
            assert!(!reply.to_string().contains("zz_outside_marker"), "{reply}");
        }
    }
    let reply = client.request("workspace/symbol", json!({ "query": "zz_outside_marker" }));
    assert_eq!(reply["result"], json!([]));
    assert_eq!(client.shutdown_and_exit(), Some(0));

    assert_eq!(snapshot(dir.path()), before, "the workspace changed");
    assert_eq!(snapshot(outside.path()), outside_before, "the outside tree changed");
}

#[test]
fn unsupported_requests_are_json_rpc_errors_and_unknown_notifications_are_ignored() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());

    let early = client.request("workspace/symbol", json!({ "query": "helper" }));
    assert_eq!(early["error"]["code"], -32002, "{early}");
    client.initialize();
    let again = client.request("initialize", json!({}));
    assert_eq!(again["error"]["code"], -32600, "{again}");

    client.notify("textDocument/didOpen", json!({ "textDocument": { "uri": "file:///x" } }));
    client.notify("$/cancelRequest", json!({ "id": 1 }));
    for method in [
        "textDocument/completion",
        "textDocument/rename",
        "textDocument/documentHighlight",
        "textDocument/diagnostic",
        "textDocument/formatting",
    ] {
        let reply = client.request(method, client.at("src/lib.rs", 0, 8));
        assert!(reply.get("result").is_none(), "{method}: {reply}");
        assert_eq!(reply["error"]["code"], -32601, "{method}: {reply}");
        assert!(reply["error"]["message"].as_str().unwrap().contains(method), "{reply}");
    }
    let missing = client.request("textDocument/hover", json!({ "textDocument": {} }));
    assert_eq!(missing["error"]["code"], -32602, "{missing}");
    let no_column = client.request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": client.uri("src/lib.rs") }, "position": { "line": 0 } }),
    );
    assert_eq!(no_column["error"]["code"], -32602, "{no_column}");
    assert_eq!(client.shutdown_and_exit(), Some(0));
}

#[test]
fn exit_code_follows_shutdown() {
    let dir = workspace();
    let mut client = Client::spawn(dir.path());
    client.initialize();
    client.notify("exit", Value::Null);
    assert_eq!(client.finish(), Some(1), "exit without shutdown");

    let mut client = Client::spawn(dir.path());
    client.initialize();
    assert_eq!(client.finish(), Some(1), "end of input without shutdown");

    let mut client = Client::spawn(dir.path());
    client.initialize();
    let reply = client.request("shutdown", Value::Null);
    assert!(reply["result"].is_null(), "{reply}");
    let after = client.request("textDocument/hover", client.at("src/lib.rs", 0, 8));
    assert_eq!(after["error"]["code"], -32600, "{after}");
    client.notify("exit", Value::Null);
    assert_eq!(client.finish(), Some(0));
}

#[test]
fn a_stream_without_content_length_ends_the_server_with_an_error() {
    let dir = workspace();
    let mut child = Command::new(env!("CARGO_BIN_EXE_beast"))
        .arg("--workspace")
        .arg(dir.path())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("beast binary");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "{}", String::from_utf8_lossy(&output.stdout));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Content-Length"));
}
