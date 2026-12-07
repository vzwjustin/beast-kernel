//! Language Server Protocol subset, one JSON-RPC line at a time.
//!
//! There is no socket and no editor. `initialize` advertises document symbols
//! and no other capability. `textDocument/documentSymbol` returns the symbols
//! `beast_index::index_path` found for a `file://` path only after that path
//! is inside the workspace. `textDocument/definition` returns that index's
//! 0-based line for `params.name` in the same jailed file.
//! `textDocument/references` returns `beast_index::importers_of` for `params.file`
//! or `params.name` after that same jail. Each item is a file URI and the string
//! `inferred`, with no line. `workspace/symbol` indexes the workspace with
//! `beast_index::index_path` and returns up to 20 symbols whose names contain
//! `params.query` as a case-sensitive substring. Each item is that symbol's
//! name, kind, relative path, and line from the index, with no range. An empty
//! query, or a query that matches nothing, returns an empty list.
//! `textDocument/hover` indexes that same jailed file and returns the symbols
//! whose 0-based line equals `position.line`. That line is the index line
//! already used by `textDocument/definition` (`symbol.line` minus one). Each
//! item copies `name` and `kind` from the index. Documentation, a type, and
//! any symbol the index did not return are not added. A line with no symbol
//! returns empty `contents`. `textDocument/documentHighlight` indexes that same
//! jailed file and returns the symbols on that same 0-based line. Each item
//! copies `name`, `kind`, and `line` from the index. It adds no column, no
//! range, and no symbol the index did not return. A line with no symbol returns
//! an empty list. `textDocument/rename` is refused with a JSON-RPC error. It
//! does not write a file and does not apply a workspace edit. `newText` and any
//! path in the request are ignored, so a marker named there is neither created
//! nor copied into the response. A path that contains `..` or resolves outside
//! is refused before any file outside the workspace is read. Completions and
//! diagnostics are not produced.

// `handle_lsp_request` is re-exported from the crate root for the CLI.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

const JSONRPC_VERSION: &str = "2.0";
const SERVER_NAME: &str = "beast";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_ERROR: i64 = -32000;

const OUTSIDE_WORKSPACE: &str = "outside workspace";
const WORKSPACE_SYMBOL_LIMIT: usize = 20;

/// Answer one LSP JSON-RPC line.
///
/// `workspace` is the jail for `textDocument/documentSymbol`,
/// `textDocument/definition`, `textDocument/references`, `textDocument/hover`,
/// and `textDocument/documentHighlight`, and the tree `workspace/symbol`
/// indexes. `initialize`, `shutdown`, and `textDocument/rename` do not read it.
#[must_use]
pub fn handle_lsp_request(line: &str, workspace: &Path) -> String {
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
        "shutdown" => rpc_result(id, Value::Null),
        "textDocument/documentSymbol" => document_symbol(&request, id, workspace),
        "textDocument/definition" => document_definition(&request, id, workspace),
        "textDocument/references" => document_references(&request, id, workspace),
        "textDocument/hover" => document_hover(&request, id, workspace),
        "textDocument/documentHighlight" => document_highlight(&request, id, workspace),
        "textDocument/rename" => document_rename(id),
        "workspace/symbol" => workspace_symbol(&request, id, workspace),
        _ => rpc_error(id, METHOD_NOT_FOUND, &format!("method not found: {method}")),
    }
}

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "documentSymbolProvider": true,
        },
        "serverInfo": {
            "name": SERVER_NAME,
        },
    })
}

fn document_symbol(request: &Value, id: Value, workspace: &Path) -> String {
    let resolved =
        match resolve_text_document(request, &id, workspace, "textDocument/documentSymbol") {
            Ok(path) => path,
            Err(response) => return response,
        };
    // The path is inside the workspace. `index_path` reads only that file.
    let indexed = match beast_index::index_path(&resolved) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, symbols_value(&indexed))
}

/// `textDocument/definition` params, the only accepted shape:
/// `{ "textDocument": { "uri": "file://..." }, "name": "symbol" }`.
///
/// `position` is not required and is ignored. The result is an array of
/// `{ "uri": "file://...", "line": <0-based> }` taken from
/// `beast_index::index_path` for each symbol with that `name` in the file.
/// `line` is the indexer's 1-based line minus one. An unknown name returns
/// `[]`, not an error. This response has no documentation text.
fn document_definition(request: &Value, id: Value, workspace: &Path) -> String {
    let resolved = match resolve_text_document(request, &id, workspace, "textDocument/definition") {
        Ok(path) => path,
        Err(response) => return response,
    };
    let Some(name) =
        request.get("params").and_then(|value| value.get("name")).and_then(Value::as_str)
    else {
        return rpc_error(
            id,
            INVALID_PARAMS,
            "invalid params: textDocument/definition requires name",
        );
    };
    // The path is inside the workspace. `index_path` reads only that file.
    let indexed = match beast_index::index_path(&resolved) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, definition_locations(&resolved, &indexed, name))
}

/// `textDocument/references` params, either shape:
/// `{ "textDocument": { "uri": "file://..." }, "file": "b" }` or the same object
/// with `name` instead of `file`.
///
/// The uri is jailed to the workspace before that workspace is indexed. A
/// non-empty `file` is the path passed to `beast_index::importers_of`; otherwise
/// `name` is that path. `position` is ignored. Each item is
/// `{ "uri": "file://...", "relationship": "inferred" }` and has no line. An
/// unknown file returns `[]`, not an error.
fn document_references(request: &Value, id: Value, workspace: &Path) -> String {
    if let Err(response) = resolve_text_document(request, &id, workspace, "textDocument/references")
    {
        return response;
    }
    let Some(target) = reference_file(request) else {
        return rpc_error(
            id,
            INVALID_PARAMS,
            "invalid params: textDocument/references requires name or file",
        );
    };
    let root = match workspace.canonicalize() {
        Ok(path) => path,
        Err(error) => return rpc_error(id, SERVER_ERROR, &format!("workspace: {error}")),
    };
    // The uri is inside the workspace. Index that workspace, not a path outside it.
    let indexed = match beast_index::index_path(&root) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, reference_locations(&root, &beast_index::importers_of(&indexed, target)))
}

/// `textDocument/hover` params:
/// `{ "textDocument": { "uri": "file://..." }, "position": { "line": <0-based> } }`.
///
/// The uri is jailed before that file is indexed with `beast_index::index_path`.
/// `position.line` is 0-based and equals the line `textDocument/definition`
/// already returns: the indexer's 1-based `symbol.line` minus one. `character`
/// is ignored. The result is `{ "contents": [ { "name", "kind" }, ... ] }` for
/// every indexed symbol on that line, in index order. Each item copies those
/// two fields and nothing else: no documentation, no type, and no symbol the
/// index did not return. No match returns `{ "contents": [] }`.
fn document_hover(request: &Value, id: Value, workspace: &Path) -> String {
    let resolved = match resolve_text_document(request, &id, workspace, "textDocument/hover") {
        Ok(path) => path,
        Err(response) => return response,
    };
    let Some(line) = position_line(request) else {
        return rpc_error(
            id,
            INVALID_PARAMS,
            "invalid params: textDocument/hover requires position.line",
        );
    };
    // The path is inside the workspace. `index_path` reads only that file.
    let indexed = match beast_index::index_path(&resolved) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, hover_contents(&indexed, line))
}

/// `position.line` when it is a non-negative integer.
fn position_line(request: &Value) -> Option<u64> {
    request
        .get("params")
        .and_then(|value| value.get("position"))
        .and_then(|value| value.get("line"))
        .and_then(Value::as_u64)
}

fn hover_contents(index: &beast_index::CodeIndex, line: u64) -> Value {
    json!({
        "contents": Value::Array(
            index
                .symbols
                .iter()
                .filter(|symbol| u64::from(symbol.line.saturating_sub(1)) == line)
                .map(|symbol| {
                    json!({
                        "name": symbol.name,
                        "kind": symbol.kind,
                    })
                })
                .collect(),
        ),
    })
}

/// `textDocument/documentHighlight` params:
/// `{ "textDocument": { "uri": "file://..." }, "position": { "line": <0-based> } }`.
///
/// The uri is jailed before that file is indexed with `beast_index::index_path`.
/// `position.line` is 0-based and equals the line `textDocument/hover` already
/// uses: the indexer's 1-based `symbol.line` minus one. `character` is ignored.
/// The result is an array of `{ "name", "kind", "line" }` for every indexed
/// symbol on that line, in index order. Each item copies those three fields
/// from the index and nothing else: no column, no range, and no symbol the
/// index did not return. `line` is the indexer's line. No match returns `[]`.
fn document_highlight(request: &Value, id: Value, workspace: &Path) -> String {
    let resolved =
        match resolve_text_document(request, &id, workspace, "textDocument/documentHighlight") {
            Ok(path) => path,
            Err(response) => return response,
        };
    let Some(line) = position_line(request) else {
        return rpc_error(
            id,
            INVALID_PARAMS,
            "invalid params: textDocument/documentHighlight requires position.line",
        );
    };
    // The path is inside the workspace. `index_path` reads only that file.
    let indexed = match beast_index::index_path(&resolved) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, highlight_symbols(&indexed, line))
}

/// `textDocument/rename` is refused.
///
/// `params` may carry `newText` or a path that would create a file if it were
/// written. Neither is applied: this does not write a file and does not return
/// a workspace edit. The error text is fixed, so a marker name from the request
/// is not copied into the response.
fn document_rename(id: Value) -> String {
    rpc_error(id, SERVER_ERROR, "textDocument/rename is refused")
}

fn highlight_symbols(index: &beast_index::CodeIndex, line: u64) -> Value {
    Value::Array(
        index
            .symbols
            .iter()
            .filter(|symbol| u64::from(symbol.line.saturating_sub(1)) == line)
            .map(|symbol| {
                json!({
                    "name": symbol.name,
                    "kind": symbol.kind,
                    "line": symbol.line,
                })
            })
            .collect(),
    )
}

/// `workspace/symbol` params: `{ "query": "substring" }`.
///
/// Indexes `workspace` with `beast_index::index_path`. The result is at most
/// [`WORKSPACE_SYMBOL_LIMIT`] symbols whose names contain `query` as a
/// case-sensitive substring, in index order. Each item copies `name`, `kind`,
/// `path`, and `line` from that symbol. `path` is the index's relative path.
/// There is no range, and no symbol is added that the index did not return.
/// An empty `query`, or a query that matches nothing, returns `[]`.
fn workspace_symbol(request: &Value, id: Value, workspace: &Path) -> String {
    let Some(query) =
        request.get("params").and_then(|value| value.get("query")).and_then(Value::as_str)
    else {
        return rpc_error(id, INVALID_PARAMS, "invalid params: workspace/symbol requires query");
    };
    if query.is_empty() {
        return rpc_result(id, json!([]));
    }
    let root = match workspace.canonicalize() {
        Ok(path) => path,
        Err(error) => return rpc_error(id, SERVER_ERROR, &format!("workspace: {error}")),
    };
    let indexed = match beast_index::index_path(&root) {
        Ok(index) => index,
        Err(error) => return rpc_error(id, SERVER_ERROR, &error),
    };
    rpc_result(id, workspace_symbol_matches(&indexed, query))
}

fn workspace_symbol_matches(index: &beast_index::CodeIndex, query: &str) -> Value {
    Value::Array(
        index
            .symbols
            .iter()
            .filter(|symbol| symbol.name.contains(query))
            .take(WORKSPACE_SYMBOL_LIMIT)
            .map(|symbol| {
                json!({
                    "name": symbol.name,
                    "kind": symbol.kind,
                    "path": symbol.path,
                    "line": symbol.line,
                })
            })
            .collect(),
    )
}

/// `file` when it is a non-empty string, otherwise `name`.
fn reference_file(request: &Value) -> Option<&str> {
    let params = request.get("params")?;
    for key in ["file", "name"] {
        if let Some(value) = params.get(key).and_then(Value::as_str) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn reference_locations(root: &Path, importers: &[String]) -> Value {
    Value::Array(
        importers
            .iter()
            .map(|from| {
                let path = root.join(from);
                json!({
                    "uri": format!("file://{}", path.display()),
                    "relationship": "inferred",
                })
            })
            .collect(),
    )
}

/// `Err` is a finished JSON-RPC error line. The file is not read here.
fn resolve_text_document(
    request: &Value,
    id: &Value,
    workspace: &Path,
    method: &str,
) -> Result<PathBuf, String> {
    let Some(uri) = request
        .get("params")
        .and_then(|value| value.get("textDocument"))
        .and_then(|value| value.get("uri"))
        .and_then(Value::as_str)
    else {
        return Err(rpc_error(
            id.clone(),
            INVALID_PARAMS,
            &format!("invalid params: {method} requires textDocument.uri"),
        ));
    };
    let path = match file_uri_path(uri) {
        Ok(path) => path,
        Err(message) => return Err(rpc_error(id.clone(), INVALID_PARAMS, &message)),
    };
    let resolved = match jail_document(workspace, &path) {
        Ok(path) => path,
        Err(message) => {
            let code = if message == OUTSIDE_WORKSPACE { INVALID_PARAMS } else { SERVER_ERROR };
            return Err(rpc_error(id.clone(), code, &message));
        }
    };
    if !resolved.is_file() {
        return Err(rpc_error(
            id.clone(),
            INVALID_PARAMS,
            "invalid params: textDocument uri is not a file",
        ));
    }
    Ok(resolved)
}

fn definition_locations(path: &Path, index: &beast_index::CodeIndex, name: &str) -> Value {
    let uri = format!("file://{}", path.display());
    Value::Array(
        index
            .symbols
            .iter()
            .filter(|symbol| symbol.name == name)
            .map(|symbol| {
                json!({
                    "uri": uri.as_str(),
                    "line": symbol.line.saturating_sub(1),
                })
            })
            .collect(),
    )
}

fn file_uri_path(uri: &str) -> Result<PathBuf, String> {
    let Some(after_scheme) = uri.strip_prefix("file://") else {
        return Err("invalid params: uri must be a file:// path".into());
    };
    if after_scheme.is_empty() || after_scheme.contains(['?', '#', '\0']) {
        return Err("invalid params: uri must be a file:// path".into());
    }
    let encoded_path = if let Some(path) = after_scheme.strip_prefix("localhost/") {
        let mut absolute = String::from("/");
        absolute.push_str(path);
        absolute
    } else if after_scheme.starts_with('/') {
        after_scheme.to_string()
    } else {
        return Err("invalid params: uri must be a file:// path".into());
    };
    let decoded = percent_decode(&encoded_path)?;
    if decoded.contains('\0') {
        return Err("invalid params: uri must be a file:// path".into());
    }
    let path = PathBuf::from(&decoded);
    if !path.is_absolute() {
        return Err("invalid params: uri must be a file:// path".into());
    }
    Ok(path)
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let Some(hex) = bytes.get(index + 1..index + 3) else {
                return Err("invalid params: uri must be a file:// path".into());
            };
            let Some(value) = hex_value(hex) else {
                return Err("invalid params: uri must be a file:// path".into());
            };
            decoded.push(value);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| "invalid params: uri must be a file:// path".to_string())
}

fn hex_value(hex: &[u8]) -> Option<u8> {
    if hex.len() != 2 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let text = std::str::from_utf8(hex).ok()?;
    u8::from_str_radix(text, 16).ok()
}

/// Jail `candidate` to `workspace`.
///
/// A `..` component is refused before the candidate is opened. An absolute
/// path that canonicalizes outside the workspace is refused before
/// `index_path` reads it.
fn jail_document(workspace: &Path, candidate: &Path) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return Err("invalid params: uri must be a file:// path".into());
    }
    if has_parent_dir(candidate) {
        return Err(OUTSIDE_WORKSPACE.into());
    }
    let workspace = workspace.canonicalize().map_err(|error| format!("workspace: {error}"))?;
    let resolved = match candidate.canonicalize() {
        Ok(path) => path,
        Err(_) => resolve_missing(&workspace, candidate)?,
    };
    if resolved.starts_with(&workspace) {
        Ok(resolved)
    } else {
        Err(OUTSIDE_WORKSPACE.into())
    }
}

fn has_parent_dir(path: &Path) -> bool {
    path.components().any(|component| matches!(component, Component::ParentDir))
}

fn resolve_missing(workspace: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let mut remaining = VecDeque::new();
    let mut cursor = candidate.to_path_buf();
    while !cursor.exists() {
        let Some(name) = cursor.file_name().map(std::ffi::OsString::from) else {
            return Err(OUTSIDE_WORKSPACE.into());
        };
        if name == ".." || name == "." {
            return Err(OUTSIDE_WORKSPACE.into());
        }
        if !cursor.pop() || cursor.as_os_str().is_empty() {
            return Err(OUTSIDE_WORKSPACE.into());
        }
        remaining.push_front(name);
    }
    let mut resolved = cursor.canonicalize().map_err(|_| OUTSIDE_WORKSPACE.to_string())?;
    for name in remaining {
        resolved.push(name);
    }
    if resolved.starts_with(workspace) {
        Ok(resolved)
    } else {
        Err(OUTSIDE_WORKSPACE.into())
    }
}

fn symbols_value(index: &beast_index::CodeIndex) -> Value {
    Value::Array(index.symbols.iter().map(symbol_value).collect())
}

fn symbol_value(symbol: &beast_index::Symbol) -> Value {
    let lsp_line = symbol.line.saturating_sub(1);
    let position = json!({
        "line": lsp_line,
        "character": 0,
    });
    let range = json!({
        "start": position.clone(),
        "end": position,
    });
    json!({
        "name": symbol.name,
        "kind": symbol.kind,
        "path": symbol.path,
        "line": symbol.line,
        "range": range.clone(),
        "selectionRange": range,
    })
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
    use std::fs;
    use std::path::Path;
    use std::time::SystemTime;

    use serde_json::{json, Value};

    use super::handle_lsp_request;

    fn parse_line(line: &str) -> Value {
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\r'), "{line}");
        serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("response is not json: {error}: {line}"))
    }

    fn call(method: &str, id: Value, params: Value, workspace: &Path) -> Value {
        let line = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        parse_line(&handle_lsp_request(&line, workspace))
    }

    fn file_uri(path: &Path) -> String {
        format!("file://{}", path.display())
    }

    fn symbol_request(uri: &str, workspace: &Path) -> Value {
        call(
            "textDocument/documentSymbol",
            json!(1),
            json!({ "textDocument": { "uri": uri } }),
            workspace,
        )
    }

    fn assert_only_true_flag(value: &Value, allowed: &str) {
        fn walk(value: &Value, path: &str, allowed: &str) {
            match value {
                Value::Bool(true) => assert_eq!(path, allowed, "unexpected true at {path}"),
                Value::Object(map) => {
                    for (key, child) in map {
                        let child_path =
                            if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                        walk(child, &child_path, allowed);
                    }
                }
                Value::Array(items) => {
                    for (index, child) in items.iter().enumerate() {
                        walk(child, &format!("{path}[{index}]"), allowed);
                    }
                }
                Value::Bool(false) | Value::Null | Value::Number(_) | Value::String(_) => {}
            }
        }
        walk(value, "", allowed);
    }

    #[test]
    fn initialize_advertises_only_document_symbols_and_names_beast() {
        let workspace = tempfile::tempdir().unwrap();
        let parsed = call("initialize", json!("init-1"), json!({}), workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "init-1");
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert_eq!(parsed["result"]["serverInfo"]["name"], "beast");
        assert_eq!(parsed["result"]["capabilities"]["documentSymbolProvider"], json!(true));
        assert_only_true_flag(&parsed["result"], "capabilities.documentSymbolProvider");
        for key in ["hoverProvider", "completionProvider", "diagnosticProvider"] {
            assert!(parsed["result"]["capabilities"].get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn shutdown_returns_null_result() {
        let workspace = tempfile::tempdir().unwrap();
        let parsed = call("shutdown", json!("shut-1"), json!({}), workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], "shut-1");
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert!(parsed["result"].is_null());
    }

    #[test]
    fn document_symbol_returns_indexer_symbols_for_documented_fn() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\nstruct Crate {}\n").unwrap();
        let parsed = symbol_request(&file_uri(&file), workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        let resolved = file.canonicalize().unwrap();
        let indexed = beast_index::index_path(&resolved).unwrap();
        let found = parsed["result"].as_array().expect("symbol array");
        assert_eq!(found.len(), indexed.symbols.len());
        assert!(!found.is_empty());
        for (expected, actual) in indexed.symbols.iter().zip(found) {
            assert_eq!(actual["name"], expected.name);
            assert_eq!(actual["kind"], expected.kind);
            assert_eq!(actual["line"], expected.line);
            assert_eq!(actual["path"], expected.path);
        }
        assert!(found.iter().any(|symbol| {
            symbol["name"] == "documented" && symbol["kind"] == "fn" && symbol["line"] == 1
        }));
    }

    #[test]
    fn document_symbol_decodes_a_file_uri_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("my dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        let uri = format!("file://{}/my%20dir/lib.rs", workspace.path().display());
        let parsed = symbol_request(&uri, workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert!(parsed["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|symbol| { symbol["name"] == "documented" && symbol["kind"] == "fn" }));
    }

    #[test]
    fn document_symbol_does_not_read_a_file_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_outside_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();

        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
        ];
        for uri in uris {
            let response = handle_lsp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "textDocument/documentSymbol",
                    "params": { "textDocument": { "uri": uri } },
                })
                .to_string(),
                workspace.path(),
            );
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("outside workspace"), "{uri}: {parsed}");
            assert!(!response.contains("zz_outside_marker"), "{uri}: {response}");
            assert_secret_unchanged(&secret, body, modified, &uri);
        }
    }

    #[test]
    fn document_symbol_rejects_dotdot_that_stays_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let uri = format!("file://{}/nested/../lib.rs", workspace.path().display());
        let parsed = symbol_request(&uri, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn document_symbol_refuses_symlink_that_resolves_outside() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_symlink_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let parsed = symbol_request(&file_uri(&link), workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "symlink");

        let sub = workspace.path().join("sub");
        std::os::unix::fs::symlink(outside.path(), &sub).unwrap();
        let escaped = sub.join("secret.rs");
        let parsed = symbol_request(&file_uri(&escaped), workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "directory symlink");
    }

    #[test]
    fn document_symbol_follows_symlink_that_stays_inside() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let parsed = symbol_request(&file_uri(&link), workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert!(parsed["result"]
            .as_array()
            .unwrap()
            .iter()
            .any(|symbol| { symbol["name"] == "documented" && symbol["kind"] == "fn" }));
    }

    #[test]
    fn missing_file_inside_workspace_is_not_an_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let missing = workspace.path().join("missing.rs");
        let parsed = symbol_request(&file_uri(&missing), workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(!message.contains("outside workspace"), "{parsed}");
    }

    fn definition_request(uri: &str, name: &str, workspace: &Path) -> Value {
        call(
            "textDocument/definition",
            json!(2),
            json!({ "textDocument": { "uri": uri }, "name": name }),
            workspace,
        )
    }

    #[test]
    fn definition_returns_indexed_line_for_params_name_without_position() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("my dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("lib.rs");
        fs::write(&file, "fn first() {}\nstruct Second {}\n").unwrap();
        let uri = format!("file://{}/my%20dir/lib.rs", workspace.path().display());
        let parsed = definition_request(&uri, "Second", workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 2);
        assert!(parsed.get("error").is_none(), "{parsed}");

        let resolved = file.canonicalize().unwrap();
        let indexed = beast_index::index_path(&resolved).unwrap();
        let expected: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.name == "Second").collect();
        assert!(!expected.is_empty(), "indexer should record Second");
        let found = parsed["result"].as_array().expect("location array");
        assert_eq!(found.len(), expected.len());
        for (symbol, location) in expected.iter().zip(found) {
            assert_eq!(location["uri"], file_uri(&resolved));
            assert_eq!(location["line"], symbol.line.saturating_sub(1));
            assert!(location.get("documentation").is_none(), "{location}");
            assert_eq!(location.as_object().unwrap().len(), 2, "{location}");
        }
        assert!(found.iter().any(|location| location["line"] == 1), "{found:?}");

        let with_position = call(
            "textDocument/definition",
            json!(3),
            json!({
                "textDocument": { "uri": uri },
                "name": "Second",
                "position": { "line": 0, "character": 0 },
            }),
            workspace.path(),
        );
        assert!(with_position.get("error").is_none(), "{with_position}");
        assert_eq!(with_position["result"], parsed["result"]);

        let missing_name = call(
            "textDocument/definition",
            json!(4),
            json!({
                "textDocument": { "uri": uri },
                "position": { "line": 1, "character": 0 },
            }),
            workspace.path(),
        );
        assert!(missing_name.get("result").is_none(), "{missing_name}");
        assert_eq!(missing_name["error"]["code"].as_i64(), Some(-32602), "{missing_name}");
        let message = missing_name["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("requires name"), "{missing_name}");
    }

    #[test]
    fn definition_unknown_name_returns_empty_result() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        let parsed = definition_request(&file_uri(&file), "not_in_file", workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert_eq!(parsed["result"], json!([]));
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn definition_does_not_read_a_file_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_outside_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();

        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
        ];
        for uri in uris {
            let response = handle_lsp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "textDocument/definition",
                    "params": {
                        "textDocument": { "uri": uri },
                        "name": "zz_outside_marker",
                    },
                })
                .to_string(),
                workspace.path(),
            );
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("outside workspace"), "{uri}: {parsed}");
            assert!(!response.contains("zz_outside_marker"), "{uri}: {response}");
            assert_secret_unchanged(&secret, body, modified, &uri);
        }
    }

    #[test]
    fn definition_rejects_dotdot_that_stays_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let uri = format!("file://{}/nested/../lib.rs", workspace.path().display());
        let parsed = definition_request(&uri, "documented", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn definition_refuses_symlink_that_resolves_outside() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_symlink_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let parsed = definition_request(&file_uri(&link), "zz_symlink_marker", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "symlink");
    }

    #[test]
    fn definition_missing_file_inside_workspace_is_not_an_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let missing = workspace.path().join("missing.rs");
        let parsed = definition_request(&file_uri(&missing), "documented", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(!message.contains("outside workspace"), "{parsed}");
    }

    fn references_request(uri: &str, key: &str, target: &str, workspace: &Path) -> Value {
        call(
            "textDocument/references",
            json!(5),
            json!({ "textDocument": { "uri": uri }, key: target }),
            workspace,
        )
    }

    fn assert_inferred_reference(location: &Value, path: &Path) {
        assert_eq!(location["uri"], file_uri(path));
        assert_eq!(location["relationship"], "inferred");
        assert!(location.get("line").is_none(), "{location}");
        assert!(location.get("range").is_none(), "{location}");
        assert!(location.get("character").is_none(), "{location}");
        assert!(location.get("documentation").is_none(), "{location}");
        assert_eq!(location.as_object().unwrap().len(), 2, "{location}");
    }

    #[test]
    fn references_returns_importers_for_name_or_file_without_a_line() {
        let workspace = tempfile::tempdir().unwrap();
        let src = workspace.path().join("src");
        fs::create_dir(&src).unwrap();
        let importer = src.join("a.rs");
        fs::write(&importer, "use crate::b;\n").unwrap();
        fs::write(workspace.path().join("c.rs"), "use crate::b;\nuse crate::b;\n").unwrap();
        let target = workspace.path().join("b.rs");
        fs::write(&target, "fn documented() {}\n").unwrap();
        let uri = file_uri(&target);

        let root = workspace.path().canonicalize().unwrap();
        let indexed = beast_index::index_path(&root).unwrap();
        let expected = beast_index::importers_of(&indexed, "b");
        assert!(expected.len() >= 2, "{expected:?}");

        let parsed = references_request(&uri, "name", "b", workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 5);
        assert!(parsed.get("error").is_none(), "{parsed}");
        let found = parsed["result"].as_array().expect("reference array");
        assert_eq!(found.len(), expected.len());
        for (from, location) in expected.iter().zip(found) {
            assert_inferred_reference(location, &root.join(from));
        }
        assert!(!parsed.to_string().contains("\"line\""), "{parsed}");

        let by_file = references_request(&uri, "file", "b", workspace.path());
        assert!(by_file.get("error").is_none(), "{by_file}");
        assert_eq!(by_file["result"], parsed["result"]);

        let file_wins = call(
            "textDocument/references",
            json!(6),
            json!({
                "textDocument": { "uri": uri },
                "name": "not-imported",
                "file": "b",
            }),
            workspace.path(),
        );
        assert!(file_wins.get("error").is_none(), "{file_wins}");
        assert_eq!(file_wins["result"], parsed["result"]);

        let with_position = call(
            "textDocument/references",
            json!(7),
            json!({
                "textDocument": { "uri": uri },
                "name": "b",
                "position": { "line": 4, "character": 2 },
            }),
            workspace.path(),
        );
        assert!(with_position.get("error").is_none(), "{with_position}");
        assert_eq!(with_position["result"], parsed["result"]);
        assert!(with_position["result"][0].get("line").is_none(), "{with_position}");

        let missing_target = call(
            "textDocument/references",
            json!(8),
            json!({ "textDocument": { "uri": uri } }),
            workspace.path(),
        );
        assert!(missing_target.get("result").is_none(), "{missing_target}");
        assert_eq!(missing_target["error"]["code"].as_i64(), Some(-32602), "{missing_target}");
        let message = missing_target["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("requires name or file"), "{missing_target}");
    }

    #[test]
    fn references_unknown_file_returns_empty_result() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lonely.rs");
        fs::write(&file, "fn unused() {}\n").unwrap();
        fs::write(workspace.path().join("a.rs"), "use crate::b;\n").unwrap();
        let parsed = references_request(&file_uri(&file), "file", "lonely", workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert_eq!(parsed["result"], json!([]));
        let by_name =
            references_request(&file_uri(&file), "name", "not-imported", workspace.path());
        assert!(by_name.get("error").is_none(), "{by_name}");
        assert_eq!(by_name["result"], json!([]));
        assert!(!parsed.to_string().contains("\"line\""), "{parsed}");
    }

    #[test]
    fn references_does_not_read_a_file_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_outside_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();

        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
        ];
        for uri in uris {
            let response = handle_lsp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "textDocument/references",
                    "params": {
                        "textDocument": { "uri": uri },
                        "name": "zz_outside_marker",
                        "file": "secret.rs",
                    },
                })
                .to_string(),
                workspace.path(),
            );
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("outside workspace"), "{uri}: {parsed}");
            assert!(!response.contains("zz_outside_marker"), "{uri}: {response}");
            assert_secret_unchanged(&secret, body, modified, &uri);
        }
    }

    #[test]
    fn references_rejects_dotdot_that_stays_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        fs::write(workspace.path().join("a.rs"), "use crate::lib;\n").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let uri = format!("file://{}/nested/../lib.rs", workspace.path().display());
        let parsed = references_request(&uri, "name", "lib", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn references_refuses_symlink_that_resolves_outside() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_symlink_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let parsed = references_request(&file_uri(&link), "file", "secret", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "symlink");
    }

    #[test]
    fn references_missing_file_inside_workspace_is_not_an_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let missing = workspace.path().join("missing.rs");
        let parsed =
            references_request(&file_uri(&missing), "name", "documented", workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        assert_eq!(parsed["error"]["code"].as_i64(), Some(-32602), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("not a file"), "{parsed}");
        assert!(!message.contains("outside workspace"), "{parsed}");
    }

    fn assert_index_symbol(item: &Value, symbol: &beast_index::Symbol) {
        assert_eq!(item["name"], symbol.name);
        assert_eq!(item["kind"], symbol.kind);
        assert_eq!(item["path"], symbol.path);
        assert_eq!(item["line"], symbol.line);
        assert!(item.get("range").is_none(), "{item}");
        assert!(item.get("selectionRange").is_none(), "{item}");
        assert!(item.get("uri").is_none(), "{item}");
        assert_eq!(item.as_object().unwrap().len(), 4, "{item}");
    }

    #[test]
    fn workspace_symbol_returns_matching_index_symbols_without_a_range() {
        let workspace = tempfile::tempdir().unwrap();
        let src = workspace.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a.rs"), "fn documented() {}\nstruct Crate {}\n").unwrap();
        fs::write(workspace.path().join("b.rs"), "fn Documented() {}\nfn other() {}\n").unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.rs"), "fn documented_secret() {}\n").unwrap();

        let root = workspace.path().canonicalize().unwrap();
        let indexed = beast_index::index_path(&root).unwrap();
        let query = "documented";
        let expected: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.name.contains(query)).collect();
        assert!(expected.iter().any(|symbol| symbol.name == "documented"));
        assert!(expected.iter().all(|symbol| symbol.name != "Documented"));
        assert!(expected.iter().all(|symbol| symbol.name != "documented_secret"));
        assert!(expected.len() <= 20);

        let parsed =
            call("workspace/symbol", json!(11), json!({ "query": query }), workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 11);
        assert!(parsed.get("error").is_none(), "{parsed}");
        let found = parsed["result"].as_array().expect("symbol array");
        assert_eq!(found.len(), expected.len());
        for (symbol, item) in expected.iter().zip(found) {
            assert_index_symbol(item, symbol);
        }
        assert!(found
            .iter()
            .any(|item| item["name"] == "documented" && item["path"] == "src/a.rs"));
        assert!(!parsed.to_string().contains("documented_secret"), "{parsed}");
        assert!(!parsed.to_string().contains("Documented"), "{parsed}");

        let case_query = "Documented";
        let case_expected: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.name.contains(case_query)).collect();
        assert!(case_expected.iter().any(|symbol| symbol.name == "Documented"));
        assert!(case_expected.iter().all(|symbol| symbol.name != "documented"));
        let case_parsed =
            call("workspace/symbol", json!(12), json!({ "query": case_query }), workspace.path());
        assert!(case_parsed.get("error").is_none(), "{case_parsed}");
        let case_found = case_parsed["result"].as_array().expect("symbol array");
        assert_eq!(case_found.len(), case_expected.len());
        for (symbol, item) in case_expected.iter().zip(case_found) {
            assert_index_symbol(item, symbol);
        }

        let path_only =
            call("workspace/symbol", json!(13), json!({ "query": "src" }), workspace.path());
        assert!(path_only.get("error").is_none(), "{path_only}");
        assert_eq!(path_only["result"], json!([]));
    }

    #[test]
    fn workspace_symbol_empty_or_unknown_query_returns_empty_list() {
        let workspace = tempfile::tempdir().unwrap();
        fs::write(workspace.path().join("lib.rs"), "fn documented() {}\n").unwrap();

        let empty = call("workspace/symbol", json!(14), json!({ "query": "" }), workspace.path());
        assert_eq!(empty["jsonrpc"], "2.0");
        assert_eq!(empty["id"], 14);
        assert!(empty.get("error").is_none(), "{empty}");
        assert_eq!(empty["result"], json!([]));
        assert!(!empty.to_string().contains("documented"), "{empty}");

        let unknown = call(
            "workspace/symbol",
            json!(15),
            json!({ "query": "not_in_workspace" }),
            workspace.path(),
        );
        assert!(unknown.get("error").is_none(), "{unknown}");
        assert_eq!(unknown["result"], json!([]));
        assert!(!unknown.to_string().contains("documented"), "{unknown}");

        let missing = call("workspace/symbol", json!(16), json!({}), workspace.path());
        assert!(missing.get("result").is_none(), "{missing}");
        assert_eq!(missing["error"]["code"].as_i64(), Some(-32602), "{missing}");
        let message = missing["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("requires query"), "{missing}");
        assert!(!missing.to_string().contains("documented"), "{missing}");
    }

    #[test]
    fn workspace_symbol_returns_at_most_twenty_index_matches() {
        let workspace = tempfile::tempdir().unwrap();
        let mut source = String::new();
        for index in 0..30 {
            source.push_str(&format!("fn hit_{index:02}() {{}}\n"));
        }
        source.push_str("fn miss() {}\n");
        fs::write(workspace.path().join("lib.rs"), source).unwrap();

        let root = workspace.path().canonicalize().unwrap();
        let indexed = beast_index::index_path(&root).unwrap();
        let matches: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.name.contains("hit_")).collect();
        assert!(matches.len() > 20, "{matches:?}");
        let expected = &matches[..20];

        let parsed =
            call("workspace/symbol", json!(17), json!({ "query": "hit_" }), workspace.path());
        assert!(parsed.get("error").is_none(), "{parsed}");
        let found = parsed["result"].as_array().expect("symbol array");
        assert_eq!(found.len(), 20);
        for (symbol, item) in expected.iter().zip(found) {
            assert_index_symbol(item, symbol);
        }
        let omitted = &matches[20];
        assert!(found.iter().all(|item| item["name"] != omitted.name), "{found:?}");
        assert!(found.iter().all(|item| item["name"] != "miss"), "{found:?}");
    }

    fn hover_request(uri: &str, line: u64, workspace: &Path) -> Value {
        call(
            "textDocument/hover",
            json!(18),
            json!({
                "textDocument": { "uri": uri },
                "position": { "line": line, "character": 3 },
            }),
            workspace,
        )
    }

    fn assert_hover_item(item: &Value, symbol: &beast_index::Symbol) {
        assert_eq!(item["name"], symbol.name);
        assert_eq!(item["kind"], symbol.kind);
        assert!(item.get("documentation").is_none(), "{item}");
        assert!(item.get("type").is_none(), "{item}");
        assert!(item.get("contents").is_none(), "{item}");
        assert!(item.get("line").is_none(), "{item}");
        assert!(item.get("path").is_none(), "{item}");
        assert!(item.get("range").is_none(), "{item}");
        assert_eq!(item.as_object().unwrap().len(), 2, "{item}");
    }

    #[test]
    fn hover_returns_index_name_and_kind_for_the_zero_based_line() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("my dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("lib.rs");
        fs::write(
            &file,
            "/// zz_doc_marker\nfn documented() -> i32 { helper(); }\nstruct Second {}\n",
        )
        .unwrap();
        fs::write(workspace.path().join("other.rs"), "fn other_symbol() {}\n").unwrap();
        let uri = format!("file://{}/my%20dir/lib.rs", workspace.path().display());

        let resolved = file.canonicalize().unwrap();
        let indexed = beast_index::index_path(&resolved).unwrap();
        let on_fn: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.line.saturating_sub(1) == 1).collect();
        assert!(on_fn.iter().any(|symbol| symbol.name == "documented" && symbol.kind == "fn"));
        assert!(on_fn.iter().all(|symbol| symbol.name != "Second"));
        assert!(on_fn.iter().all(|symbol| symbol.name != "other_symbol"));

        let parsed = hover_request(&uri, 1, workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 18);
        assert!(parsed.get("error").is_none(), "{parsed}");
        assert_eq!(parsed["result"].as_object().unwrap().len(), 1, "{parsed}");
        let contents = parsed["result"]["contents"].as_array().expect("hover contents");
        assert_eq!(contents.len(), on_fn.len());
        for (symbol, item) in on_fn.iter().zip(contents) {
            assert_hover_item(item, symbol);
        }
        let body = parsed.to_string();
        assert!(!body.contains("zz_doc_marker"), "{parsed}");
        assert!(!body.contains("i32"), "{parsed}");
        assert!(!body.contains("other_symbol"), "{parsed}");
        assert!(!body.contains("Second"), "{parsed}");
        assert!(!body.contains("hover text"), "{parsed}");

        let on_struct: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.line.saturating_sub(1) == 2).collect();
        assert!(on_struct.iter().any(|symbol| symbol.name == "Second" && symbol.kind == "struct"));
        let struct_hover = hover_request(&uri, 2, workspace.path());
        assert!(struct_hover.get("error").is_none(), "{struct_hover}");
        let struct_contents =
            struct_hover["result"]["contents"].as_array().expect("struct contents");
        assert_eq!(struct_contents.len(), on_struct.len());
        for (symbol, item) in on_struct.iter().zip(struct_contents) {
            assert_hover_item(item, symbol);
        }
        assert!(!struct_hover.to_string().contains("documented"), "{struct_hover}");

        let empty = hover_request(&uri, 0, workspace.path());
        assert!(empty.get("error").is_none(), "{empty}");
        assert_eq!(empty["result"]["contents"], json!([]));
        let empty_body = empty.to_string();
        assert!(!empty_body.contains("documented"), "{empty}");
        assert!(!empty_body.contains("Second"), "{empty}");
        assert!(!empty_body.contains("zz_doc_marker"), "{empty}");
        assert!(!empty_body.contains("helper"), "{empty}");

        let missing_line = call(
            "textDocument/hover",
            json!(19),
            json!({ "textDocument": { "uri": uri }, "position": { "character": 0 } }),
            workspace.path(),
        );
        assert!(missing_line.get("result").is_none(), "{missing_line}");
        assert_eq!(missing_line["error"]["code"].as_i64(), Some(-32602), "{missing_line}");
        let message = missing_line["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("requires position.line"), "{missing_line}");
        assert!(!missing_line.to_string().contains("documented"), "{missing_line}");
    }

    #[test]
    fn hover_does_not_read_a_file_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_outside_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();

        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
        ];
        for uri in uris {
            let response = handle_lsp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "textDocument/hover",
                    "params": {
                        "textDocument": { "uri": uri },
                        "position": { "line": 0 },
                    },
                })
                .to_string(),
                workspace.path(),
            );
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("outside workspace"), "{uri}: {parsed}");
            assert!(!response.contains("zz_outside_marker"), "{uri}: {response}");
            assert_secret_unchanged(&secret, body, modified, &uri);
        }
    }

    #[test]
    fn hover_rejects_dotdot_that_stays_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let uri = format!("file://{}/nested/../lib.rs", workspace.path().display());
        let parsed = hover_request(&uri, 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn hover_refuses_symlink_that_resolves_outside() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_symlink_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let parsed = hover_request(&file_uri(&link), 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "symlink");
    }

    #[test]
    fn hover_missing_file_inside_workspace_is_not_an_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let missing = workspace.path().join("missing.rs");
        let parsed = hover_request(&file_uri(&missing), 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        assert_eq!(parsed["error"]["code"].as_i64(), Some(-32602), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("not a file"), "{parsed}");
        assert!(!message.contains("outside workspace"), "{parsed}");
    }

    fn highlight_request(uri: &str, line: u64, workspace: &Path) -> Value {
        call(
            "textDocument/documentHighlight",
            json!(20),
            json!({
                "textDocument": { "uri": uri },
                "position": { "line": line, "character": 4 },
            }),
            workspace,
        )
    }

    fn assert_highlight_item(item: &Value, symbol: &beast_index::Symbol) {
        assert_eq!(item["name"], symbol.name);
        assert_eq!(item["kind"], symbol.kind);
        assert_eq!(item["line"], symbol.line);
        assert!(item.get("column").is_none(), "{item}");
        assert!(item.get("character").is_none(), "{item}");
        assert!(item.get("range").is_none(), "{item}");
        assert!(item.get("selectionRange").is_none(), "{item}");
        assert!(item.get("path").is_none(), "{item}");
        assert!(item.get("uri").is_none(), "{item}");
        assert!(item.get("documentation").is_none(), "{item}");
        assert!(item.get("type").is_none(), "{item}");
        assert_eq!(item.as_object().unwrap().len(), 3, "{item}");
    }

    #[test]
    fn document_highlight_returns_index_name_kind_and_line_for_the_zero_based_line() {
        let workspace = tempfile::tempdir().unwrap();
        let dir = workspace.path().join("my dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("lib.rs");
        fs::write(
            &file,
            "/// zz_doc_marker\nfn documented() -> i32 { helper(); }\nstruct Second {}\n",
        )
        .unwrap();
        fs::write(workspace.path().join("other.rs"), "fn other_symbol() {}\n").unwrap();
        let uri = format!("file://{}/my%20dir/lib.rs", workspace.path().display());

        let resolved = file.canonicalize().unwrap();
        let indexed = beast_index::index_path(&resolved).unwrap();
        let on_fn: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.line.saturating_sub(1) == 1).collect();
        assert!(on_fn.iter().any(|symbol| symbol.name == "documented" && symbol.kind == "fn"));
        assert!(on_fn.iter().all(|symbol| symbol.name != "Second"));
        assert!(on_fn.iter().all(|symbol| symbol.name != "other_symbol"));

        let parsed = highlight_request(&uri, 1, workspace.path());
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 20);
        assert!(parsed.get("error").is_none(), "{parsed}");
        let found = parsed["result"].as_array().expect("highlight array");
        assert_eq!(found.len(), on_fn.len());
        for (symbol, item) in on_fn.iter().zip(found) {
            assert_highlight_item(item, symbol);
        }
        let body = parsed.to_string();
        assert!(!body.contains("zz_doc_marker"), "{parsed}");
        assert!(!body.contains("i32"), "{parsed}");
        assert!(!body.contains("other_symbol"), "{parsed}");
        assert!(!body.contains("Second"), "{parsed}");
        assert!(!body.contains("range"), "{parsed}");
        assert!(!body.contains("column"), "{parsed}");
        assert!(!body.contains("character"), "{parsed}");

        let on_struct: Vec<_> =
            indexed.symbols.iter().filter(|symbol| symbol.line.saturating_sub(1) == 2).collect();
        assert!(on_struct.iter().any(|symbol| symbol.name == "Second" && symbol.kind == "struct"));
        let struct_highlight = highlight_request(&uri, 2, workspace.path());
        assert!(struct_highlight.get("error").is_none(), "{struct_highlight}");
        let struct_found = struct_highlight["result"].as_array().expect("struct highlights");
        assert_eq!(struct_found.len(), on_struct.len());
        for (symbol, item) in on_struct.iter().zip(struct_found) {
            assert_highlight_item(item, symbol);
        }
        assert!(struct_found.iter().any(|item| item["line"] == 3), "{struct_found:?}");
        assert!(!struct_highlight.to_string().contains("documented"), "{struct_highlight}");

        let empty = highlight_request(&uri, 0, workspace.path());
        assert!(empty.get("error").is_none(), "{empty}");
        assert_eq!(empty["result"], json!([]));
        let empty_body = empty.to_string();
        assert!(!empty_body.contains("documented"), "{empty}");
        assert!(!empty_body.contains("Second"), "{empty}");
        assert!(!empty_body.contains("zz_doc_marker"), "{empty}");
        assert!(!empty_body.contains("helper"), "{empty}");

        let missing_line = call(
            "textDocument/documentHighlight",
            json!(21),
            json!({ "textDocument": { "uri": uri }, "position": { "character": 0 } }),
            workspace.path(),
        );
        assert!(missing_line.get("result").is_none(), "{missing_line}");
        assert_eq!(missing_line["error"]["code"].as_i64(), Some(-32602), "{missing_line}");
        let message = missing_line["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("requires position.line"), "{missing_line}");
        assert!(!missing_line.to_string().contains("documented"), "{missing_line}");
    }

    #[test]
    fn document_highlight_does_not_read_a_file_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_outside_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();

        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
        ];
        for uri in uris {
            let response = handle_lsp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "textDocument/documentHighlight",
                    "params": {
                        "textDocument": { "uri": uri },
                        "position": { "line": 0 },
                    },
                })
                .to_string(),
                workspace.path(),
            );
            let parsed = parse_line(&response);
            assert!(parsed.get("result").is_none(), "{uri}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("outside workspace"), "{uri}: {parsed}");
            assert!(!response.contains("zz_outside_marker"), "{uri}: {response}");
            assert_secret_unchanged(&secret, body, modified, &uri);
        }
    }

    #[test]
    fn document_highlight_rejects_dotdot_that_stays_inside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let file = workspace.path().join("lib.rs");
        fs::write(&file, "fn documented() {}\n").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let uri = format!("file://{}/nested/../lib.rs", workspace.path().display());
        let parsed = highlight_request(&uri, 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("documented"), "{parsed}");
    }

    #[test]
    fn document_highlight_refuses_symlink_that_resolves_outside() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        let body = b"fn zz_symlink_marker() {}\n";
        fs::write(&secret, body).unwrap();
        let modified = fs::metadata(&secret).unwrap().modified().unwrap();
        let link = workspace.path().join("link.rs");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let parsed = highlight_request(&file_uri(&link), 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("outside workspace"), "{parsed}");
        assert!(!parsed.to_string().contains("zz_symlink_marker"), "{parsed}");
        assert_secret_unchanged(&secret, body, modified, "symlink");
    }

    #[test]
    fn document_highlight_missing_file_inside_workspace_is_not_an_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let missing = workspace.path().join("missing.rs");
        let parsed = highlight_request(&file_uri(&missing), 0, workspace.path());
        assert!(parsed.get("result").is_none(), "{parsed}");
        assert_eq!(parsed["error"]["code"].as_i64(), Some(-32602), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("not a file"), "{parsed}");
        assert!(!message.contains("outside workspace"), "{parsed}");
    }

    #[test]
    fn rename_is_refused_and_does_not_write_a_marker_or_workspace_edit() {
        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("lib.rs");
        let body = b"fn documented() {}\n";
        fs::write(&source, body).unwrap();
        let modified = fs::metadata(&source).unwrap().modified().unwrap();

        let marker_name = "zz_rename_marker";
        let marker = workspace.path().join(marker_name);
        let outside = tempfile::tempdir().unwrap();
        let outside_marker = outside.path().join(marker_name);
        assert!(!marker.exists());
        assert!(!outside_marker.exists());

        let new_text = format!("fn {marker_name}() {{}}\n");
        let response = handle_lsp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "textDocument/rename",
                "params": {
                    "textDocument": { "uri": file_uri(&marker) },
                    "position": { "line": 0, "character": 0 },
                    "newName": marker_name,
                    "newText": new_text.as_str(),
                    "edit": {
                        "changes": {
                            file_uri(&marker): [{ "newText": new_text.as_str() }],
                            file_uri(&source): [{ "newText": new_text.as_str() }],
                            file_uri(&outside_marker): [{ "newText": new_text.as_str() }],
                        },
                        "documentChanges": [{
                            "kind": "create",
                            "uri": file_uri(&marker),
                        }],
                    },
                },
            })
            .to_string(),
            workspace.path(),
        );
        let parsed = parse_line(&response);
        assert_eq!(parsed["jsonrpc"], "2.0");
        assert_eq!(parsed["id"], 21);
        assert!(parsed.get("result").is_none(), "{parsed}");
        assert!(parsed.get("error").is_some(), "{parsed}");
        let message = parsed["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("refused"), "{parsed}");
        assert!(!response.contains(marker_name), "{response}");
        assert!(!response.contains("changes"), "{response}");
        assert!(!response.contains("documentChanges"), "{response}");
        assert!(!response.contains("newText"), "{response}");
        assert!(!marker.exists(), "rename created {}", marker.display());
        assert!(!outside_marker.exists(), "rename created {}", outside_marker.display());
        assert_secret_unchanged(&source, body, modified, "rename");
    }

    #[test]
    fn unknown_method_is_jsonrpc_method_not_found() {
        let workspace = tempfile::tempdir().unwrap();
        for method in [
            "textDocument/completion",
            "textDocument/diagnostic",
            "textDocument/publishDiagnostics",
            "beast/notAMethod",
        ] {
            let parsed = call(method, json!(9), json!({}), workspace.path());
            assert!(parsed.get("result").is_none(), "{method}: {parsed}");
            assert_eq!(parsed["error"]["code"].as_i64(), Some(-32601), "{method}: {parsed}");
            let message = parsed["error"]["message"].as_str().unwrap_or("");
            assert!(message.contains("method not found"), "{method}: {message}");
            assert!(!message.contains("hover text"), "{message}");
        }
    }

    fn assert_secret_unchanged(secret: &Path, body: &[u8], modified: SystemTime, context: &str) {
        assert_eq!(fs::read(secret).unwrap(), body, "{context}");
        assert_eq!(fs::metadata(secret).unwrap().modified().unwrap(), modified, "{context}");
    }
}
