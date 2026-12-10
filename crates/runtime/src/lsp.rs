//! A read-only Language Server Protocol server over stdio.
//!
//! [`serve_lsp`] speaks LSP framing (`Content-Length` headers, JSON-RPC 2.0
//! bodies) and answers five requests from the code index (`beast_index`, the
//! same index the `code_index` tool reads), so an editor can use it:
//!
//! - `textDocument/documentSymbol`: the definitions in one file, as flat
//!   `SymbolInformation`.
//! - `workspace/symbol`: definitions whose name contains the query (case
//!   insensitive), exact names first, at most [`SYMBOL_LIMIT`].
//! - `textDocument/definition`: the definitions of the identifier under the
//!   cursor, in the same language family (Rust, Python, TypeScript and
//!   JavaScript, Go), the cursor's own file first.
//! - `textDocument/references`: the call sites the index recorded for that
//!   name, plus the definitions when `context.includeDeclaration` is true. A
//!   call is matched by name only; a type mention, a field use, a call inside a
//!   macro the index does not read, or a call through a closure is not found.
//! - `textDocument/hover`: the first source line of each definition (its
//!   signature, when it fits on that line), its kind, and `path:line`.
//!
//! Positions are 0-based lines and UTF-16 code unit columns, which is what the
//! protocol requires. The index records a line but no column, so a symbol's
//! range is the first whole-word occurrence of its name on its line (or on one
//! of the next few lines for a decorated definition).
//!
//! The server never writes a file, never starts a process, and never reads
//! outside the workspace given to `beast --workspace`. A `file://` URI is
//! decoded, refused if it contains `..`, and refused if it resolves (through a
//! symlink) outside the workspace, before anything is opened. The client's
//! `rootUri` is ignored. Source files the index names are canonicalized and
//! checked against the workspace again before they are read.
//!
//! It does not track open buffers: it answers from the files on disk, so no
//! `textDocument/didChange` is wanted and text synchronization is not
//! advertised. It does not produce diagnostics or completions and does not
//! rename; those requests get a JSON-RPC `-32601` error.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

const JSONRPC_VERSION: &str = "2.0";
const SERVER_NAME: &str = "beast";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const SERVER_NOT_INITIALIZED: i64 = -32002;
const SERVER_ERROR: i64 = -32000;

const OUTSIDE_WORKSPACE: &str = "outside workspace";
/// The most `workspace/symbol` items returned.
const SYMBOL_LIMIT: usize = 100;
/// The most definitions one hover shows.
const HOVER_DEFINITIONS: usize = 5;
/// The longest signature line a hover shows, in characters.
const SIGNATURE_CHARS: usize = 240;
/// How many lines below a symbol's recorded line to look for its name, for a
/// definition whose first line is a decorator or an attribute.
const DEFINITION_SCAN_LINES: usize = 8;
/// The largest message body read. A bigger `Content-Length` ends the session.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: u64 = 8 * 1024;

static NULL: Value = Value::Null;

/// Serve LSP over `input` and `output` until `exit` or end of input.
///
/// Returns the process exit code the protocol asks for: 0 after `shutdown`
/// then `exit`, 1 when `exit` or end of input comes without `shutdown`. An
/// `Err` is a broken stream (a header that is not `Content-Length`, a body
/// that is cut short, a write that failed): the framing cannot be resumed.
/// `workspace` is the only tree the server reads.
///
/// # Errors
///
/// Returns the I/O error of a broken stream, or of `workspace` not existing.
pub fn serve_lsp<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    workspace: &Path,
) -> io::Result<u8> {
    let mut server = Server {
        root: workspace.canonicalize()?,
        cache: beast_index::IndexCache::default(),
        initialized: false,
        shutdown: false,
    };
    while let Some(body) = read_frame(&mut input)? {
        match server.handle_body(&body) {
            Step::Reply(value) => write_frame(&mut output, &value)?,
            Step::Silent => {}
            Step::Exit(code) => return Ok(code),
        }
    }
    Ok(u8::from(!server.shutdown))
}

fn read_frame<R: BufRead>(input: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut length: Option<usize> = None;
    let mut first = true;
    loop {
        let mut raw = Vec::new();
        let read = Read::take(&mut *input, MAX_HEADER_BYTES).read_until(b'\n', &mut raw)?;
        if read == 0 {
            if first {
                return Ok(None);
            }
            return Err(invalid_data(
                "input ended inside a message header; Content-Length is required",
            ));
        }
        first = false;
        if raw.last() != Some(&b'\n') {
            return Err(invalid_data("header line is too long or cut short"));
        }
        let text = std::str::from_utf8(&raw).map_err(|_| invalid_data("header is not UTF-8"))?;
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            break;
        }
        let Some((name, value)) = text.split_once(':') else {
            return Err(invalid_data("malformed header line"));
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<usize>()
                .map_err(|_| invalid_data("Content-Length is not a number"))?;
            length = Some(parsed);
        }
    }
    let Some(length) = length else {
        return Err(invalid_data("missing Content-Length header"));
    };
    if length > MAX_BODY_BYTES {
        return Err(invalid_data("Content-Length is too large"));
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(Some(body))
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn write_frame<W: Write>(output: &mut W, value: &Value) -> io::Result<()> {
    let body = value.to_string();
    write!(output, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    output.flush()
}

struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(SERVER_ERROR, message)
    }
}

enum Step {
    Reply(Value),
    Silent,
    Exit(u8),
}

struct Server {
    /// The canonical workspace root, the only tree read.
    root: PathBuf,
    cache: beast_index::IndexCache,
    initialized: bool,
    shutdown: bool,
}

impl Server {
    fn handle_body(&mut self, body: &[u8]) -> Step {
        let message = match serde_json::from_slice::<Value>(body) {
            Ok(value) if value.is_object() => value,
            Ok(_) => return Step::Reply(error_response(&NULL, &invalid_request("not an object"))),
            Err(error) => {
                let error = RpcError::new(PARSE_ERROR, format!("parse error: {error}"));
                return Step::Reply(error_response(&NULL, &error));
            }
        };
        let id = message.get("id");
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response to a request this server never sent is ignored.
            if id.is_some() && (message.get("result").is_some() || message.get("error").is_some()) {
                return Step::Silent;
            }
            return Step::Reply(error_response(
                id.unwrap_or(&NULL),
                &invalid_request("missing method"),
            ));
        };
        let params = message.get("params").unwrap_or(&NULL);
        let Some(id) = id else {
            // A notification gets no reply, including an unknown one.
            return if method == "exit" {
                Step::Exit(u8::from(!self.shutdown))
            } else {
                Step::Silent
            };
        };
        Step::Reply(match self.request(method, params) {
            Ok(result) => result_response(id, result),
            Err(error) => error_response(id, &error),
        })
    }

    fn request(&mut self, method: &str, params: &Value) -> Result<Value, RpcError> {
        if method == "initialize" {
            if self.initialized {
                return Err(invalid_request("initialize was already requested"));
            }
            self.initialized = true;
            return Ok(initialize_result());
        }
        if !self.initialized {
            return Err(RpcError::new(
                SERVER_NOT_INITIALIZED,
                "server not initialized: send initialize first",
            ));
        }
        if self.shutdown {
            return Err(invalid_request("server is shut down: send exit"));
        }
        match method {
            "shutdown" => {
                self.shutdown = true;
                Ok(Value::Null)
            }
            "textDocument/documentSymbol" => self.document_symbol(params),
            "workspace/symbol" => self.workspace_symbol(params),
            "textDocument/definition" => self.definition(params),
            "textDocument/references" => self.references(params),
            "textDocument/hover" => self.hover(params),
            _ => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!(
                    "method not found: {method}. beast lsp is read-only and answers \
                     textDocument/documentSymbol, workspace/symbol, textDocument/definition, \
                     textDocument/references and textDocument/hover"
                ),
            )),
        }
    }

    fn index(&mut self) -> Result<beast_index::CodeIndex, RpcError> {
        beast_index::index_path_cached(&self.root, &mut self.cache)
            .map(|cached| cached.index)
            .map_err(RpcError::internal)
    }

    fn document_symbol(&self, params: &Value) -> Result<Value, RpcError> {
        let (rel, text) = self.open_document(params, "textDocument/documentSymbol")?;
        let index = beast_index::index_text(&rel, &text);
        let mut sources = Sources::new(&self.root);
        let items = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind != "call")
            .map(|symbol| {
                let located = sources.locate(symbol, 0, DEFINITION_SCAN_LINES);
                symbol_information(&self.root, symbol, located.range, None)
            })
            .collect();
        Ok(Value::Array(items))
    }

    fn workspace_symbol(&mut self, params: &Value) -> Result<Value, RpcError> {
        let Some(query) = params.get("query").and_then(Value::as_str) else {
            return Err(RpcError::invalid_params(
                "invalid params: workspace/symbol requires query",
            ));
        };
        let query = query.to_lowercase();
        let index = self.index()?;
        let mut hits: Vec<(u8, &beast_index::Symbol)> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind != "call" && symbol.kind != "impl")
            .filter_map(|symbol| {
                let name = symbol.name.to_lowercase();
                let rank = if name == query {
                    0
                } else if name.starts_with(&query) {
                    1
                } else if name.contains(&query) {
                    2
                } else {
                    return None;
                };
                Some((rank, symbol))
            })
            .collect();
        hits.sort_by_key(|(rank, _)| *rank);
        let mut sources = Sources::new(&self.root);
        let items = hits
            .into_iter()
            .take(SYMBOL_LIMIT)
            .map(|(_, symbol)| {
                let located = sources.locate(symbol, 0, DEFINITION_SCAN_LINES);
                symbol_information(&self.root, symbol, located.range, Some(&symbol.path))
            })
            .collect();
        Ok(Value::Array(items))
    }

    fn definition(&mut self, params: &Value) -> Result<Value, RpcError> {
        let cursor = self.cursor(params, "textDocument/definition")?;
        let Some(word) = cursor.word else {
            return Ok(json!([]));
        };
        let index = self.index()?;
        let mut sources = Sources::new(&self.root);
        let items = definitions(&index, &word.name, &cursor.rel)
            .into_iter()
            .map(|symbol| {
                let located = sources.locate(symbol, 0, DEFINITION_SCAN_LINES);
                location(&self.root, &symbol.path, located.range)
            })
            .collect();
        Ok(Value::Array(items))
    }

    fn references(&mut self, params: &Value) -> Result<Value, RpcError> {
        let cursor = self.cursor(params, "textDocument/references")?;
        let Some(word) = cursor.word else {
            return Ok(json!([]));
        };
        let include_declaration =
            params.pointer("/context/includeDeclaration").and_then(Value::as_bool).unwrap_or(false);
        let index = self.index()?;
        let mut sources = Sources::new(&self.root);
        let mut items = Vec::new();
        if include_declaration {
            for symbol in definitions(&index, &word.name, &cursor.rel) {
                let located = sources.locate(symbol, 0, DEFINITION_SCAN_LINES);
                items.push(location(&self.root, &symbol.path, located.range));
            }
        }
        let wanted = family(&cursor.rel);
        // Two calls of the same name on one line are two symbols with one line.
        let mut seen: HashMap<(&str, u32), usize> = HashMap::new();
        for symbol in index
            .symbols
            .iter()
            .filter(|s| s.kind == "call" && s.name == word.name && family(&s.path) == wanted)
        {
            let nth = seen.entry((symbol.path.as_str(), symbol.line)).or_insert(0);
            let located = sources.locate(symbol, *nth, 0);
            *nth += 1;
            items.push(location(&self.root, &symbol.path, located.range));
        }
        Ok(Value::Array(items))
    }

    fn hover(&mut self, params: &Value) -> Result<Value, RpcError> {
        let cursor = self.cursor(params, "textDocument/hover")?;
        let Some(word) = cursor.word else {
            return Ok(Value::Null);
        };
        let index = self.index()?;
        let mut sources = Sources::new(&self.root);
        let sections: Vec<String> = definitions(&index, &word.name, &cursor.rel)
            .into_iter()
            .take(HOVER_DEFINITIONS)
            .map(|symbol| {
                let located = sources.locate(symbol, 0, DEFINITION_SCAN_LINES);
                hover_section(symbol, &located.line_text)
            })
            .collect();
        if sections.is_empty() {
            return Ok(Value::Null);
        }
        Ok(json!({
            "contents": { "kind": "markdown", "value": sections.join("\n\n---\n\n") },
            "range": word.range,
        }))
    }

    /// The jailed document of `params.textDocument.uri`, as a path relative to
    /// the workspace and its text.
    fn open_document(&self, params: &Value, method: &str) -> Result<(String, String), RpcError> {
        let resolved = resolve_text_document(params, &self.root, method)?;
        let rel = resolved
            .strip_prefix(&self.root)
            .map_err(|_| RpcError::invalid_params(OUTSIDE_WORKSPACE))?
            .to_string_lossy()
            .replace('\\', "/");
        let text =
            fs::read_to_string(&resolved).map_err(|error| RpcError::internal(error.to_string()))?;
        Ok((rel, text))
    }

    fn cursor(&self, params: &Value, method: &str) -> Result<Cursor, RpcError> {
        let (rel, text) = self.open_document(params, method)?;
        let position = params.get("position");
        let coordinate = |key: &str| position.and_then(|p| p.get(key)).and_then(Value::as_u64);
        let (Some(line), Some(character)) = (coordinate("line"), coordinate("character")) else {
            return Err(RpcError::invalid_params(format!(
                "invalid params: {method} requires position.line and position.character"
            )));
        };
        Ok(Cursor { rel, word: word_at(&text, line, character) })
    }
}

struct Cursor {
    rel: String,
    word: Option<Word>,
}

struct Word {
    name: String,
    range: Value,
}

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "positionEncoding": "utf-16",
            "documentSymbolProvider": true,
            "workspaceSymbolProvider": true,
            "definitionProvider": true,
            "referencesProvider": true,
            "hoverProvider": true,
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
}

fn invalid_request(message: &str) -> RpcError {
    RpcError::new(INVALID_REQUEST, format!("invalid request: {message}"))
}

fn result_response(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": JSONRPC_VERSION, "id": id, "result": result })
}

fn error_response(id: &Value, error: &RpcError) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": { "code": error.code, "message": error.message },
    })
}

/// The definitions of `name` that a cursor in `from` can mean: indexed
/// symbols that are not calls, in the same language family, once per file and
/// line, with `impl` blocks dropped when something else defines the name, and
/// the cursor's own file first.
fn definitions<'a>(
    index: &'a beast_index::CodeIndex,
    name: &str,
    from: &str,
) -> Vec<&'a beast_index::Symbol> {
    let wanted = family(from);
    let mut found: Vec<&beast_index::Symbol> = Vec::new();
    for symbol in &index.symbols {
        if symbol.kind == "call" || symbol.name != name || family(&symbol.path) != wanted {
            continue;
        }
        if found.iter().any(|seen| seen.path == symbol.path && seen.line == symbol.line) {
            continue;
        }
        found.push(symbol);
    }
    if found.iter().any(|symbol| symbol.kind != "impl") {
        found.retain(|symbol| symbol.kind != "impl");
    }
    found.sort_by_key(|symbol| symbol.path != from);
    found
}

/// The language a file's extension puts it in. Names are not matched across
/// families, so a Python `run` is not the definition of a Rust call `run()`.
fn family(path: &str) -> &'static str {
    match Path::new(path).extension().and_then(std::ffi::OsStr::to_str) {
        Some("rs") => "rust",
        Some("py") => "python",
        Some("ts" | "tsx" | "js" | "jsx") => "typescript",
        Some("go") => "go",
        _ => "",
    }
}

fn fence_language(path: &str) -> &'static str {
    match Path::new(path).extension().and_then(std::ffi::OsStr::to_str) {
        Some("rs") => "rust",
        Some("py") => "python",
        Some("ts" | "tsx") => "typescript",
        Some("js" | "jsx") => "javascript",
        Some("go") => "go",
        _ => "",
    }
}

/// The LSP `SymbolKind` for an index kind.
fn symbol_kind(kind: &str) -> u8 {
    match kind {
        "mod" => 2,
        "class" | "impl" => 5,
        "method" => 6,
        "enum" => 10,
        "trait" | "interface" => 11,
        "struct" => 23,
        "type" => 26,
        // fn, def, function, func, macro, and anything the index adds later.
        _ => 12,
    }
}

fn hover_section(symbol: &beast_index::Symbol, line_text: &str) -> String {
    let signature: String = line_text.trim().chars().take(SIGNATURE_CHARS).collect();
    let signature = signature.trim_end_matches('{').trim_end().replace("```", "'''");
    format!(
        "```{}\n{signature}\n```\n{} `{}` in {}:{}",
        fence_language(&symbol.path),
        symbol.kind,
        symbol.name,
        symbol.path,
        symbol.line,
    )
}

fn symbol_information(
    root: &Path,
    symbol: &beast_index::Symbol,
    range: Value,
    container: Option<&str>,
) -> Value {
    let mut item = json!({
        "name": symbol.name,
        "kind": symbol_kind(&symbol.kind),
        "location": location(root, &symbol.path, range),
    });
    if let (Some(container), Some(map)) = (container, item.as_object_mut()) {
        map.insert("containerName".into(), json!(container));
    }
    item
}

fn location(root: &Path, rel: &str, range: Value) -> Value {
    json!({ "uri": path_uri(&root.join(rel)), "range": range })
}

/// `file://` plus the path, percent-encoding every byte a URI path may not
/// hold as it is.
fn path_uri(path: &Path) -> String {
    let mut uri = String::from("file://");
    for byte in path.to_string_lossy().bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri
}

/// Source lines of files the index named, read at most once per request, and
/// only after the file's real path is checked to be inside the workspace.
struct Sources<'a> {
    root: &'a Path,
    files: HashMap<String, Vec<String>>,
}

struct Located {
    range: Value,
    line_text: String,
}

impl<'a> Sources<'a> {
    fn new(root: &'a Path) -> Self {
        Self { root, files: HashMap::new() }
    }

    fn lines(&mut self, rel: &str) -> &[String] {
        let root = self.root;
        self.files.entry(rel.to_string()).or_insert_with(|| read_source_lines(root, rel))
    }

    /// The range of `symbol`'s name: its `nth` whole-word occurrence on the
    /// recorded line, or the first line within `scan` lines below it that has
    /// one. When the name is nowhere, the recorded line without its margins.
    fn locate(&mut self, symbol: &beast_index::Symbol, nth: usize, scan: usize) -> Located {
        let lines = self.lines(&symbol.path);
        let first = usize::try_from(symbol.line.saturating_sub(1)).unwrap_or(0);
        for line_no in first..=first + scan {
            let Some(text) = lines.get(line_no) else {
                break;
            };
            let columns = word_columns(text, &symbol.name);
            if let Some(&(start, end)) = columns.get(nth).or(columns.first()) {
                return Located {
                    range: range_value(line_no as u64, text, start, end),
                    line_text: text.clone(),
                };
            }
        }
        let text = lines.get(first).map_or("", String::as_str);
        let start = text.len() - text.trim_start().len();
        let end = text.trim_end().len().max(start);
        Located { range: range_value(first as u64, text, start, end), line_text: text.to_string() }
    }
}

fn read_source_lines(root: &Path, rel: &str) -> Vec<String> {
    let Ok(path) = root.join(rel).canonicalize() else {
        return Vec::new();
    };
    if !path.starts_with(root) {
        return Vec::new();
    }
    fs::read_to_string(path).map(|text| split_lines(&text)).unwrap_or_default()
}

fn split_lines(text: &str) -> Vec<String> {
    text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line).to_string()).collect()
}

fn is_identifier_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// The identifier at line `line` (0-based), column `character` (UTF-16 code
/// units). A cursor just after the last character of an identifier counts as
/// on it.
fn word_at(text: &str, line: u64, character: u64) -> Option<Word> {
    let line_no = usize::try_from(line).ok()?;
    let line_text = text.split('\n').nth(line_no)?;
    let line_text = line_text.strip_suffix('\r').unwrap_or(line_text);
    let offset = utf16_to_byte(line_text, character);
    let mut start = offset;
    for (index, c) in line_text[..offset].char_indices().rev() {
        if !is_identifier_char(c) {
            break;
        }
        start = index;
    }
    let mut end = offset;
    for (index, c) in line_text[offset..].char_indices() {
        if !is_identifier_char(c) {
            break;
        }
        end = offset + index + c.len_utf8();
    }
    if start == end {
        return None;
    }
    Some(Word {
        name: line_text[start..end].to_string(),
        range: range_value(line, line_text, start, end),
    })
}

/// The byte offset in `line` of UTF-16 column `character`. A column past the
/// end is the end of the line, as the protocol says; one inside a surrogate
/// pair rounds up to the next character.
fn utf16_to_byte(line: &str, character: u64) -> usize {
    let mut units = 0u64;
    for (index, c) in line.char_indices() {
        if units >= character {
            return index;
        }
        units += c.len_utf16() as u64;
    }
    line.len()
}

fn byte_to_utf16(line: &str, byte: usize) -> u64 {
    line[..byte].encode_utf16().count() as u64
}

fn range_value(line_no: u64, line: &str, start: usize, end: usize) -> Value {
    json!({
        "start": { "line": line_no, "character": byte_to_utf16(line, start) },
        "end": { "line": line_no, "character": byte_to_utf16(line, end) },
    })
}

/// Byte ranges of `word` in `line` where it is not part of a longer identifier.
fn word_columns(line: &str, word: &str) -> Vec<(usize, usize)> {
    if word.is_empty() {
        return Vec::new();
    }
    line.match_indices(word)
        .filter(|(start, _)| {
            let before = line[..*start].chars().next_back();
            let after = line[start + word.len()..].chars().next();
            !before.is_some_and(is_identifier_char) && !after.is_some_and(is_identifier_char)
        })
        .map(|(start, _)| (start, start + word.len()))
        .collect()
}

/// The path of `params.textDocument.uri`, jailed to `root` (canonical).
fn resolve_text_document(params: &Value, root: &Path, method: &str) -> Result<PathBuf, RpcError> {
    let Some(uri) =
        params.get("textDocument").and_then(|value| value.get("uri")).and_then(Value::as_str)
    else {
        return Err(RpcError::invalid_params(format!(
            "invalid params: {method} requires textDocument.uri"
        )));
    };
    let path = file_uri_path(uri).map_err(RpcError::invalid_params)?;
    let resolved = jail_document(root, &path).map_err(|message| {
        if message == OUTSIDE_WORKSPACE {
            RpcError::invalid_params(message)
        } else {
            RpcError::internal(message)
        }
    })?;
    if !resolved.is_file() {
        return Err(RpcError::invalid_params("invalid params: textDocument uri is not a file"));
    }
    Ok(resolved)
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

/// Jail `candidate` to `workspace` (canonical).
///
/// A `..` component is refused before the candidate is opened. An absolute
/// path that canonicalizes outside the workspace is refused before anything
/// reads it.
fn jail_document(workspace: &Path, candidate: &Path) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return Err("invalid params: uri must be a file:// path".into());
    }
    if has_parent_dir(candidate) {
        return Err(OUTSIDE_WORKSPACE.into());
    }
    let resolved = match candidate.canonicalize() {
        Ok(path) => path,
        Err(_) => resolve_missing(workspace, candidate)?,
    };
    if resolved.starts_with(workspace) {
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;

    use serde_json::{json, Value};

    use super::{byte_to_utf16, serve_lsp, utf16_to_byte, word_at};

    fn frame(value: &Value) -> Vec<u8> {
        let body = value.to_string();
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    fn parse_frames(mut bytes: &[u8]) -> Vec<Value> {
        let mut found = Vec::new();
        while !bytes.is_empty() {
            let text = std::str::from_utf8(bytes).unwrap();
            let (head, rest) = text.split_once("\r\n\r\n").expect("header end");
            let length: usize = head.strip_prefix("Content-Length: ").unwrap().parse().unwrap();
            found.push(serde_json::from_str(&rest[..length]).unwrap());
            bytes = &bytes[head.len() + 4 + length..];
        }
        found
    }

    fn request(id: i64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    fn notification(method: &str) -> Value {
        json!({ "jsonrpc": "2.0", "method": method })
    }

    /// Run `messages` through `serve_lsp`; the exit code and every reply.
    fn session(workspace: &Path, messages: &[Value]) -> (u8, Vec<Value>) {
        let input: Vec<u8> = messages.iter().flat_map(frame).collect();
        let mut output = Vec::new();
        let code = serve_lsp(Cursor::new(input), &mut output, workspace).unwrap();
        (code, parse_frames(&output))
    }

    /// `initialize`, one request with id 2, `shutdown`, `exit`: the reply to it.
    fn ask(workspace: &Path, method: &str, params: Value) -> Value {
        let (code, replies) = session(
            workspace,
            &[
                request(1, "initialize", json!({})),
                request(2, method, params),
                request(3, "shutdown", Value::Null),
                notification("exit"),
            ],
        );
        assert_eq!(code, 0);
        assert_eq!(replies.len(), 3, "{replies:?}");
        replies[1].clone()
    }

    fn file_uri(path: &Path) -> String {
        format!("file://{}", path.display())
    }

    fn at(uri: &str, line: u64, character: u64) -> Value {
        json!({ "textDocument": { "uri": uri }, "position": { "line": line, "character": character } })
    }

    fn workspace_with_sources() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn helper(a: i32) -> i32 {\n    a + 1\n}\n\npub fn caller() {\n    let _ = helper(2);\n}\n",
        )
        .unwrap();
        fs::write(dir.path().join("calc.py"), "def helper(x):\n    return x\n\nhelper(1)\n")
            .unwrap();
        dir
    }

    #[test]
    fn identifier_columns_are_utf16_code_units() {
        // "😀" is one char, four bytes and two UTF-16 units.
        let line = "a😀 helper";
        assert_eq!(utf16_to_byte(line, 0), 0);
        assert_eq!(utf16_to_byte(line, 1), 1);
        assert_eq!(utf16_to_byte(line, 3), 5);
        assert_eq!(utf16_to_byte(line, 99), line.len());
        assert_eq!(byte_to_utf16(line, 6), 4);
        let word = word_at(line, 0, 5).expect("word");
        assert_eq!(word.name, "helper");
        assert_eq!(word.range["start"]["character"], 4);
        assert_eq!(word.range["end"]["character"], 10);
        // Just after the last character still names the identifier.
        assert_eq!(word_at(line, 0, 10).expect("word").name, "helper");
        assert!(word_at(line, 0, 3).is_none());
        assert!(word_at(line, 4, 0).is_none());
    }

    #[test]
    fn session_follows_the_lifecycle_and_exit_codes() {
        let dir = workspace_with_sources();
        let (code, replies) = session(
            dir.path(),
            &[
                request(1, "workspace/symbol", json!({ "query": "x" })),
                request(2, "initialize", json!({})),
                request(3, "initialize", json!({})),
                notification("initialized"),
                notification("textDocument/didOpen"),
                request(4, "shutdown", Value::Null),
                request(5, "workspace/symbol", json!({ "query": "x" })),
                notification("exit"),
                request(6, "workspace/symbol", json!({ "query": "x" })),
            ],
        );
        assert_eq!(code, 0);
        assert_eq!(replies.len(), 5, "{replies:?}");
        assert_eq!(replies[0]["error"]["code"], -32002);
        assert_eq!(replies[1]["result"]["serverInfo"]["name"], "beast");
        assert_eq!(replies[2]["error"]["code"], -32600);
        assert!(replies[3]["result"].is_null() && replies[3].get("error").is_none());
        assert_eq!(replies[4]["error"]["code"], -32600);

        let (code, replies) =
            session(dir.path(), &[request(1, "initialize", json!({})), notification("exit")]);
        assert_eq!((code, replies.len()), (1, 1));
        let (code, _) = session(dir.path(), &[request(1, "initialize", json!({}))]);
        assert_eq!(code, 1, "end of input without shutdown");
    }

    #[test]
    fn initialize_advertises_exactly_the_supported_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let (_, replies) = session(dir.path(), &[request(1, "initialize", json!({}))]);
        let capabilities = &replies[0]["result"]["capabilities"];
        let mut keys: Vec<&str> =
            capabilities.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "definitionProvider",
                "documentSymbolProvider",
                "hoverProvider",
                "positionEncoding",
                "referencesProvider",
                "workspaceSymbolProvider"
            ]
        );
        assert_eq!(capabilities["positionEncoding"], "utf-16");
    }

    #[test]
    fn broken_framing_ends_the_session_with_an_error() {
        let dir = tempfile::tempdir().unwrap();
        for input in [
            &b"Content-Type: x\r\n\r\n{}"[..],
            b"Content-Length: abc\r\n\r\n",
            b"Content-Length: 50\r\n\r\n{}",
            b"no colon here\r\n\r\n",
            b"Content-Length: 99999999999\r\n\r\n",
        ] {
            let mut output = Vec::new();
            assert!(serve_lsp(Cursor::new(input), &mut output, dir.path()).is_err(), "{input:?}");
        }
        // A body that is not JSON is a JSON-RPC error and the session goes on.
        let mut input = b"Content-Length: 5\r\n\r\nnot j".to_vec();
        input.extend(frame(&request(1, "initialize", json!({}))));
        let mut output = Vec::new();
        serve_lsp(Cursor::new(input), &mut output, dir.path()).unwrap();
        let replies = parse_frames(&output);
        assert_eq!(replies[0]["error"]["code"], -32700);
        assert_eq!(replies[1]["id"], 1);
    }

    #[test]
    fn unsupported_requests_get_method_not_found() {
        let dir = tempfile::tempdir().unwrap();
        for method in [
            "textDocument/completion",
            "textDocument/rename",
            "textDocument/diagnostic",
            "textDocument/documentHighlight",
            "beast/notAMethod",
        ] {
            let reply = ask(dir.path(), method, json!({}));
            assert!(reply.get("result").is_none(), "{method}: {reply}");
            assert_eq!(reply["error"]["code"], -32601, "{method}: {reply}");
            let message = reply["error"]["message"].as_str().unwrap();
            assert!(message.contains(method) && message.contains("read-only"), "{message}");
        }
    }

    #[test]
    fn definition_references_and_hover_follow_the_cursor() {
        let dir = workspace_with_sources();
        let root = dir.path().canonicalize().unwrap();
        let lib = file_uri(&root.join("src/lib.rs"));

        // `helper` in `let _ = helper(2);` is columns 12..18 of line 5.
        let reply = ask(dir.path(), "textDocument/definition", at(&lib, 5, 14));
        let found = reply["result"].as_array().unwrap();
        assert_eq!(found.len(), 1, "the Python helper is another language: {reply}");
        assert_eq!(found[0]["uri"], lib);
        assert_eq!(found[0]["range"]["start"], json!({ "line": 0, "character": 7 }));
        assert_eq!(found[0]["range"]["end"], json!({ "line": 0, "character": 13 }));

        let reply = ask(dir.path(), "textDocument/hover", at(&lib, 5, 18));
        let value = reply["result"]["contents"]["value"].as_str().unwrap();
        assert!(value.contains("pub fn helper(a: i32) -> i32"), "{value}");
        assert!(value.contains("src/lib.rs:1"), "{value}");
        assert_eq!(reply["result"]["range"]["start"]["character"], 12);
        assert!(ask(dir.path(), "textDocument/hover", at(&lib, 5, 1))["result"].is_null());

        let mut params = at(&lib, 0, 8);
        params["context"] = json!({ "includeDeclaration": false });
        let reply = ask(dir.path(), "textDocument/references", params.clone());
        let found = reply["result"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{reply}");
        assert_eq!(found[0]["range"]["start"], json!({ "line": 5, "character": 12 }));
        params["context"] = json!({ "includeDeclaration": true });
        let reply = ask(dir.path(), "textDocument/references", params);
        assert_eq!(reply["result"].as_array().unwrap().len(), 2, "{reply}");

        let reply =
            ask(dir.path(), "textDocument/definition", json!({ "textDocument": { "uri": lib } }));
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
        assert!(reply["error"]["message"].as_str().unwrap().contains("position.character"));
    }

    #[test]
    fn symbols_are_lsp_symbol_information() {
        let dir = workspace_with_sources();
        let root = dir.path().canonicalize().unwrap();
        let lib = file_uri(&root.join("src/lib.rs"));
        let reply = ask(
            dir.path(),
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": lib } }),
        );
        let names: Vec<&str> = reply["result"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["helper", "caller"], "calls are not symbols: {reply}");
        assert_eq!(reply["result"][0]["kind"], 12);
        assert_eq!(reply["result"][1]["location"]["range"]["start"]["line"], 4);

        let reply = ask(dir.path(), "workspace/symbol", json!({ "query": "HELP" }));
        let found = reply["result"].as_array().unwrap();
        assert_eq!(found.len(), 2, "{reply}");
        assert!(found.iter().all(|item| item["name"] == "helper"));
        let paths: Vec<&str> = found.iter().map(|i| i["containerName"].as_str().unwrap()).collect();
        assert!(paths.contains(&"src/lib.rs") && paths.contains(&"calc.py"), "{paths:?}");
        assert_eq!(
            ask(dir.path(), "workspace/symbol", json!({ "query": "nothing_here" }))["result"],
            json!([])
        );
        assert_eq!(ask(dir.path(), "workspace/symbol", json!({}))["error"]["code"], -32602);
    }

    #[test]
    fn workspace_symbol_ranks_exact_then_prefix_and_caps_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = String::from("fn my_hit() {}\nfn hit_two() {}\nfn hit() {}\n");
        for index in 0..120 {
            source.push_str(&format!("fn hit_{index:03}() {{}}\n"));
        }
        fs::write(dir.path().join("lib.rs"), source).unwrap();
        let reply = ask(dir.path(), "workspace/symbol", json!({ "query": "hit" }));
        let found = reply["result"].as_array().unwrap();
        assert_eq!(found.len(), 100);
        assert_eq!(found[0]["name"], "hit");
        assert!(found[1..].iter().all(|item| item["name"] != "my_hit"), "contains ranks last");
        let all = ask(dir.path(), "workspace/symbol", json!({ "query": "" }));
        assert_eq!(all["result"].as_array().unwrap().len(), 100);
    }

    #[test]
    fn documents_outside_the_workspace_are_refused_before_a_read() {
        let dir = workspace_with_sources();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.rs");
        fs::write(&secret, "fn zz_outside_marker() {}\n").unwrap();
        fs::create_dir(dir.path().join("nested")).unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("link.rs")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();
        let uris = [
            file_uri(&secret),
            format!("file://{}/nested/../secret.rs", outside.path().display()),
            format!("file://{}/nested/%2e%2e/secret.rs", outside.path().display()),
            format!("file://{}/nested/%2E%2E/secret.rs", outside.path().display()),
            format!("file://{}/nested/../src/lib.rs", dir.path().display()),
            file_uri(&dir.path().join("link.rs")),
            file_uri(&dir.path().join("sub/secret.rs")),
        ];
        for method in [
            "textDocument/documentSymbol",
            "textDocument/definition",
            "textDocument/references",
            "textDocument/hover",
        ] {
            for uri in &uris {
                let reply = ask(dir.path(), method, at(uri, 0, 5));
                assert!(reply.get("result").is_none(), "{method} {uri}: {reply}");
                assert_eq!(reply["error"]["code"], -32602, "{method} {uri}: {reply}");
                let message = reply["error"]["message"].as_str().unwrap();
                assert!(message.contains("outside workspace"), "{method} {uri}: {reply}");
                assert!(!reply.to_string().contains("zz_outside_marker"), "{reply}");
            }
            for uri in ["http://example.com/a.rs", "file://host/a.rs", "file:///a%zz", "relative"] {
                let reply = ask(dir.path(), method, at(uri, 0, 0));
                assert_eq!(reply["error"]["code"], -32602, "{method} {uri}: {reply}");
            }
            let missing = file_uri(&dir.path().join("missing.rs"));
            let reply = ask(dir.path(), method, at(&missing, 0, 0));
            let message = reply["error"]["message"].as_str().unwrap();
            assert!(message.contains("not a file") && !message.contains("outside"), "{reply}");
        }
        assert_eq!(fs::read(&secret).unwrap(), b"fn zz_outside_marker() {}\n");
    }

    #[test]
    fn a_symlink_that_stays_inside_the_workspace_is_followed_and_encoded_uris_decode() {
        let dir = workspace_with_sources();
        let root = dir.path().canonicalize().unwrap();
        std::os::unix::fs::symlink(root.join("src/lib.rs"), root.join("alias.rs")).unwrap();
        fs::create_dir(root.join("my dir")).unwrap();
        fs::write(root.join("my dir/a b.rs"), "fn spaced() {}\n").unwrap();
        let reply = ask(
            dir.path(),
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": file_uri(&root.join("alias.rs")) } }),
        );
        assert_eq!(reply["result"][0]["name"], "helper", "{reply}");
        let uri = format!("file://{}/my%20dir/a%20b.rs", root.display());
        let reply = ask(
            dir.path(),
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": uri } }),
        );
        assert_eq!(reply["result"][0]["name"], "spaced", "{reply}");
        assert_eq!(reply["result"][0]["location"]["uri"], uri, "reply URIs are percent-encoded");
    }
}
