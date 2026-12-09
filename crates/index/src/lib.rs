//! Repository index.
//!
//! Function, class, struct, and type names for Rust, Python, TypeScript, TSX,
//! and Go come from Tree-sitter and are marked [`ParserKind::TreeSitter`].
//! A Rust, Python, TypeScript, TSX, or Go call whose function or callee is a
//! bare identifier, such as `helper()`, is stored from that same tree as a
//! symbol of kind `call` with [`Relationship::Inferred`]. It is not a
//! definition. A function definition keeps its existing kind (`fn`, `def`,
//! `function`, `func`, and the rest) and [`Relationship::Parsed`]. A method or
//! selector call such as `obj.helper()`, `obj.Helper()`, or `pkg.Helper()` is
//! not recorded. If Tree-sitter returns no syntax tree, that file uses the
//! grammar-light line parser and those symbols stay [`ParserKind::Line`]. The
//! line parser does not record calls. Import, `from`, and `use` edges are
//! [`Relationship::Inferred`].
//! This crate does not claim compiler-verified call graphs.
//!
//! [`search_content`] is a separate literal line scan of the same source files.
//! A comment or a string can match there without becoming a symbol.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use petgraph::graph::DiGraph;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relationship {
    Parsed,
    Inferred,
}

/// Which parser produced a symbol.
///
/// Tree-sitter is recorded only when a syntax tree was actually returned.
/// Hits from the line parser are always [`ParserKind::Line`], including the
/// fallback used when Tree-sitter returns no tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserKind {
    /// Grammar-light line parser, including a missing Tree-sitter tree.
    Line,
    /// A Tree-sitter syntax tree was returned for this file.
    TreeSitter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub line: u32,
    pub relationship: Relationship,
    pub parser: ParserKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportEdge {
    pub from: String,
    pub target: String,
    pub relationship: Relationship,
}

/// A test the parser can name from a Tree-sitter tree.
///
/// A Rust function with a `#[test]` attribute, or one whose attribute path ends
/// in `::test` such as `#[tokio::test]`. A Python `def test*` in a file named
/// `test_*.py` or `*_test.py`. A Go `func Test*` in a `*_test.go` file. For
/// JavaScript and TypeScript the whole `*.test.*` or `*.spec.*` file is one
/// test and `function` is [`None`], because those tests are anonymous callbacks.
/// `line..=end_line` is the span whose recorded calls belong to the test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestSite {
    pub function: Option<String>,
    pub path: String,
    pub line: u32,
    pub end_line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct CodeIndex {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportEdge>,
    pub tests: Vec<TestSite>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Boundary {
    pub crate_name: String,
    pub forbidden_dependencies: Vec<String>,
}

pub fn index_path(root: &Path) -> Result<CodeIndex, String> {
    let mut index = CodeIndex::default();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if skipped(path) {
            continue;
        }
        let Some(kind) = language(path) else {
            continue;
        };
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        let relative = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        parse_file(&relative, kind, &text, &mut index);
    }
    Ok(index)
}

/// What one file contributed to an index, kept with a hash of the text it was
/// parsed from.
#[derive(Debug)]
struct CachedFile {
    hash: u64,
    symbols: Vec<Symbol>,
    imports: Vec<ImportEdge>,
    tests: Vec<TestSite>,
}

/// Parsed files kept between calls of [`index_path_cached`], so a file whose
/// text has not changed is not parsed again. A cache belongs to one root.
#[derive(Debug, Default)]
pub struct IndexCache {
    files: std::collections::HashMap<String, CachedFile>,
}

/// An index and how much of it came from the cache.
#[derive(Debug)]
pub struct CachedIndex {
    pub index: CodeIndex,
    /// Files parsed in this call.
    pub parsed: usize,
    /// Files taken from the cache because their text hashed the same.
    pub reused: usize,
}

fn text_hash(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

/// [`index_path`] that reuses `cache`.
///
/// Every source file is read, and its text is hashed. A file is parsed only
/// when it is new or its hash differs from the cached one, so a change is never
/// missed because of a timestamp or a length. A file that is gone leaves the
/// cache. The result equals what [`index_path`] returns for the same tree.
/// The hash is not a cryptographic one: a collision would keep a stale entry.
pub fn index_path_cached(root: &Path, cache: &mut IndexCache) -> Result<CachedIndex, String> {
    let mut index = CodeIndex::default();
    let (mut parsed, mut reused) = (0usize, 0usize);
    let mut seen = std::collections::HashSet::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if skipped(path) {
            continue;
        }
        let Some(kind) = language(path) else {
            continue;
        };
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        let relative = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        let hash = text_hash(&text);
        if cache.files.get(&relative).is_none_or(|cached| cached.hash != hash) {
            let mut fresh = CodeIndex::default();
            parse_file(&relative, kind, &text, &mut fresh);
            cache.files.insert(
                relative.clone(),
                CachedFile {
                    hash,
                    symbols: fresh.symbols,
                    imports: fresh.imports,
                    tests: fresh.tests,
                },
            );
            parsed += 1;
        } else {
            reused += 1;
        }
        if let Some(file) = cache.files.get(&relative) {
            index.symbols.extend(file.symbols.iter().cloned());
            index.imports.extend(file.imports.iter().cloned());
            index.tests.extend(file.tests.iter().cloned());
        }
        seen.insert(relative);
    }
    cache.files.retain(|path, _| seen.contains(path));
    Ok(CachedIndex { index, parsed, reused })
}

/// One source line that contains a literal query.
///
/// This is a text scan of a line. It is not a parsed symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentHit {
    pub path: String,
    pub line: u32,
    pub text: String,
}

/// Return source lines under `root` whose text contains `query`.
///
/// Walks the same files as [`index_path`]: [`WalkDir`] with `follow_links(false)`,
/// skip `target`, `.git`, `node_modules`, and `.beast`, and read only files with
/// a recognized source extension. `line` is 1-based. A query that matches nothing
/// returns an empty vector. A symlink to a directory outside `root` is not read.
pub fn search_content(root: &Path, query: &str) -> Result<Vec<ContentHit>, String> {
    let root_canonical = root.canonicalize().ok();
    let mut hits = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if skipped(path) || language(path).is_none() {
            continue;
        }
        if canonical_path_escapes(root_canonical.as_deref(), path) {
            continue;
        }
        let Some(relative) = relative_inside_root(root, path) else {
            continue;
        };
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        for (offset, line) in text.lines().enumerate() {
            if !line.contains(query) {
                continue;
            }
            hits.push(ContentHit {
                path: relative.clone(),
                line: u32::try_from(offset + 1).unwrap_or(u32::MAX),
                text: line.to_string(),
            });
        }
    }
    Ok(hits)
}

fn canonical_path_escapes(root: Option<&Path>, path: &Path) -> bool {
    let Some(root) = root else {
        return false;
    };
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    !canonical.starts_with(root)
}

fn relative_inside_root(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    if relative.components().any(|component| matches!(component, std::path::Component::ParentDir)) {
        return None;
    }
    Some(relative.to_string_lossy().replace('\\', "/"))
}

fn skipped(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some("target" | ".git" | "node_modules" | ".beast")
        )
    })
}

fn language(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("rs") => Some("rust"),
        Some("py") => Some("python"),
        // `.ts` and `.js` use the TypeScript grammar. `.tsx` and `.jsx` use TSX.
        Some("ts" | "js") => Some("typescript"),
        Some("tsx" | "jsx") => Some("tsx"),
        Some("go") => Some("go"),
        _ => None,
    }
}

fn parse_file(path: &str, language: &str, text: &str, index: &mut CodeIndex) {
    match language {
        "rust" => parse_rust(path, text, index),
        "python" => parse_python(path, text, index),
        "typescript" => parse_typescript(path, text, index),
        "tsx" => parse_tsx(path, text, index),
        "go" => parse_go(path, text, index),
        _ => {}
    }
}

fn parse_rust(path: &str, text: &str, index: &mut CodeIndex) {
    if let Some(tree) = syntax_tree(text, tree_sitter_rust::LANGUAGE.into()) {
        collect_rust_symbols(path, text.as_bytes(), tree.root_node(), index);
        capture_rust_uses(path, text, index);
    } else {
        parse_rust_lines(path, text, index);
    }
}

fn parse_python(path: &str, text: &str, index: &mut CodeIndex) {
    if let Some(tree) = syntax_tree(text, tree_sitter_python::LANGUAGE.into()) {
        collect_definitions_and_plain_calls(
            path,
            text.as_bytes(),
            tree.root_node(),
            index,
            &python_symbol,
            "call",
            python_test,
        );
        capture_python_imports(path, text, index);
    } else {
        parse_python_lines(path, text, index);
    }
}

fn parse_typescript(path: &str, text: &str, index: &mut CodeIndex) {
    parse_typescript_with(path, text, index, tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into());
}

fn parse_tsx(path: &str, text: &str, index: &mut CodeIndex) {
    parse_typescript_with(path, text, index, tree_sitter_typescript::LANGUAGE_TSX.into());
}

fn parse_typescript_with(
    path: &str,
    text: &str,
    index: &mut CodeIndex,
    language: tree_sitter::Language,
) {
    if javascript_test_file(path) {
        let end_line = u32::try_from(text.lines().count()).unwrap_or(u32::MAX).max(1);
        index.tests.push(TestSite { function: None, path: path.to_string(), line: 1, end_line });
    }
    if let Some(tree) = syntax_tree(text, language) {
        collect_definitions_and_plain_calls(
            path,
            text.as_bytes(),
            tree.root_node(),
            index,
            &typescript_symbol,
            "call_expression",
            |_, _, _| false,
        );
        capture_typescript_imports(path, text, index);
    } else {
        parse_typescript_lines(path, text, index);
    }
}

/// Go definitions stay [`Relationship::Parsed`] with their existing kind.
/// A call expression whose function field is a bare identifier, such as
/// `helper()`, is an extra symbol of kind `call` and [`Relationship::Inferred`].
/// Both use [`ParserKind::TreeSitter`]. A selector call such as `obj.Helper()`
/// or `pkg.Helper()` is not recorded. If Tree-sitter returns no tree,
/// [`parse_go_lines`] records definitions only and does not invent calls.
fn parse_go(path: &str, text: &str, index: &mut CodeIndex) {
    if let Some(tree) = syntax_tree(text, tree_sitter_go::LANGUAGE.into()) {
        collect_definitions_and_plain_calls(
            path,
            text.as_bytes(),
            tree.root_node(),
            index,
            &go_symbol,
            "call_expression",
            go_test,
        );
        capture_go_imports(path, text, index);
    } else {
        parse_go_lines(path, text, index);
    }
}

/// Parse `text` with a grammar loaded through tree-sitter 0.24's safe API.
///
/// Callers pass a grammar crate's `LANGUAGE` constant (`LANGUAGE_TYPESCRIPT` or
/// `LANGUAGE_TSX` for TypeScript). Those constants are safe language values.
/// This crate keeps `unsafe_code` denied and does not touch the raw grammar
/// pointer. tree-sitter 0.24 accepts ABI 13..=14, and the pinned 0.23 grammar
/// crates emit ABI 14. A 0.25 grammar emits ABI 15, [`Parser::set_language`]
/// fails, and this returns [`None`]. Callers then keep the line parser, whose
/// symbols stay [`ParserKind::Line`].
fn syntax_tree(text: &str, language: tree_sitter::Language) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(text, None)
}

/// Definitions stay [`Relationship::Parsed`]. A call whose function field is a
/// plain identifier is an extra symbol of kind `call` and
/// [`Relationship::Inferred`]. Both use [`ParserKind::TreeSitter`].
fn collect_rust_symbols(path: &str, source: &[u8], node: Node<'_>, index: &mut CodeIndex) {
    if let Some((name, kind)) = rust_symbol(node, source) {
        if node.kind() == "function_item" && rust_test_attribute(node, source) {
            push_test(index, path, &name, node);
        }
        push_parsed_symbol(index, name, kind, path, node_line(node), ParserKind::TreeSitter);
    } else if let Some(name) = rust_plain_call_name(node, source) {
        push_inferred_symbol(index, name, "call", path, node_line(node), ParserKind::TreeSitter);
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_rust_symbols(path, source, child, index);
        }
    }
}

/// Definitions stay [`Relationship::Parsed`] with their existing kind.
/// A call node whose `function` or `callee` field is a bare identifier is an
/// extra symbol of kind `call` and [`Relationship::Inferred`]. Both use
/// [`ParserKind::TreeSitter`]. `call_kind` is `call` for Python and
/// `call_expression` for TypeScript, TSX, and Go. A definition for which
/// `is_test(path, name, kind)` holds is also a [`TestSite`].
fn collect_definitions_and_plain_calls(
    path: &str,
    source: &[u8],
    node: Node<'_>,
    index: &mut CodeIndex,
    symbol: &impl Fn(Node<'_>, &[u8]) -> Option<(String, &'static str)>,
    call_kind: &str,
    is_test: fn(&str, &str, &str) -> bool,
) {
    if let Some((name, kind)) = symbol(node, source) {
        if is_test(path, &name, kind) {
            push_test(index, path, &name, node);
        }
        push_parsed_symbol(index, name, kind, path, node_line(node), ParserKind::TreeSitter);
    } else if let Some(name) = plain_identifier_call_name(node, source, call_kind) {
        push_inferred_symbol(index, name, "call", path, node_line(node), ParserKind::TreeSitter);
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_definitions_and_plain_calls(
                path, source, child, index, symbol, call_kind, is_test,
            );
        }
    }
}

fn push_test(index: &mut CodeIndex, path: &str, name: &str, node: Node<'_>) {
    let end_line = u32::try_from(node.end_position().row.saturating_add(1)).unwrap_or(u32::MAX);
    index.tests.push(TestSite {
        function: Some(name.to_string()),
        path: path.to_string(),
        line: node_line(node),
        end_line,
    });
}

/// Whether the attributes directly above a Rust `function_item` include one
/// whose path is `test` or ends in `::test`, such as `#[test]` or
/// `#[tokio::test(flavor = "multi_thread")]`. `#[cfg(test)]` is not one.
/// Comments between the attributes and the function are skipped.
fn rust_test_attribute(node: Node<'_>, source: &[u8]) -> bool {
    let mut sibling = node.prev_named_sibling();
    while let Some(previous) = sibling {
        match previous.kind() {
            "attribute_item" => {
                let text = node_text(previous, source).unwrap_or_default();
                let inner = text.trim_start_matches("#[").trim_end_matches(']');
                let attribute_path = inner.split('(').next().unwrap_or("").trim();
                if attribute_path == "test" || attribute_path.ends_with("::test") {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => return false,
        }
        sibling = previous.prev_named_sibling();
    }
    false
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A `def test*` in `test_*.py` or `*_test.py`, as pytest collects by default.
fn python_test(path: &str, name: &str, kind: &str) -> bool {
    let file = file_name(path);
    kind == "def"
        && name.starts_with("test")
        && (file.starts_with("test_") || file.ends_with("_test.py"))
}

/// A `func Test*` in a `*_test.go` file.
fn go_test(path: &str, name: &str, kind: &str) -> bool {
    kind == "func" && name.starts_with("Test") && file_name(path).ends_with("_test.go")
}

/// A `*.test.*` or `*.spec.*` JavaScript or TypeScript file.
fn javascript_test_file(path: &str) -> bool {
    let file = file_name(path);
    file.contains(".test.") || file.contains(".spec.")
}

/// Name of a `call_kind` node whose function or callee field is an identifier.
///
/// `helper()` qualifies. `obj.helper()` stores an attribute or member
/// expression in that field, so this returns [`None`].
fn plain_identifier_call_name(node: Node<'_>, source: &[u8], call_kind: &str) -> Option<String> {
    if node.kind() != call_kind {
        return None;
    }
    let callee =
        node.child_by_field_name("function").or_else(|| node.child_by_field_name("callee"))?;
    if callee.kind() != "identifier" {
        return None;
    }
    node_text(callee, source)
}

fn rust_symbol(node: Node<'_>, source: &[u8]) -> Option<(String, &'static str)> {
    let kind = rust_symbol_kind(node.kind())?;
    rust_symbol_name(node, source).map(|name| (name, kind))
}

/// Name of a call expression whose function field is an identifier, as in `helper()`.
///
/// `obj.helper()` has a field expression in that field. `foo::helper()` is a
/// scoped identifier, and `helper::<u8>()` is a generic function. Those are
/// not plain identifiers, so this returns [`None`].
fn rust_plain_call_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    node_text(function, source)
}

fn python_symbol(node: Node<'_>, source: &[u8]) -> Option<(String, &'static str)> {
    let kind = match node.kind() {
        "function_definition" => "def",
        "class_definition" => "class",
        _ => return None,
    };
    field_text(node, source, "name").map(|name| (name, kind))
}

fn typescript_symbol(node: Node<'_>, source: &[u8]) -> Option<(String, &'static str)> {
    let kind = match node.kind() {
        "function_declaration"
        | "generator_function_declaration"
        | "function_signature"
        | "method_definition"
        | "method_signature"
        | "abstract_method_signature" => "function",
        "class_declaration" | "abstract_class_declaration" => "class",
        "interface_declaration" => "interface",
        "type_alias_declaration" => "type",
        "enum_declaration" => "enum",
        _ => return None,
    };
    let name = node.child_by_field_name("name")?;
    if !matches!(name.kind(), "identifier" | "type_identifier" | "property_identifier") {
        return None;
    }
    node_text(name, source).map(|text| (text, kind))
}

fn go_symbol(node: Node<'_>, source: &[u8]) -> Option<(String, &'static str)> {
    let kind = match node.kind() {
        "function_declaration" | "method_declaration" => "func",
        "type_spec" | "type_alias" => match node.child_by_field_name("type").map(|ty| ty.kind()) {
            Some("struct_type") => "struct",
            Some("interface_type") => "interface",
            _ => "type",
        },
        _ => return None,
    };
    field_text(node, source, "name").map(|name| (name, kind))
}

fn field_text(node: Node<'_>, source: &[u8], field: &str) -> Option<String> {
    node.child_by_field_name(field).and_then(|child| node_text(child, source))
}

fn rust_symbol_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "function_item" | "function_signature_item" => Some("fn"),
        "struct_item" => Some("struct"),
        "enum_item" => Some("enum"),
        "trait_item" => Some("trait"),
        "impl_item" => Some("impl"),
        _ => None,
    }
}

fn rust_symbol_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() == "impl_item" {
        return node.child_by_field_name("type").and_then(|ty| type_name(ty, source));
    }
    node.child_by_field_name("name").and_then(|name| node_text(name, source))
}

fn type_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "type_identifier" | "identifier" | "primitive_type" => node_text(node, source),
        "scoped_type_identifier" => {
            node.child_by_field_name("name").and_then(|child| type_name(child, source))
        }
        "generic_type" | "reference_type" | "pointer_type" | "bounded_type" => {
            node.child_by_field_name("type").and_then(|child| type_name(child, source))
        }
        _ => None,
    }
}

fn node_text(node: Node<'_>, source: &[u8]) -> Option<String> {
    let text = node.utf8_text(source).ok()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn node_line(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row.saturating_add(1)).unwrap_or(u32::MAX)
}

/// Line-parser symbols for Rust. Used when Tree-sitter returns no tree.
/// Every symbol recorded here is [`ParserKind::Line`].
fn parse_rust_lines(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |line_no, trimmed| {
        capture_prefix(
            path,
            line_no,
            trimmed,
            &["fn ", "struct ", "enum ", "trait ", "mod "],
            index,
        );
        capture_rust_use(path, trimmed, index);
    });
}

/// Line-parser symbols for Python. Used when Tree-sitter returns no tree.
/// Every symbol recorded here is [`ParserKind::Line`]. Calls are not recorded.
fn parse_python_lines(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |line_no, trimmed| {
        capture_prefix(path, line_no, trimmed, &["def ", "class "], index);
    });
    capture_python_imports(path, text, index);
}

/// Line-parser symbols for TypeScript and TSX. Used when Tree-sitter returns no
/// tree. Every symbol recorded here is [`ParserKind::Line`]. Calls are not
/// recorded.
fn parse_typescript_lines(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |line_no, trimmed| {
        capture_prefix(
            path,
            line_no,
            trimmed,
            &["function ", "class ", "export function ", "export class "],
            index,
        );
    });
    capture_typescript_imports(path, text, index);
}

/// Line-parser symbols for Go. Used when Tree-sitter returns no tree.
/// Every symbol recorded here is [`ParserKind::Line`]. Calls are not recorded.
fn parse_go_lines(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |line_no, trimmed| {
        capture_prefix(path, line_no, trimmed, &["func "], index);
    });
    capture_go_imports(path, text, index);
}

fn capture_rust_uses(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |_line_no, trimmed| capture_rust_use(path, trimmed, index));
}

fn for_trimmed_lines(text: &str, mut visit: impl FnMut(u32, &str)) {
    for (offset, line) in text.lines().enumerate() {
        let line_no = u32::try_from(offset + 1).unwrap_or(u32::MAX);
        let trimmed = line.trim().trim_start_matches("pub ").trim_start_matches("async ");
        visit(line_no, trimmed);
    }
}

fn capture_rust_use(path: &str, trimmed: &str, index: &mut CodeIndex) {
    let Some(rest) = trimmed.strip_prefix("use ") else {
        return;
    };
    push_import(index, path, rest.trim_end_matches(';'));
}

fn capture_python_imports(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |_line_no, trimmed| {
        if let Some(rest) =
            trimmed.strip_prefix("import ").or_else(|| trimmed.strip_prefix("from "))
        {
            push_import(index, path, rest);
        }
    });
}

fn capture_typescript_imports(path: &str, text: &str, index: &mut CodeIndex) {
    capture_statement_imports(path, text, index);
}

fn capture_go_imports(path: &str, text: &str, index: &mut CodeIndex) {
    capture_statement_imports(path, text, index);
}

fn capture_statement_imports(path: &str, text: &str, index: &mut CodeIndex) {
    for_trimmed_lines(text, |_line_no, trimmed| {
        if trimmed.starts_with("import ") {
            push_import(index, path, trimmed);
        }
    });
}

fn push_import(index: &mut CodeIndex, path: &str, target: &str) {
    index.imports.push(ImportEdge {
        from: path.to_string(),
        target: target.to_string(),
        relationship: Relationship::Inferred,
    });
}

fn capture_prefix(path: &str, line: u32, trimmed: &str, prefixes: &[&str], index: &mut CodeIndex) {
    for prefix in prefixes {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let name = rest
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .next()
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }
            push_parsed_symbol(index, name, prefix.trim(), path, line, ParserKind::Line);
        }
    }
}

fn push_parsed_symbol(
    index: &mut CodeIndex,
    name: String,
    kind: &str,
    path: &str,
    line: u32,
    parser: ParserKind,
) {
    push_symbol(index, name, kind, path, line, Relationship::Parsed, parser);
}

fn push_inferred_symbol(
    index: &mut CodeIndex,
    name: String,
    kind: &str,
    path: &str,
    line: u32,
    parser: ParserKind,
) {
    push_symbol(index, name, kind, path, line, Relationship::Inferred, parser);
}

fn push_symbol(
    index: &mut CodeIndex,
    name: String,
    kind: &str,
    path: &str,
    line: u32,
    relationship: Relationship,
    parser: ParserKind,
) {
    if name.is_empty() {
        return;
    }
    index.symbols.push(Symbol {
        name,
        kind: kind.to_string(),
        path: path.to_string(),
        line,
        relationship,
        parser,
    });
}

#[must_use]
pub fn impact(index: &CodeIndex, file: &str) -> Vec<String> {
    let stem = Path::new(file).file_stem().and_then(|stem| stem.to_str()).unwrap_or(file);
    let mut hits = Vec::new();
    for edge in &index.imports {
        if edge.from == file {
            continue;
        }
        if (edge.target.contains(stem) || edge.target.contains(file)) && !hits.contains(&edge.from)
        {
            hits.push(edge.from.clone());
        }
    }
    hits
}

/// Which rule selected an [`AffectedTest`]. The order is the ranking: a test
/// in a changed file first, then one that calls a changed definition, then one
/// whose file imports a changed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedRule {
    /// The test is in a changed file.
    InChangedFile,
    /// The test records a bare-name call to a name a changed file defines.
    CallsChangedSymbol,
    /// The test's file has an inferred import that [`impact`] matches to a
    /// changed file.
    ImportsChangedFile,
}

impl AffectedRule {
    /// The first two rules read the test itself. The import rule is inferred.
    #[must_use]
    pub fn direct(self) -> bool {
        self != Self::ImportsChangedFile
    }
}

/// A test [`tests_affected`] selected, with the rule that selected it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AffectedTest {
    pub path: String,
    /// [`None`] when the whole file is the test (JavaScript and TypeScript).
    pub function: Option<String>,
    pub line: u32,
    pub rule: AffectedRule,
    pub reason: String,
}

/// Tests in `index` a change to `changed` files can affect.
///
/// Each [`TestSite`] is reported at most once, under the first rule that
/// matches, in [`AffectedRule`] order: it is in a changed file; or a bare-name
/// call recorded inside its span names a definition in a changed file; or its
/// file imports a changed file by [`impact`]'s inferred, stem-based match.
/// Results are sorted by rule, then path, then line. Paths are compared as the
/// index stores them, relative to the indexed root with `/` separators, and a
/// leading `./` on a changed path is ignored.
///
/// This is static and name-based. A method call, a path call such as
/// `math::add()`, and a call inside a macro are not recorded, so a test that
/// reaches changed code only that way, or only through a helper, is missed. A
/// common name defined in a changed file can select tests that call another
/// function of that name. It reads no coverage data and runs nothing.
#[must_use]
pub fn tests_affected(index: &CodeIndex, changed: &[String]) -> Vec<AffectedTest> {
    let changed: BTreeSet<&str> =
        changed.iter().map(|path| path.trim_start_matches("./")).collect();
    let mut defined: Vec<(&str, &str)> = index
        .symbols
        .iter()
        .filter(|symbol| symbol.kind != "call" && changed.contains(symbol.path.as_str()))
        .map(|symbol| (symbol.name.as_str(), symbol.path.as_str()))
        .collect();
    defined.sort_unstable();
    defined.dedup_by_key(|(name, _)| *name);
    let importers: Vec<(String, &str)> = changed
        .iter()
        .flat_map(|file| impact(index, file).into_iter().map(move |from| (from, *file)))
        .collect();
    let mut hits = Vec::new();
    for test in &index.tests {
        let selected = if changed.contains(test.path.as_str()) {
            Some((AffectedRule::InChangedFile, format!("in changed file {}", test.path)))
        } else if let Some((name, file)) = index
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.kind == "call"
                    && symbol.path == test.path
                    && (test.line..=test.end_line).contains(&symbol.line)
            })
            .find_map(|call| defined.iter().find(|(name, _)| *name == call.name).copied())
        {
            Some((AffectedRule::CallsChangedSymbol, format!("calls {name} defined in {file}")))
        } else {
            importers.iter().find(|(from, _)| *from == test.path).map(|(_, file)| {
                (
                    AffectedRule::ImportsChangedFile,
                    format!("file imports changed file {file} (inferred)"),
                )
            })
        };
        if let Some((rule, reason)) = selected {
            hits.push(AffectedTest {
                path: test.path.clone(),
                function: test.function.clone(),
                line: test.line,
                rule,
                reason,
            });
        }
    }
    hits.sort_by(|a, b| (a.rule, &a.path, a.line).cmp(&(b.rule, &b.path, b.line)));
    hits
}

/// `from` paths of inferred import edges whose target contains `target_file`.
///
/// Only [`Relationship::Inferred`] edges are read. Each path is returned once,
/// in the order of the first matching edge, including a direct self-import.
/// A file that no such edge imports returns an empty vector. Import edges stay
/// inferred; this does not relabel them as [`Relationship::Parsed`].
#[must_use]
pub fn importers_of(index: &CodeIndex, target_file: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for edge in &index.imports {
        if edge.relationship != Relationship::Inferred {
            continue;
        }
        if edge.target.contains(target_file) && !hits.contains(&edge.from) {
            hits.push(edge.from.clone());
        }
    }
    hits
}

/// Recorded call sites for `name`, in index order.
///
/// Each string is `file:line name` for a symbol whose kind is `call` and whose
/// name equals `name`. A function definition of the same name is not included.
/// The same file and line are returned once. An unknown name returns an empty
/// vector. Only symbols the parser stored are read: a missing call is not
/// invented, and a method call is not resolved.
#[must_use]
pub fn callers_of(index: &CodeIndex, name: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen = Vec::<(&str, u32)>::new();
    for symbol in &index.symbols {
        if symbol.kind != "call" || symbol.name != name {
            continue;
        }
        if seen.iter().any(|(path, line)| *path == symbol.path && *line == symbol.line) {
            continue;
        }
        seen.push((symbol.path.as_str(), symbol.line));
        hits.push(format!("{}:{} {}", symbol.path, symbol.line, symbol.name));
    }
    hits
}

/// Recorded definitions for `name`, in index order.
///
/// Each string is `file:line name` for a symbol whose name equals `name` and
/// whose kind is not `call`. A call of the same name is not included. The same
/// file and line are returned once. An unknown name returns an empty vector.
/// Only symbols the parser stored are read: a missing definition is not invented.
#[must_use]
pub fn definitions_named(index: &CodeIndex, name: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen = Vec::<(&str, u32)>::new();
    for symbol in &index.symbols {
        if symbol.kind == "call" || symbol.name != name {
            continue;
        }
        if seen.iter().any(|(path, line)| *path == symbol.path && *line == symbol.line) {
            continue;
        }
        seen.push((symbol.path.as_str(), symbol.line));
        hits.push(format!("{}:{} {}", symbol.path, symbol.line, symbol.name));
    }
    hits
}

/// Groups of indexed files that import each other, directly or through others.
///
/// An import target is text such as `crate::b`, not a path. It is resolved to
/// an indexed file when exactly one file's stem equals one of the target's
/// segments, split on `::`, `/`, and `.`. A target that names no indexed file,
/// or more than one, adds no edge, so an external import or an ambiguous name
/// cannot produce a cycle. The result is inferred from text, like the edges.
#[must_use]
pub fn import_cycles(index: &CodeIndex) -> Vec<Vec<String>> {
    let mut files: Vec<&str> = index
        .imports
        .iter()
        .map(|edge| edge.from.as_str())
        .chain(index.symbols.iter().map(|symbol| symbol.path.as_str()))
        .collect();
    files.sort_unstable();
    files.dedup();
    let stem = |file: &str| {
        Path::new(file).file_stem().and_then(|stem| stem.to_str()).unwrap_or(file).to_string()
    };
    let resolve = |target: &str| -> Option<&str> {
        let mut found = None;
        for segment in target.split([':', '/', '.']) {
            if segment.is_empty() {
                continue;
            }
            for file in files.iter().filter(|file| stem(file) == segment) {
                if found.is_some_and(|known| known != *file) {
                    return None;
                }
                found = Some(*file);
            }
        }
        found
    };
    let mut graph = DiGraph::<String, ()>::new();
    let mut nodes = std::collections::HashMap::<String, petgraph::graph::NodeIndex>::new();
    let node = |graph: &mut DiGraph<String, ()>,
                nodes: &mut std::collections::HashMap<String, petgraph::graph::NodeIndex>,
                name: &str| {
        *nodes.entry(name.to_string()).or_insert_with(|| graph.add_node(name.to_string()))
    };
    for edge in &index.imports {
        let Some(target) = resolve(&edge.target) else {
            continue;
        };
        let from = node(&mut graph, &mut nodes, &edge.from);
        let to = node(&mut graph, &mut nodes, target);
        graph.add_edge(from, to, ());
    }
    let mut cycles: Vec<Vec<String>> = petgraph::algo::tarjan_scc(&graph)
        .into_iter()
        .filter(|component| component.len() > 1)
        .map(|component| {
            let mut names: Vec<String> = component
                .into_iter()
                .filter_map(|index| graph.node_weight(index).cloned())
                .collect();
            names.sort();
            names
        })
        .collect();
    cycles.sort();
    cycles
}

/// The directory whose children are the workspace's crates: `crates/` when it
/// exists, else the workspace itself. Boundary checks and the dependency graph
/// both discover members here, one directory level deep.
fn member_root(workspace: &Path) -> PathBuf {
    let crates = workspace.join("crates");
    if crates.is_dir() {
        crates
    } else {
        workspace.to_path_buf()
    }
}

/// Whether a declared boundary forbids `from` depending on `to`.
///
/// As in [`check_workspace_boundaries`], only the first rule naming `from`
/// applies, and `to` must be in its forbidden list. A test holds the two to the
/// same answer, so a caller that already knows an edge need not re-read manifests.
#[must_use]
pub fn boundary_forbids(rules: &[Boundary], from: &str, to: &str) -> bool {
    rules
        .iter()
        .find(|rule| rule.crate_name == from)
        .is_some_and(|rule| rule.forbidden_dependencies.iter().any(|name| name == to))
}

pub fn check_workspace_boundaries(workspace: &Path, rules: &[Boundary]) -> Vec<String> {
    let mut violations = Vec::new();
    let root = member_root(workspace);
    let entries = fs::read_dir(&root).ok();
    let Some(entries) = entries else {
        return vec![format!("could not read {}", root.display())];
    };
    for entry in entries.flatten() {
        let manifest = entry.path().join("Cargo.toml");
        if !manifest.exists() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&manifest) else {
            continue;
        };
        let Ok(value) = toml::from_str::<toml::Value>(&text) else {
            violations.push(format!("{} is not valid TOML", manifest.display()));
            continue;
        };
        let name = value
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(|name| name.as_str())
            .unwrap_or("")
            .to_string();
        let Some(rule) = rules.iter().find(|rule| rule.crate_name == name) else {
            continue;
        };
        let deps = dependency_names(&value);
        for forbidden in &rule.forbidden_dependencies {
            if deps.iter().any(|dep| dep == forbidden) {
                violations.push(format!(
                    "{name} depends on {forbidden}, which violates the declared boundary"
                ));
            }
        }
    }
    violations
}

fn dependency_names(manifest: &toml::Value) -> Vec<String> {
    let mut names = Vec::new();
    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(deps) = manifest.get(table).and_then(|value| value.as_table()) {
            names.extend(deps.keys().cloned());
        }
    }
    names
}

/// The manifest table a dependency edge was declared in.
///
/// The variants are ordered normal, dev, build, and the names serialize in
/// lower case. An edge in two tables is two edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyKind {
    Normal,
    Dev,
    Build,
}

impl DependencyKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Dev => "dev",
            Self::Build => "build",
        }
    }
}

/// One workspace crate depending on another workspace crate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    pub kind: DependencyKind,
}

/// The workspace members and the dependency edges between them, sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyGraph {
    pub crates: BTreeSet<String>,
    pub edges: BTreeSet<DependencyEdge>,
}

/// Dependencies of each manifest table kind, including the same tables under
/// `[target.<cfg>.*]`.
fn dependency_tables(manifest: &toml::Value) -> Vec<(DependencyKind, &toml::Table)> {
    const KINDS: [(&str, DependencyKind); 3] = [
        ("dependencies", DependencyKind::Normal),
        ("dev-dependencies", DependencyKind::Dev),
        ("build-dependencies", DependencyKind::Build),
    ];
    let mut tables = Vec::new();
    let mut scopes = vec![manifest];
    if let Some(targets) = manifest.get("target").and_then(|value| value.as_table()) {
        scopes.extend(targets.values());
    }
    for scope in scopes {
        for (key, kind) in KINDS {
            if let Some(table) = scope.get(key).and_then(|value| value.as_table()) {
                tables.push((kind, table));
            }
        }
    }
    tables
}

/// The package a dependency entry names: its `package = "..."` rename, else the
/// rename on the `[workspace.dependencies]` entry it inherits with
/// `workspace = true`, else the entry's key.
fn dependency_package<'a>(
    key: &'a str,
    spec: &'a toml::Value,
    workspace_deps: &'a toml::Table,
) -> &'a str {
    let rename = |value: &'a toml::Value| value.get("package").and_then(|name| name.as_str());
    if let Some(name) = rename(spec) {
        return name;
    }
    let inherits = spec.get("workspace").and_then(|flag| flag.as_bool()) == Some(true);
    if inherits {
        if let Some(name) = workspace_deps.get(key).and_then(rename) {
            return name;
        }
    }
    key
}

/// The dependency graph between the crates of a Cargo workspace.
///
/// Members are found the way [`check_workspace_boundaries`] finds them: each
/// directory under `crates/` (or under the workspace, when it has no `crates/`)
/// that holds a `Cargo.toml` with a `[package]` name. A dependency becomes an
/// edge only when the package it names is one of those members, so a registry
/// crate adds nothing. A `path` dependency is matched by the same name; an entry
/// with `workspace = true` is resolved through `[workspace.dependencies]` in the
/// workspace's own `Cargo.toml` when that table renames the package.
/// `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` stay apart
/// as [`DependencyKind`], including under `[target.<cfg>.*]`. Cargo workspaces
/// only: the `members` list is not read, and nothing is run.
///
/// # Errors
/// When the member directory cannot be read, a manifest cannot be read or is not
/// valid TOML, or no member has a package name. An unreadable manifest is an
/// error here, not a skipped crate, so a baseline never silently lacks one.
pub fn workspace_dependency_graph(workspace: &Path) -> Result<DependencyGraph, String> {
    let root_manifest = workspace.join("Cargo.toml");
    let workspace_deps = if root_manifest.exists() {
        let text = fs::read_to_string(&root_manifest)
            .map_err(|error| format!("could not read {}: {error}", root_manifest.display()))?;
        let value = toml::from_str::<toml::Value>(&text)
            .map_err(|error| format!("{} is not valid TOML: {error}", root_manifest.display()))?;
        value
            .get("workspace")
            .and_then(|table| table.get("dependencies"))
            .and_then(|table| table.as_table())
            .cloned()
            .unwrap_or_default()
    } else {
        toml::Table::new()
    };
    let root = member_root(workspace);
    let entries = fs::read_dir(&root)
        .map_err(|error| format!("could not read {}: {error}", root.display()))?;
    let mut members = Vec::<(String, toml::Value)>::new();
    for entry in entries.flatten() {
        let manifest = entry.path().join("Cargo.toml");
        if !manifest.exists() {
            continue;
        }
        let text = fs::read_to_string(&manifest)
            .map_err(|error| format!("could not read {}: {error}", manifest.display()))?;
        let value = toml::from_str::<toml::Value>(&text)
            .map_err(|error| format!("{} is not valid TOML: {error}", manifest.display()))?;
        let name = value
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(|name| name.as_str())
            .map(str::to_string);
        if let Some(name) = name {
            members.push((name, value));
        }
    }
    if members.is_empty() {
        return Err(format!("no crate with a [package] name found under {}", root.display()));
    }
    let crates: BTreeSet<String> = members.iter().map(|(name, _)| name.clone()).collect();
    let mut edges = BTreeSet::new();
    for (name, manifest) in &members {
        for (kind, table) in dependency_tables(manifest) {
            for (key, spec) in table {
                let target = dependency_package(key, spec, &workspace_deps);
                if target != name && crates.contains(target) {
                    edges.insert(DependencyEdge {
                        from: name.clone(),
                        to: target.to_string(),
                        kind,
                    });
                }
            }
        }
    }
    Ok(DependencyGraph { crates, edges })
}

#[must_use]
pub fn relative_manifest(root: &Path, crate_name: &str) -> PathBuf {
    root.join("crates").join(crate_name).join("Cargo.toml")
}

fn package_name(manifest: &Path) -> Option<String> {
    let value = toml::from_str::<toml::Value>(&fs::read_to_string(manifest).ok()?).ok()?;
    Some(value.get("package")?.get("name")?.as_str()?.to_string())
}

/// Crate names in `rules` that no manifest in the workspace declares.
///
/// [`check_workspace_boundaries`] skips such a rule without a word, so a
/// misspelt name checks nothing. The manifest at [`relative_manifest`] is read
/// first; the other crate directories are read only when it is absent or
/// declares a different package.
#[must_use]
pub fn unmatched_boundaries(workspace: &Path, rules: &[Boundary]) -> Vec<String> {
    let root = member_root(workspace);
    let mut scanned: Option<Vec<String>> = None;
    let mut unmatched = Vec::new();
    for rule in rules {
        let direct = relative_manifest(workspace, &rule.crate_name);
        if package_name(&direct).as_deref() == Some(rule.crate_name.as_str()) {
            continue;
        }
        let names = scanned.get_or_insert_with(|| {
            fs::read_dir(&root)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| package_name(&entry.path().join("Cargo.toml")))
                .collect()
        });
        if !names.contains(&rule.crate_name) {
            unmatched.push(rule.crate_name.clone());
        }
    }
    unmatched
}

#[cfg(test)]
mod tests {
    use super::{
        boundary_forbids, callers_of, check_workspace_boundaries, definitions_named, impact,
        importers_of, index_path, index_path_cached, parse_go_lines, parse_python_lines,
        parse_rust_lines, parse_typescript_lines, search_content, tests_affected,
        workspace_dependency_graph, AffectedRule, Boundary, CodeIndex, ContentHit, DependencyEdge,
        DependencyKind, ImportEdge, IndexCache, ParserKind, Relationship, Symbol,
    };
    use std::collections::BTreeSet;
    use std::fs;
    #[cfg(unix)]
    use std::path::{Component, Path};

    #[test]
    fn indexes_symbols_and_inferred_impact() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\nstruct Point {}\nuse crate::other;\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/main.rs"), "use crate::lib;\nfn main() {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert!(index
            .symbols
            .iter()
            .any(|symbol| { symbol.name == "add" && symbol.relationship == Relationship::Parsed }));
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
        let hits = impact(&index, "src/lib.rs");
        assert!(hits.iter().any(|path| path.ends_with("main.rs")), "{hits:?}");
    }

    #[test]
    fn a_cached_index_parses_only_what_changed_and_equals_a_fresh_one() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        let (lib, main, gone) = (
            dir.path().join("src/lib.rs"),
            dir.path().join("src/main.rs"),
            dir.path().join("x.py"),
        );
        fs::write(&lib, "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
        fs::write(&main, "use crate::lib;\nfn main() { add(1, 2); }\n").unwrap();
        fs::write(&gone, "def old_name():\n    pass\n").unwrap();
        let same = |left: &CodeIndex, right: &CodeIndex| {
            assert_eq!(left.symbols, right.symbols);
            assert_eq!(left.imports, right.imports);
        };

        let mut cache = IndexCache::default();
        let first = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((first.parsed, first.reused), (3, 0));
        same(&first.index, &index_path(dir.path()).unwrap());

        // Nothing changed: nothing is parsed again, and the answer is the same.
        let second = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((second.parsed, second.reused), (0, 3));
        same(&second.index, &first.index);

        // A change of the same length is still seen, because the text is hashed.
        fs::write(&lib, "pub fn sub(a: i32, b: i32) -> i32 { a - b }\n").unwrap();
        let third = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((third.parsed, third.reused), (1, 2));
        assert!(third.index.symbols.iter().any(|symbol| symbol.name == "sub"));
        assert!(!third
            .index
            .symbols
            .iter()
            .any(|symbol| symbol.name == "add" && symbol.kind == "fn"));
        same(&third.index, &index_path(dir.path()).unwrap());

        // A deleted file leaves the index and the cache.
        fs::remove_file(&gone).unwrap();
        let fourth = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((fourth.parsed, fourth.reused), (0, 2));
        assert!(!fourth.index.symbols.iter().any(|symbol| symbol.name == "old_name"));
        same(&fourth.index, &index_path(dir.path()).unwrap());
    }

    #[test]
    fn boundary_check_flags_forbidden_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let crate_dir = dir.path().join("crates").join("kernel");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"beast-kernel\"\nversion = \"0.1.0\"\n\n[dependencies]\nbeast-cli = \"0.1\"\n",
        )
        .unwrap();
        let violations = check_workspace_boundaries(
            dir.path(),
            &[Boundary {
                crate_name: "beast-kernel".into(),
                forbidden_dependencies: vec!["beast-cli".into()],
            }],
        );
        assert_eq!(violations.len(), 1);
        assert!(violations[0].contains("beast-cli"));
    }

    fn write_member(root: &std::path::Path, dir: &str, manifest: &str) {
        let path = root.join("crates").join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("Cargo.toml"), manifest).unwrap();
    }

    fn edge(from: &str, to: &str, kind: DependencyKind) -> DependencyEdge {
        DependencyEdge { from: from.into(), to: to.into(), kind }
    }

    #[test]
    fn dependency_graph_keeps_normal_dev_and_build_apart_and_ignores_outsiders() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
             core-lib = { package = \"core\", path = \"crates/core\" }\nrenamed = { package = \"util\", path = \"crates/util\" }\n\
             serde = \"1\"\n",
        )
        .unwrap();
        write_member(
            dir.path(),
            "core",
            "[package]\nname = \"core\"\n\n[dependencies]\nserde = \"1\"\n",
        );
        write_member(dir.path(), "util", "[package]\nname = \"util\"\n");
        write_member(
            dir.path(),
            "app",
            "[package]\nname = \"app\"\n\n[dependencies]\ncore-lib.workspace = true\n\
             renamed.workspace = true\nserde = \"1\"\n\n[dev-dependencies]\nutil = { path = \"../util\" }\n\
             core = { path = \"../core\" }\n\n[build-dependencies]\nutil = { path = \"../util\" }\n\n\
             [target.'cfg(unix)'.dependencies]\ncore = { path = \"../core\" }\n",
        );
        let graph = workspace_dependency_graph(dir.path()).unwrap();
        assert_eq!(
            graph.crates.iter().map(String::as_str).collect::<Vec<_>>(),
            ["app", "core", "util"]
        );
        // `core-lib.workspace = true` and `renamed.workspace = true` resolve through the
        // `package` rename in `[workspace.dependencies]`; `serde` is not a member, and the
        // `[target.'cfg(unix)'.dependencies]` entry repeats an edge already recorded.
        let expected: BTreeSet<DependencyEdge> = [
            edge("app", "util", DependencyKind::Normal),
            edge("app", "util", DependencyKind::Dev),
            edge("app", "util", DependencyKind::Build),
            edge("app", "core", DependencyKind::Normal),
            edge("app", "core", DependencyKind::Dev),
        ]
        .into_iter()
        .collect();
        assert_eq!(graph.edges, expected);
    }

    #[test]
    fn dependency_graph_errors_name_the_problem_instead_of_dropping_a_crate() {
        let dir = tempfile::tempdir().unwrap();
        assert!(workspace_dependency_graph(dir.path()).unwrap_err().contains("no crate"));
        write_member(dir.path(), "good", "[package]\nname = \"good\"\n");
        write_member(dir.path(), "bad", "[package\nname = ");
        let error = workspace_dependency_graph(dir.path()).unwrap_err();
        assert!(error.contains("bad") && error.contains("not valid TOML"), "{error}");
    }

    #[test]
    fn boundary_forbids_agrees_with_the_boundary_check() {
        let dir = tempfile::tempdir().unwrap();
        write_member(
            dir.path(),
            "a",
            "[package]\nname = \"a\"\n\n[dependencies]\nb = \"1\"\n\n[dev-dependencies]\nc = \"1\"\n",
        );
        let rules = [
            Boundary {
                crate_name: "a".into(),
                forbidden_dependencies: vec!["b".into(), "z".into()],
            },
            Boundary { crate_name: "a".into(), forbidden_dependencies: vec!["c".into()] },
        ];
        let violations = check_workspace_boundaries(dir.path(), &rules);
        for to in ["b", "c", "z"] {
            let reported =
                violations.iter().any(|line| line.contains(&format!("depends on {to},")));
            let declared = ["b", "c"].contains(&to);
            // The check reports a declared dependency that the first rule forbids.
            assert_eq!(reported, declared && boundary_forbids(&rules, "a", to), "{to}");
        }
        assert!(boundary_forbids(&rules, "a", "b"));
        assert!(!boundary_forbids(&rules, "a", "c"), "only the first rule for a crate applies");
        assert!(!boundary_forbids(&rules, "other", "b"));
    }

    #[test]
    fn rust_tree_sitter_finds_function_and_struct() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "fn documented() {}\nstruct Crate {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "fn")
            .expect("fn documented");
        assert_eq!(documented.line, 1);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        let crate_symbol = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "Crate" && symbol.kind == "struct")
            .expect("struct Crate");
        assert_eq!(crate_symbol.line, 2);
        assert_eq!(crate_symbol.parser, ParserKind::TreeSitter);
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::TreeSitter));
    }

    #[test]
    fn rust_tree_sitter_finds_enum_trait_and_impl_types() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "enum Color { Red }\ntrait Show { fn show(&self); }\nimpl Show for Color {}\nimpl Color {}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "Color"
                && symbol.kind == "enum"
                && symbol.parser == ParserKind::TreeSitter
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "Show"
                && symbol.kind == "trait"
                && symbol.parser == ParserKind::TreeSitter
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "show" && symbol.kind == "fn" && symbol.parser == ParserKind::TreeSitter
        }));
        assert_eq!(
            index
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.name == "Color"
                        && symbol.kind == "impl"
                        && symbol.parser == ParserKind::TreeSitter
                })
                .count(),
            2
        );
    }

    #[test]
    fn rust_tree_sitter_records_plain_identifier_calls_as_inferred() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "\
fn helper() {}
fn documented() {
    helper();
    other();
    obj.helper();
    foo::helper();
    helper::<u8>();
    (helper)();
    helper!();
    let _ = \"helper()\";
}
// helper()
",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();

        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "fn")
            .expect("fn documented");
        assert_eq!(documented.line, 2);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);

        let helper_fn = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "helper" && symbol.kind == "fn")
            .expect("fn helper");
        assert_eq!(helper_fn.line, 1);
        assert_eq!(helper_fn.relationship, Relationship::Parsed);
        assert_eq!(helper_fn.parser, ParserKind::TreeSitter);
        assert_eq!(
            index
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.name == "helper" && symbol.relationship == Relationship::Parsed
                })
                .count(),
            1
        );

        let mut calls: Vec<_> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == "call")
            .map(|symbol| {
                (
                    symbol.name.clone(),
                    symbol.line,
                    symbol.path.clone(),
                    symbol.relationship.clone(),
                    symbol.parser,
                )
            })
            .collect();
        calls.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
        assert_eq!(
            calls,
            vec![
                (
                    "helper".to_string(),
                    3,
                    "lib.rs".to_string(),
                    Relationship::Inferred,
                    ParserKind::TreeSitter,
                ),
                (
                    "other".to_string(),
                    4,
                    "lib.rs".to_string(),
                    Relationship::Inferred,
                    ParserKind::TreeSitter,
                ),
            ]
        );
    }

    #[test]
    fn typescript_python_and_tsx_record_plain_identifier_calls() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.py"),
            "def documented():\n    helper()\n    obj.helper()\n    \"helper()\"\n\nclass Crate:\n    pass\n# helper()\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.ts"),
            "function documented() { helper(); obj.helper(); \"helper()\"; }\n// helper()\nclass Crate { method() { return 1; } }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.tsx"),
            "function documented() { helper(); obj.helper(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.go"),
            "package sample\n\nfunc Documented() {\n    helper()\n}\n\ntype Crate struct{}\n\nfunc (c Crate) Method() {\n    c.Helper()\n}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();

        assert_eq!(
            call_records_in(&index, "sample.py"),
            vec![("helper".into(), 2, Relationship::Inferred, ParserKind::TreeSitter)]
        );
        assert_eq!(
            call_records_in(&index, "sample.ts"),
            vec![("helper".into(), 1, Relationship::Inferred, ParserKind::TreeSitter)]
        );
        assert_eq!(
            call_records_in(&index, "sample.tsx"),
            vec![("helper".into(), 1, Relationship::Inferred, ParserKind::TreeSitter)]
        );
        assert_eq!(
            call_records_in(&index, "sample.go"),
            vec![("helper".into(), 4, Relationship::Inferred, ParserKind::TreeSitter)]
        );

        let helper_callers = callers_of(&index, "helper");
        assert!(helper_callers.iter().any(|hit| hit == "sample.py:2 helper"), "{helper_callers:?}");
        assert!(helper_callers.iter().any(|hit| hit == "sample.ts:1 helper"), "{helper_callers:?}");
        assert!(
            helper_callers.iter().any(|hit| hit == "sample.tsx:1 helper"),
            "{helper_callers:?}"
        );
        assert!(helper_callers.iter().any(|hit| hit == "sample.go:4 helper"), "{helper_callers:?}");
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "Documented"), Vec::<String>::new());

        assert_eq!(
            symbol_keys_in(&index, "sample.py"),
            vec![
                ("Crate".into(), "class".into()),
                ("documented".into(), "def".into()),
                ("helper".into(), "call".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.ts"),
            vec![
                ("Crate".into(), "class".into()),
                ("documented".into(), "function".into()),
                ("helper".into(), "call".into()),
                ("method".into(), "function".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.tsx"),
            vec![("documented".into(), "function".into()), ("helper".into(), "call".into())]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.go"),
            vec![
                ("Crate".into(), "struct".into()),
                ("Documented".into(), "func".into()),
                ("Method".into(), "func".into()),
                ("helper".into(), "call".into()),
            ]
        );
        assert!(index.symbols.iter().filter(|symbol| symbol.kind != "call").all(|symbol| {
            symbol.relationship == Relationship::Parsed && symbol.parser == ParserKind::TreeSitter
        }));
        for path in ["sample.py", "sample.ts", "sample.tsx"] {
            let documented = index
                .symbols
                .iter()
                .find(|symbol| symbol.path == path && symbol.name == "documented")
                .expect(path);
            assert_ne!(documented.kind, "call");
            assert_eq!(documented.relationship, Relationship::Parsed);
            assert_eq!(documented.parser, ParserKind::TreeSitter);
        }
    }

    #[test]
    fn python_and_typescript_call_and_definition_stay_distinct() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.py"),
            "def helper():\n    return 1\n\ndef documented():\n    helper()\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.ts"),
            "function helper() { return 1; }\nfunction documented() { helper(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.tsx"),
            "function helper() { return 1; }\nfunction documented() { helper(); }\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        for (path, definition_kind) in
            [("sample.py", "def"), ("sample.ts", "function"), ("sample.tsx", "function")]
        {
            let named: Vec<_> = index
                .symbols
                .iter()
                .filter(|symbol| symbol.path == path && symbol.name == "helper")
                .collect();
            assert_eq!(named.len(), 2, "{path}");
            assert_eq!(
                named.iter().filter(|symbol| symbol.relationship == Relationship::Parsed).count(),
                1,
                "{path}"
            );
            assert!(named.iter().any(|symbol| {
                symbol.kind == definition_kind
                    && symbol.relationship == Relationship::Parsed
                    && symbol.parser == ParserKind::TreeSitter
            }));
            assert!(named.iter().any(|symbol| {
                symbol.kind == "call"
                    && symbol.relationship == Relationship::Inferred
                    && symbol.parser == ParserKind::TreeSitter
            }));
        }
        assert!(callers_of(&index, "helper").iter().any(|hit| hit == "sample.py:5 helper"));
        assert!(callers_of(&index, "helper").iter().any(|hit| hit == "sample.ts:2 helper"));
        assert!(callers_of(&index, "helper").iter().any(|hit| hit == "sample.tsx:2 helper"));
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
    }

    #[test]
    fn python_and_typescript_line_parsers_do_not_record_identifier_calls() {
        let mut index = CodeIndex::default();
        parse_python_lines(
            "sample.py",
            "def documented():\n    helper()\n    obj.helper()\n",
            &mut index,
        );
        parse_typescript_lines(
            "sample.ts",
            "function documented() { helper(); obj.helper(); }\n",
            &mut index,
        );
        parse_typescript_lines(
            "sample.tsx",
            "function documented() { helper(); obj.helper(); }\n",
            &mut index,
        );
        assert!(index.symbols.iter().all(|symbol| symbol.kind != "call"));
        assert_eq!(callers_of(&index, "helper"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert!(index.symbols.iter().any(|symbol| {
            symbol.path == "sample.py"
                && symbol.name == "documented"
                && symbol.kind == "def"
                && symbol.parser == ParserKind::Line
                && symbol.relationship == Relationship::Parsed
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.path == "sample.ts"
                && symbol.name == "documented"
                && symbol.kind == "function"
                && symbol.parser == ParserKind::Line
                && symbol.relationship == Relationship::Parsed
        }));
    }

    #[test]
    fn go_records_plain_identifier_calls() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.go"),
            "\
package sample

func documented() {
    helper()
    obj.Helper()
    pkg.Helper()
}
",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();

        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "func")
            .expect("func documented");
        assert_eq!(documented.line, 3);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert_eq!(
            call_records_in(&index, "sample.go"),
            vec![("helper".into(), 4, Relationship::Inferred, ParserKind::TreeSitter)]
        );
        assert!(callers_of(&index, "helper").iter().any(|hit| hit == "sample.go:4 helper"));
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "Helper"), Vec::<String>::new());
    }

    #[test]
    fn go_call_and_definition_stay_distinct() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.go"),
            "package sample\n\nfunc helper() {}\n\nfunc documented() {\n    helper()\n}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        let named: Vec<_> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.path == "sample.go" && symbol.name == "helper")
            .collect();
        assert_eq!(named.len(), 2);
        assert_eq!(
            named.iter().filter(|symbol| symbol.relationship == Relationship::Parsed).count(),
            1
        );
        assert!(named.iter().any(|symbol| {
            symbol.kind == "func"
                && symbol.relationship == Relationship::Parsed
                && symbol.parser == ParserKind::TreeSitter
        }));
        assert!(named.iter().any(|symbol| {
            symbol.kind == "call"
                && symbol.relationship == Relationship::Inferred
                && symbol.parser == ParserKind::TreeSitter
        }));
        assert_eq!(callers_of(&index, "helper"), vec!["sample.go:6 helper".to_string()]);
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
    }

    #[test]
    fn go_line_parser_does_not_record_identifier_calls() {
        let mut index = CodeIndex::default();
        parse_go_lines(
            "sample.go",
            "func documented() {\n    helper()\n    obj.Helper()\n    pkg.Helper()\n}\n",
            &mut index,
        );
        assert!(index.symbols.iter().all(|symbol| symbol.kind != "call"));
        assert_eq!(callers_of(&index, "helper"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert!(index.symbols.iter().any(|symbol| {
            symbol.path == "sample.go"
                && symbol.name == "documented"
                && symbol.kind == "func"
                && symbol.parser == ParserKind::Line
                && symbol.relationship == Relationship::Parsed
        }));
    }

    #[test]
    fn callers_of_returns_the_plain_call_and_skips_a_definition() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "fn documented() {\n    helper();\n}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(callers_of(&index, "helper"), vec!["lib.rs:2 helper".to_string()]);
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "missing"), Vec::<String>::new());
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "documented"
                && symbol.kind == "fn"
                && symbol.relationship == Relationship::Parsed
                && symbol.parser == ParserKind::TreeSitter
        }));
    }

    #[test]
    fn callers_of_keeps_index_order_without_duplicate_file_line() {
        let call = |path: &str, line: u32, name: &str| Symbol {
            name: name.into(),
            kind: "call".into(),
            path: path.into(),
            line,
            relationship: Relationship::Inferred,
            parser: ParserKind::TreeSitter,
        };
        let index = CodeIndex {
            symbols: vec![
                Symbol {
                    name: "helper".into(),
                    kind: "fn".into(),
                    path: "lib.rs".into(),
                    line: 1,
                    relationship: Relationship::Parsed,
                    parser: ParserKind::TreeSitter,
                },
                call("b.rs", 4, "helper"),
                call("b.rs", 5, "other"),
                call("a.rs", 2, "helper"),
                call("b.rs", 4, "helper"),
                call("a.rs", 9, "helper"),
            ],
            ..CodeIndex::default()
        };
        assert_eq!(
            callers_of(&index, "helper"),
            vec![
                "b.rs:4 helper".to_string(),
                "a.rs:2 helper".to_string(),
                "a.rs:9 helper".to_string(),
            ]
        );
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
    }

    #[test]
    fn callers_of_does_not_resolve_an_unrecorded_method_call() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "fn documented() {\n    helper();\n    obj.helper();\n}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(callers_of(&index, "helper"), vec!["lib.rs:2 helper".to_string()]);
        assert!(index.symbols.iter().all(|symbol| symbol.kind != "call" || symbol.line != 3));
    }

    #[test]
    fn definitions_named_returns_the_function_and_skips_a_call_only_name() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "fn documented() {\n    helper();\n}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        let definitions = definitions_named(&index, "documented");
        assert!(definitions.iter().any(|hit| hit.contains("lib.rs")), "{definitions:?}");
        assert_eq!(definitions, vec!["lib.rs:1 documented".to_string()]);
        assert_eq!(definitions_named(&index, "helper"), Vec::<String>::new());
        assert_eq!(definitions_named(&index, "missing"), Vec::<String>::new());
        assert!(index
            .symbols
            .iter()
            .all(|symbol| symbol.name != "helper" || symbol.kind == "call"));
        assert_eq!(callers_of(&index, "helper"), vec!["lib.rs:2 helper".to_string()]);
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "missing"), Vec::<String>::new());
    }

    #[test]
    fn definitions_named_keeps_index_order_without_duplicate_file_line() {
        let defined = |path: &str, line: u32, name: &str, kind: &str| Symbol {
            name: name.into(),
            kind: kind.into(),
            path: path.into(),
            line,
            relationship: Relationship::Parsed,
            parser: ParserKind::TreeSitter,
        };
        let call = |path: &str, line: u32, name: &str| Symbol {
            name: name.into(),
            kind: "call".into(),
            path: path.into(),
            line,
            relationship: Relationship::Inferred,
            parser: ParserKind::TreeSitter,
        };
        let index = CodeIndex {
            symbols: vec![
                call("c.rs", 1, "documented"),
                defined("b.rs", 4, "documented", "fn"),
                defined("b.rs", 5, "other", "fn"),
                defined("a.rs", 2, "documented", "struct"),
                defined("b.rs", 4, "documented", "fn"),
                call("a.rs", 2, "documented"),
                defined("a.rs", 9, "documented", "trait"),
                call("lib.rs", 2, "helper"),
            ],
            ..CodeIndex::default()
        };
        assert_eq!(
            definitions_named(&index, "documented"),
            vec![
                "b.rs:4 documented".to_string(),
                "a.rs:2 documented".to_string(),
                "a.rs:9 documented".to_string(),
            ]
        );
        assert_eq!(definitions_named(&index, "helper"), Vec::<String>::new());
        assert_eq!(definitions_named(&index, "missing"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "helper"), vec!["lib.rs:2 helper".to_string()]);
        assert_eq!(
            callers_of(&index, "documented"),
            vec!["c.rs:1 documented".to_string(), "a.rs:2 documented".to_string()]
        );
    }

    #[test]
    fn rust_line_parser_does_not_record_identifier_calls() {
        let mut index = CodeIndex::default();
        parse_rust_lines(
            "lib.rs",
            "fn documented() {\n    helper();\n    obj.helper();\n}\n",
            &mut index,
        );
        assert!(index.symbols.iter().all(|symbol| symbol.kind != "call"));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "documented"
                && symbol.kind == "fn"
                && symbol.parser == ParserKind::Line
                && symbol.relationship == Relationship::Parsed
        }));
    }

    #[test]
    fn python_tree_sitter_finds_function_and_class() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.py"),
            "\
def documented():
    return 1

class Crate:
    pass

@decorator
def wrapped():
    return 3

import os
from os import path
",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "def")
            .expect("def documented");
        assert_eq!(documented.line, 1);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert_eq!(
            symbol_keys(&index),
            vec![
                ("Crate".into(), "class".into()),
                ("documented".into(), "def".into()),
                ("wrapped".into(), "def".into()),
            ]
        );
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::TreeSitter));
        assert_eq!(import_targets(&index), vec!["os".to_string(), "os import path".to_string()]);
    }

    #[test]
    fn typescript_tree_sitter_finds_function_class_and_type() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.ts"),
            "\
function documented() { return 1; }
export function exported() {}
class Crate { method() { return 2; } }
abstract class Base {}
interface Named {}
type Alias = string;
enum Color { Red }
import x from \"./x\";
",
        )
        .unwrap();
        fs::write(
            dir.path().join("sample.js"),
            "function documented() { return 1; }\nclass Crate {}\nimport x from \"./x\";\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        let documented = index
            .symbols
            .iter()
            .find(|symbol| {
                symbol.path == "sample.ts"
                    && symbol.name == "documented"
                    && symbol.kind == "function"
            })
            .expect("function documented");
        assert_eq!(documented.line, 1);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert_eq!(
            symbol_keys_in(&index, "sample.ts"),
            vec![
                ("Alias".into(), "type".into()),
                ("Base".into(), "class".into()),
                ("Color".into(), "enum".into()),
                ("Crate".into(), "class".into()),
                ("Named".into(), "interface".into()),
                ("documented".into(), "function".into()),
                ("exported".into(), "function".into()),
                ("method".into(), "function".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.js"),
            vec![("Crate".into(), "class".into()), ("documented".into(), "function".into()),]
        );
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::TreeSitter));
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
        assert!(index.imports.iter().any(|edge| edge.target == "import x from \"./x\";"));
    }

    #[test]
    fn tsx_tree_sitter_finds_function() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.tsx"),
            "function documented() { return <b>ok</b>; }\nclass Crate {}\nimport x from \"./x\";\n",
        )
        .unwrap();
        fs::write(dir.path().join("sample.jsx"), "function documented() { return <b>ok</b>; }\n")
            .unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            symbol_keys_in(&index, "sample.tsx"),
            vec![("Crate".into(), "class".into()), ("documented".into(), "function".into()),]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.jsx"),
            vec![("documented".into(), "function".into())]
        );
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.path == "sample.tsx" && symbol.name == "documented")
            .expect("function documented");
        assert_eq!(documented.line, 1);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::TreeSitter));
        assert!(index.imports.iter().any(|edge| {
            edge.from == "sample.tsx"
                && edge.target == "import x from \"./x\";"
                && edge.relationship == Relationship::Inferred
        }));
    }

    #[test]
    fn go_tree_sitter_finds_function_and_type() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("sample.go"),
            "\
package sample

import \"fmt\"

func Documented() {}

type Crate struct{}

type Reader interface {
}

type Name string

func (c Crate) Method() {}
",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "Documented" && symbol.kind == "func")
            .expect("func Documented");
        assert_eq!(documented.line, 5);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert_eq!(
            symbol_keys(&index),
            vec![
                ("Crate".into(), "struct".into()),
                ("Documented".into(), "func".into()),
                ("Method".into(), "func".into()),
                ("Name".into(), "type".into()),
                ("Reader".into(), "interface".into()),
            ]
        );
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::TreeSitter));
        assert_eq!(import_targets(&index), vec!["import \"fmt\"".to_string()]);
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
    }

    /// Line parsers are the fallback when Tree-sitter returns no tree.
    /// Their symbols stay [`ParserKind::Line`] for sources that would be
    /// Tree-sitter hits if a syntax tree had been returned. This does not
    /// relabel a line-parser hit as Tree-sitter.
    #[test]
    fn python_typescript_and_go_line_fallback_is_not_a_tree_sitter_hit() {
        let mut index = CodeIndex::default();
        parse_python_lines(
            "sample.py",
            "def documented():\n    return 1\nclass Crate:\n    pass\nimport os\n",
            &mut index,
        );
        parse_typescript_lines(
            "sample.ts",
            "function documented() {}\nexport class Crate {}\nimport x from \"./x\";\n",
            &mut index,
        );
        parse_go_lines("sample.go", "func Documented() {}\nimport \"fmt\"\n", &mut index);
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "documented" && symbol.kind == "def" && symbol.parser == ParserKind::Line
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "Crate" && symbol.kind == "class" && symbol.parser == ParserKind::Line
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "documented"
                && symbol.kind == "function"
                && symbol.parser == ParserKind::Line
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "Crate"
                && symbol.kind == "export class"
                && symbol.parser == ParserKind::Line
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "Documented"
                && symbol.kind == "func"
                && symbol.parser == ParserKind::Line
        }));
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::Line));
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
        assert!(index.imports.iter().any(|edge| edge.target == "os"));
        assert!(index.imports.iter().any(|edge| edge.target == "import x from \"./x\";"));
        assert!(index.imports.iter().any(|edge| edge.target == "import \"fmt\""));
    }

    #[test]
    fn rust_use_edges_stay_inferred() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "use std::fs;\nfn documented() {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert!(index.imports.iter().any(|edge| {
            edge.target == "std::fs" && edge.relationship == Relationship::Inferred
        }));
        assert!(index.symbols.iter().any(|symbol| {
            symbol.name == "documented" && symbol.parser == ParserKind::TreeSitter
        }));
    }

    #[test]
    fn importers_of_includes_rust_use_and_keeps_tree_sitter_symbol() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.rs"), "use crate::b;\n").unwrap();
        fs::write(dir.path().join("b.rs"), "fn documented() {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(importers_of(&index, "b"), vec!["a.rs".to_string()]);
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "fn")
            .expect("fn documented");
        assert_eq!(documented.path, "b.rs");
        assert_eq!(documented.parser, ParserKind::TreeSitter);
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
    }

    #[test]
    fn importers_of_includes_direct_self_import_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.rs"), "use crate::a;\nuse crate::a;\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert!(index.imports.len() >= 2);
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
        assert_eq!(importers_of(&index, "a"), vec!["a.rs".to_string()]);
    }

    #[test]
    fn importers_of_returns_empty_when_file_is_not_imported() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.rs"), "use crate::b;\n").unwrap();
        fs::write(dir.path().join("lonely.rs"), "fn unused() {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(importers_of(&index, "lonely"), Vec::<String>::new());
    }

    #[test]
    fn importers_of_keeps_first_seen_order_without_duplicates() {
        let index = CodeIndex {
            imports: vec![
                ImportEdge {
                    from: "c.rs".into(),
                    target: "crate::b".into(),
                    relationship: Relationship::Inferred,
                },
                ImportEdge {
                    from: "a.rs".into(),
                    target: "mod b".into(),
                    relationship: Relationship::Inferred,
                },
                ImportEdge {
                    from: "c.rs".into(),
                    target: "b::again".into(),
                    relationship: Relationship::Inferred,
                },
                ImportEdge {
                    from: "b.rs".into(),
                    target: "crate::b".into(),
                    relationship: Relationship::Inferred,
                },
                ImportEdge {
                    from: "parsed.rs".into(),
                    target: "crate::b".into(),
                    relationship: Relationship::Parsed,
                },
                ImportEdge {
                    from: "other.rs".into(),
                    target: "crate::z".into(),
                    relationship: Relationship::Inferred,
                },
            ],
            ..CodeIndex::default()
        };
        assert_eq!(
            importers_of(&index, "b"),
            vec!["c.rs".to_string(), "a.rs".to_string(), "b.rs".to_string()]
        );
        assert_eq!(importers_of(&index, "not-imported"), Vec::<String>::new());
    }

    #[test]
    fn rust_line_fallback_is_not_a_tree_sitter_hit() {
        let mut index = CodeIndex::default();
        parse_rust_lines(
            "lib.rs",
            "fn documented() {}\nstruct Crate {}\nuse std::fs;\n",
            &mut index,
        );
        assert!(index
            .symbols
            .iter()
            .any(|symbol| symbol.name == "documented" && symbol.kind == "fn"));
        assert!(index
            .symbols
            .iter()
            .any(|symbol| symbol.name == "Crate" && symbol.kind == "struct"));
        assert!(index.symbols.iter().all(|symbol| symbol.parser == ParserKind::Line));
        assert!(index.imports.iter().any(|edge| {
            edge.target == "std::fs" && edge.relationship == Relationship::Inferred
        }));
    }

    #[test]
    fn search_content_returns_comment_that_is_not_a_symbol() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "// unique-needle-comment\n").unwrap();
        let hits = search_content(dir.path(), "unique-needle-comment").unwrap();
        assert_eq!(
            hits,
            vec![ContentHit {
                path: "src/lib.rs".into(),
                line: 1,
                text: "// unique-needle-comment".into(),
            }]
        );
        let index = index_path(dir.path()).unwrap();
        assert!(index.symbols.iter().all(|symbol| symbol.path != "src/lib.rs"));
        assert!(index.symbols.iter().all(|symbol| symbol.name != "unique-needle-comment"));
    }

    #[test]
    fn search_content_finds_string_literal_that_is_not_a_symbol() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "fn add() {}\nlet _ = \"unique-needle-string\";\n")
            .unwrap();
        let hits = search_content(dir.path(), "unique-needle-string").unwrap();
        assert_eq!(
            hits,
            vec![ContentHit {
                path: "lib.rs".into(),
                line: 2,
                text: "let _ = \"unique-needle-string\";".into(),
            }]
        );
        let index = index_path(dir.path()).unwrap();
        assert!(index.symbols.iter().any(|symbol| symbol.name == "add"));
        assert!(index.symbols.iter().all(|symbol| symbol.name != "unique-needle-string"));
    }

    #[test]
    fn search_content_miss_returns_empty_vec() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lib.rs"), "// unique-needle-comment\n").unwrap();
        let hits = search_content(dir.path(), "no-such-needle").unwrap();
        assert_eq!(hits, Vec::<ContentHit>::new());
    }

    #[test]
    fn search_content_skips_build_and_vendor_dirs() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["target", ".git", "node_modules", ".beast"] {
            let skipped = dir.path().join(name);
            fs::create_dir(&skipped).unwrap();
            fs::write(skipped.join("hidden.rs"), "// skip-needle-92b0\n").unwrap();
        }
        fs::write(dir.path().join("lib.rs"), "// keep-needle-92b0\n").unwrap();
        assert_eq!(
            search_content(dir.path(), "skip-needle-92b0").unwrap(),
            Vec::<ContentHit>::new()
        );
        assert_eq!(
            search_content(dir.path(), "keep-needle-92b0").unwrap(),
            vec![ContentHit { path: "lib.rs".into(), line: 1, text: "// keep-needle-92b0".into() }]
        );
    }

    #[cfg(unix)]
    #[test]
    fn search_content_does_not_read_symlink_outside_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.rs"), "// outside-only-needle\n").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
        fs::write(root.path().join("lib.rs"), "fn visible() {}\n").unwrap();

        let escaped = search_content(root.path(), "outside-only-needle").unwrap();
        assert!(
            escaped.is_empty() || escaped.iter().all(|hit| hit_path_inside(root.path(), hit)),
            "{escaped:?}"
        );
        assert!(escaped.is_empty(), "symlink outside the root was read: {escaped:?}");

        let hits = search_content(root.path(), "visible").unwrap();
        assert!(hits.iter().any(|hit| hit.path == "lib.rs" && hit.line == 1));
        assert!(hits.iter().all(|hit| hit_path_inside(root.path(), hit)));
    }

    #[cfg(unix)]
    fn hit_path_inside(root: &Path, hit: &ContentHit) -> bool {
        let relative = Path::new(&hit.path);
        if relative.is_absolute() {
            return false;
        }
        if relative.components().any(|component| component == Component::ParentDir) {
            return false;
        }
        root.join(relative).starts_with(root)
    }

    fn call_records_in(
        index: &CodeIndex,
        path: &str,
    ) -> Vec<(String, u32, Relationship, ParserKind)> {
        index
            .symbols
            .iter()
            .filter(|symbol| symbol.path == path && symbol.kind == "call")
            .map(|symbol| {
                (symbol.name.clone(), symbol.line, symbol.relationship.clone(), symbol.parser)
            })
            .collect()
    }

    fn symbol_keys(index: &CodeIndex) -> Vec<(String, String)> {
        let mut keys: Vec<_> =
            index.symbols.iter().map(|symbol| (symbol.name.clone(), symbol.kind.clone())).collect();
        keys.sort();
        keys
    }

    fn symbol_keys_in(index: &CodeIndex, path: &str) -> Vec<(String, String)> {
        let mut keys: Vec<_> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.path == path)
            .map(|symbol| (symbol.name.clone(), symbol.kind.clone()))
            .collect();
        keys.sort();
        keys
    }

    fn import_targets(index: &CodeIndex) -> Vec<String> {
        let mut targets: Vec<_> = index.imports.iter().map(|edge| edge.target.clone()).collect();
        targets.sort();
        targets
    }

    fn workspace(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        dir
    }

    fn selected(dir: &tempfile::TempDir, changed: &[&str]) -> Vec<(String, AffectedRule, String)> {
        let index = index_path(dir.path()).unwrap();
        let changed: Vec<String> = changed.iter().map(|path| (*path).to_string()).collect();
        tests_affected(&index, &changed)
            .into_iter()
            .map(|test| {
                let name = test.function.unwrap_or_else(|| "<file>".into());
                (format!("{}::{name}", test.path), test.rule, test.reason)
            })
            .collect()
    }

    const RUST_MATH: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn adds() {\n        assert_eq!(super::add(1, 2), 3);\n    }\n}\n";
    const RUST_OTHER: &str = "pub fn other() -> i32 {\n    1\n}\n";

    #[test]
    fn rust_test_attributes_are_recorded_and_cfg_test_is_not_a_test() {
        let dir = workspace(&[(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn plain() {}\n\n    /// doc\n    #[tokio::test(flavor = \"multi_thread\")]\n    async fn tokio_one() {}\n\n    fn helper() {}\n}\n",
        )]);
        let index = index_path(dir.path()).unwrap();
        let names: Vec<_> = index.tests.iter().map(|test| test.function.clone().unwrap()).collect();
        assert_eq!(names, vec!["plain".to_string(), "tokio_one".to_string()]);
        assert_eq!((index.tests[0].line, index.tests[0].end_line), (4, 4));
        let mut cache = IndexCache::default();
        let cached = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!(cached.index.tests, index.tests);
    }

    #[test]
    fn tests_affected_selects_a_test_in_a_changed_file() {
        let dir = workspace(&[("src/math.rs", RUST_MATH), ("src/other.rs", RUST_OTHER)]);
        let hits = selected(&dir, &["./src/math.rs"]);
        assert_eq!(
            hits,
            vec![(
                "src/math.rs::adds".to_string(),
                AffectedRule::InChangedFile,
                "in changed file src/math.rs".to_string()
            )]
        );
    }

    #[test]
    fn tests_affected_selects_a_test_that_calls_a_changed_definition() {
        let dir = workspace(&[
            ("src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/checks.rs", "#[test]\nfn uses_add() {\n    let sum = add(1, 2);\n    assert_eq!(sum, 3);\n}\n\n#[test]\nfn unrelated() {\n    assert_eq!(other(), 1);\n}\n"),
            ("src/other.rs", RUST_OTHER),
        ]);
        let hits = selected(&dir, &["src/math.rs"]);
        assert_eq!(
            hits,
            vec![(
                "src/checks.rs::uses_add".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls add defined in src/math.rs".to_string()
            )]
        );
    }

    #[test]
    fn tests_affected_selects_a_test_whose_file_imports_a_changed_file_and_ranks_it_last() {
        let dir = workspace(&[
            ("src/math.rs", RUST_MATH),
            (
                "tests/integration.rs",
                "use mycrate::math::add;\n\n#[test]\nfn through_path() {\n    assert_eq!(mycrate::math::add(1, 2), 3);\n}\n",
            ),
            ("tests/other.rs", "#[test]\nfn untouched() {\n    assert_eq!(1, 1);\n}\n"),
        ]);
        let hits = selected(&dir, &["src/math.rs"]);
        assert_eq!(
            hits,
            vec![
                (
                    "src/math.rs::adds".to_string(),
                    AffectedRule::InChangedFile,
                    "in changed file src/math.rs".to_string()
                ),
                (
                    "tests/integration.rs::through_path".to_string(),
                    AffectedRule::ImportsChangedFile,
                    "file imports changed file src/math.rs (inferred)".to_string()
                ),
            ]
        );
        assert!(AffectedRule::CallsChangedSymbol.direct());
        assert!(!AffectedRule::ImportsChangedFile.direct());
    }

    #[test]
    fn tests_affected_does_not_select_an_unrelated_test() {
        let dir = workspace(&[
            ("src/math.rs", RUST_MATH),
            ("src/other.rs", "pub fn other() -> i32 {\n    1\n}\n\n#[test]\nfn other_works() {\n    assert_eq!(other(), 1);\n}\n"),
        ]);
        assert_eq!(selected(&dir, &["src/math.rs"]).len(), 1);
        assert!(selected(&dir, &["README.md"]).is_empty());
    }

    #[test]
    fn tests_affected_misses_a_test_that_reaches_changed_code_only_by_a_path_or_macro_call() {
        let dir = workspace(&[
            ("src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/checks.rs", "#[test]\nfn path_call() {\n    let sum = crate::math::add(1, 2);\n    assert_eq!(sum, 3);\n}\n\n#[test]\nfn macro_call() {\n    assert_eq!(add(1, 2), 3);\n}\n"),
        ]);
        assert!(selected(&dir, &["src/math.rs"]).is_empty());
    }

    #[test]
    fn tests_affected_reads_python_test_functions() {
        let dir = workspace(&[
            ("calc.py", "def add(a, b):\n    return a + b\n"),
            ("tests/test_calc.py", "from calc import add\n\ndef helper():\n    return 0\n\ndef test_add():\n    assert add(1, 2) == 3\n"),
            ("tests/test_other.py", "def test_other():\n    assert 1 == 1\n"),
            ("tests/notes.py", "def test_not_collected():\n    assert add(1, 2) == 3\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut names: Vec<_> =
            index.tests.iter().map(|test| test.function.clone().unwrap()).collect();
        names.sort();
        assert_eq!(names, vec!["test_add".to_string(), "test_other".to_string()]);
        let hits = selected(&dir, &["calc.py"]);
        assert_eq!(
            hits,
            vec![(
                "tests/test_calc.py::test_add".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls add defined in calc.py".to_string()
            )]
        );
    }

    #[test]
    fn tests_affected_reads_python_attribute_calls_only_through_imports() {
        let dir = workspace(&[
            ("calc.py", "def add(a, b):\n    return a + b\n"),
            ("test_calc.py", "import calc\n\ndef test_add():\n    assert calc.add(1, 2) == 3\n"),
        ]);
        assert_eq!(
            selected(&dir, &["calc.py"]),
            vec![(
                "test_calc.py::test_add".to_string(),
                AffectedRule::ImportsChangedFile,
                "file imports changed file calc.py (inferred)".to_string()
            )]
        );
    }

    #[test]
    fn tests_affected_reads_go_test_functions() {
        let dir = workspace(&[
            ("calc/calc.go", "package calc\n\nfunc Add(a int, b int) int {\n\treturn a + b\n}\n"),
            ("calc/calc_test.go", "package calc\n\nimport \"testing\"\n\nfunc helper() int { return 0 }\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n\nfunc TestOther(t *testing.T) {\n\tif helper() != 0 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"),
        ]);
        assert_eq!(
            selected(&dir, &["calc/calc.go"]),
            vec![(
                "calc/calc_test.go::TestAdd".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls Add defined in calc/calc.go".to_string()
            )]
        );
    }

    #[test]
    fn tests_affected_treats_a_typescript_test_file_as_one_test() {
        let dir = workspace(&[
            ("src/math.ts", "export function add(a: number, b: number): number {\n  return a + b;\n}\n"),
            ("src/math.test.ts", "import { add } from \"./math\";\n\ntest(\"adds\", () => {\n  expect(add(1, 2)).toBe(3);\n});\n"),
            ("src/other.spec.js", "test(\"other\", () => {\n  expect(1).toBe(1);\n});\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(index.tests.len(), 2);
        assert!(index.tests.iter().all(|test| test.function.is_none()));
        assert_eq!(
            selected(&dir, &["src/math.ts"]),
            vec![(
                "src/math.test.ts::<file>".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls add defined in src/math.ts".to_string()
            )]
        );
    }
}
