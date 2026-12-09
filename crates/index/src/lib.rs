//! Repository index.
//!
//! Function, class, struct, and type names for Rust, Python, TypeScript, TSX,
//! and Go come from Tree-sitter and are marked [`ParserKind::TreeSitter`].
//! A Rust, Python, TypeScript, TSX, or Go call is stored from that same tree
//! as a symbol of kind `call` with [`Relationship::Inferred`] and a
//! [`CallForm`] that says how the callee was written: a bare name such as
//! `helper()`, a path such as `math::add()` (or, outside Rust, `calc.add()`
//! where `calc` is a module or package the file imports), or a method call
//! such as `obj.add()`, whose receiver type is not known. Calls in the
//! arguments of a Rust standard macro such as `assert_eq!` are recorded when
//! the arguments parse as expressions. A call is not a definition. A function
//! definition keeps its existing kind (`fn`, `def`, `function`, `func`, and
//! the rest) and [`Relationship::Parsed`]. If Tree-sitter returns no syntax
//! tree, that file uses the grammar-light line parser and those symbols stay
//! [`ParserKind::Line`]. The line parser does not record calls. Import,
//! `from`, and `use` edges are [`Relationship::Inferred`].
//! This crate does not claim compiler-verified call graphs, and it does not
//! resolve which definition a call reaches.
//!
//! [`search_content`] is a separate literal line scan of the same source files.
//! A comment or a string can match there without becoming a symbol.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use petgraph::graph::DiGraph;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

mod mutation;
mod npm_graph;
mod workspace_glob;

pub use mutation::{mutation_sites, sample_sites, MutationSite};
pub use npm_graph::{npm_workspace_graph, NpmDependencyKind, NpmEdge, NpmGraph};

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
    /// The last line of the definition's syntax node, for a definition
    /// Tree-sitter parsed. `0` when it is not known: a call, or a definition
    /// the line parser found. It is where the node ends in the text, so a
    /// definition that carries its doc comment above it starts one or more
    /// lines after that comment.
    pub end_line: u32,
    pub relationship: Relationship,
    pub parser: ParserKind,
    /// How a symbol of kind `call` names its callee. [`None`] for a definition.
    pub call_form: Option<CallForm>,
}

/// How a recorded call names its callee. The symbol's `name` is always the
/// last segment: `add` for `add()`, `math::add()`, and `obj.add()`.
///
/// The variants are ordered from the surest match to the weakest. None of
/// them resolves which definition the call reaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallForm {
    /// `add()`: the callee is a bare name.
    Bare,
    /// `math::add()` or `crate::m::add()` in Rust; `calc.add()` in Python,
    /// `math.add()` in TypeScript or JavaScript, and `pkg.Add()` in Go when the
    /// first segment is a module or package the same file imports (Python
    /// `import calc`, a TypeScript `import * as math`, a Go import). The
    /// qualifier is the text before the name, such as `crate::m` or `calc`,
    /// when it is plain names only, else [`None`]. Shadowing of an imported
    /// name by a local variable is not tracked.
    Path { qualifier: Option<String> },
    /// `obj.add()`: a method or attribute call whose receiver is anything
    /// else. The receiver's type is unknown, so the name may belong to any
    /// type.
    Method,
}

impl CallForm {
    fn rank(&self) -> u8 {
        match self {
            Self::Bare => 0,
            Self::Path { .. } => 1,
            Self::Method => 2,
        }
    }

    /// How [`callers_of`] and [`tests_affected`] show this form for `name`
    /// recorded in `path`. A bare call is shown as `name` alone.
    fn describe(&self, name: &str, path: &str) -> String {
        match self {
            Self::Bare => name.to_string(),
            Self::Path { qualifier: Some(qualifier) } => {
                let separator = if path.ends_with(".rs") { "::" } else { "." };
                format!("{name} (path {qualifier}{separator}{name})")
            }
            Self::Path { qualifier: None } => format!("{name} (path)"),
            Self::Method => format!("{name} (method, receiver type unknown)"),
        }
    }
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
        if skipped(root, path) {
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
        if skipped(root, path) {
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
        if skipped(root, path) || language(path).is_none() {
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

/// Whether `path` lies under a directory the index leaves out. Only the part of
/// the path below `root` counts, so a workspace that itself sits under one of
/// those names, such as a sub-agent's worktree in `.beast/worktrees`, is indexed.
fn skipped(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root).unwrap_or(path).components().any(|component| {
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
        let source = text.as_bytes();
        let modules = imported_names(tree.root_node(), source, &python_module_bindings);
        collect_definitions_and_calls(
            path,
            source,
            tree.root_node(),
            index,
            &python_symbol,
            &|node, source| python_call(node, source, &modules),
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
        let source = text.as_bytes();
        let namespaces = imported_names(tree.root_node(), source, &typescript_namespace_bindings);
        collect_definitions_and_calls(
            path,
            source,
            tree.root_node(),
            index,
            &typescript_symbol,
            &|node, source| typescript_call(node, source, &namespaces),
            |_, _, _| false,
        );
        capture_typescript_imports(path, text, index);
    } else {
        parse_typescript_lines(path, text, index);
    }
}

/// Go definitions stay [`Relationship::Parsed`] with their existing kind.
/// A call expression is an extra symbol of kind `call` and
/// [`Relationship::Inferred`]: `helper()` is [`CallForm::Bare`], `pkg.Helper()`
/// is [`CallForm::Path`] when `pkg` is a package the file imports, and any
/// other selector call such as `obj.Helper()` is [`CallForm::Method`]. All use
/// [`ParserKind::TreeSitter`]. If Tree-sitter returns no tree,
/// [`parse_go_lines`] records definitions only and does not invent calls.
fn parse_go(path: &str, text: &str, index: &mut CodeIndex) {
    if let Some(tree) = syntax_tree(text, tree_sitter_go::LANGUAGE.into()) {
        let source = text.as_bytes();
        let packages = imported_names(tree.root_node(), source, &go_package_bindings);
        collect_definitions_and_calls(
            path,
            source,
            tree.root_node(),
            index,
            &go_symbol,
            &|node, source| go_call(node, source, &packages),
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

/// Definitions stay [`Relationship::Parsed`]. A call expression is an extra
/// symbol of kind `call` and [`Relationship::Inferred`] with the
/// [`CallForm`] [`rust_call`] reads. Both use [`ParserKind::TreeSitter`].
/// Calls in the arguments of a standard macro are added by
/// [`collect_rust_macro_calls`].
fn collect_rust_symbols(path: &str, source: &[u8], node: Node<'_>, index: &mut CodeIndex) {
    if let Some((name, kind)) = rust_symbol(node, source) {
        if node.kind() == "function_item" && rust_test_attribute(node, source) {
            push_test(index, path, &name, node);
        }
        push_parsed_symbol(
            index,
            name,
            kind,
            path,
            (node_line(node), node_end_line(node)),
            ParserKind::TreeSitter,
        );
    } else if let Some((name, form)) = rust_call(node, source) {
        push_call(index, name, form, path, node_line(node));
    } else if node.kind() == "macro_invocation" {
        collect_rust_macro_calls(path, source, node, 0, index);
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_rust_symbols(path, source, child, index);
        }
    }
}

/// Standard macros whose arguments are comma-separated expressions (or, for
/// `vec!`, an array body). `matches!` is not here: its second argument is a
/// pattern, and a pattern such as `Some(x)` would parse as a call.
const EXPRESSION_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "dbg",
    "eprint",
    "eprintln",
    "format",
    "format_args",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// Calls in the arguments of `macro_node`, a Rust `macro_invocation`.
///
/// Tree-sitter keeps a macro's arguments as an unparsed token tree. When the
/// macro's last path segment is in [`EXPRESSION_MACROS`], the text inside the
/// delimiters is parsed again as the body of an array expression. If that
/// parse has any error, nothing is recorded for the macro. Otherwise every
/// call in it, including calls in nested macros, is recorded on its line in
/// the file. `row_offset` is the 0-based row `source` starts at in the file.
/// A user macro that reuses one of these names is read the same way.
fn collect_rust_macro_calls(
    path: &str,
    source: &[u8],
    macro_node: Node<'_>,
    row_offset: usize,
    index: &mut CodeIndex,
) {
    let Some(name_node) = macro_node.child_by_field_name("macro") else {
        return;
    };
    let name_node = name_node.child_by_field_name("name").unwrap_or(name_node);
    let Some(name) = node_text(name_node, source) else {
        return;
    };
    if !EXPRESSION_MACROS.contains(&name.as_str()) {
        return;
    }
    let mut cursor = macro_node.walk();
    let Some(tokens) =
        macro_node.named_children(&mut cursor).find(|child| child.kind() == "token_tree")
    else {
        return;
    };
    let Some(inner) =
        tokens.utf8_text(source).ok().and_then(|text| text.get(1..text.len().saturating_sub(1)))
    else {
        return;
    };
    // The prefix has no newline, so a row in the wrapper is a row from the
    // token tree's opening delimiter.
    let wrapped = format!("fn __beast_macro_arguments() {{[{inner}];}}");
    let Some(tree) = syntax_tree(&wrapped, tree_sitter_rust::LANGUAGE.into()) else {
        return;
    };
    if tree.root_node().has_error() {
        return;
    }
    let offset = row_offset + tokens.start_position().row;
    collect_rust_calls(path, wrapped.as_bytes(), tree.root_node(), offset, index);
}

/// Calls only, for the re-parsed arguments of a macro. `row_offset` is added
/// to each node's row so the line is the line in the file.
fn collect_rust_calls(
    path: &str,
    source: &[u8],
    node: Node<'_>,
    row_offset: usize,
    index: &mut CodeIndex,
) {
    if let Some((name, form)) = rust_call(node, source) {
        let row = row_offset + node.start_position().row;
        let line = u32::try_from(row.saturating_add(1)).unwrap_or(u32::MAX);
        push_call(index, name, form, path, line);
    } else if node.kind() == "macro_invocation" {
        collect_rust_macro_calls(path, source, node, row_offset, index);
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_rust_calls(path, source, child, row_offset, index);
        }
    }
}

/// Definitions stay [`Relationship::Parsed`] with their existing kind. A node
/// for which `call` returns a name and a [`CallForm`] is an extra symbol of
/// kind `call` and [`Relationship::Inferred`]. Both use
/// [`ParserKind::TreeSitter`]. A definition for which
/// `is_test(path, name, kind)` holds is also a [`TestSite`].
fn collect_definitions_and_calls(
    path: &str,
    source: &[u8],
    node: Node<'_>,
    index: &mut CodeIndex,
    symbol: &impl Fn(Node<'_>, &[u8]) -> Option<(String, &'static str)>,
    call: &impl Fn(Node<'_>, &[u8]) -> Option<(String, CallForm)>,
    is_test: fn(&str, &str, &str) -> bool,
) {
    if let Some((name, kind)) = symbol(node, source) {
        if is_test(path, &name, kind) {
            push_test(index, path, &name, node);
        }
        push_parsed_symbol(
            index,
            name,
            kind,
            path,
            (node_line(node), node_end_line(node)),
            ParserKind::TreeSitter,
        );
    } else if let Some((name, form)) = call(node, source) {
        push_call(index, name, form, path, node_line(node));
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_definitions_and_calls(path, source, child, index, symbol, call, is_test);
        }
    }
}

/// Names bound by the import nodes under `node`, as `bindings` reads each one.
fn imported_names(
    node: Node<'_>,
    source: &[u8],
    bindings: &impl Fn(Node<'_>, &[u8], &mut BTreeSet<String>),
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        bindings(current, source, &mut names);
        for child_index in 0..current.named_child_count() {
            if let Some(child) = current.named_child(child_index) {
                stack.push(child);
            }
        }
    }
    names
}

/// The module names a Python `import` statement binds: `calc` for
/// `import calc` and for `import calc.ops`, `ops` for `import calc as ops`.
/// `from calc import add` binds no module here, because the imported name may
/// be a function, a class, or an object.
fn python_module_bindings(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>) {
    if node.kind() != "import_statement" {
        return;
    }
    let mut cursor = node.walk();
    for imported in node.children_by_field_name("name", &mut cursor) {
        let bound = match imported.kind() {
            "dotted_name" => imported.named_child(0).and_then(|first| node_text(first, source)),
            "aliased_import" => field_text(imported, source, "alias"),
            _ => None,
        };
        names.extend(bound);
    }
}

/// The name a TypeScript or JavaScript `import * as math from "..."` binds.
fn typescript_namespace_bindings(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>) {
    if node.kind() != "namespace_import" {
        return;
    }
    let mut cursor = node.walk();
    let bound = node.named_children(&mut cursor).find(|child| child.kind() == "identifier");
    names.extend(bound.and_then(|identifier| node_text(identifier, source)));
}

/// The package name a Go import spec binds: its alias, else the last segment
/// of the import path, skipping a `/v2`-style major version segment and a
/// `.v2`-style suffix. A blank (`_`) or dot import binds none. A package whose
/// declared name differs from its path (such as `go-sqlite3`) is not bound,
/// so its calls stay [`CallForm::Method`].
fn go_package_bindings(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>) {
    if node.kind() != "import_spec" {
        return;
    }
    if let Some(alias) = node.child_by_field_name("name") {
        if alias.kind() == "package_identifier" {
            names.extend(node_text(alias, source));
        }
        return;
    }
    let Some(import_path) = field_text(node, source, "path") else {
        return;
    };
    let import_path = import_path.trim_matches(|ch| ch == '"' || ch == '`');
    let major_version = |segment: &str| {
        segment
            .strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit()))
    };
    let Some(segment) = import_path.rsplit('/').find(|segment| !major_version(segment)) else {
        return;
    };
    let segment = match segment.rsplit_once('.') {
        Some((stem, suffix)) if major_version(suffix) => stem,
        _ => segment,
    };
    let identifier = !segment.is_empty()
        && !segment.starts_with(|ch: char| ch.is_ascii_digit())
        && segment.chars().all(|ch| ch.is_alphanumeric() || ch == '_');
    if identifier {
        names.insert(segment.to_string());
    }
}

/// The segments of `node` when it is a plain dotted name: an `identifier`,
/// or a `chain` node (`attribute` in Python, `member_expression` in
/// TypeScript) whose `object` is a plain dotted name and whose `member` field
/// is an identifier. `a.b.c` gives `["a", "b", "c"]`; `a().b` gives [`None`].
fn dotted_segments(
    node: Node<'_>,
    source: &[u8],
    chain: &str,
    member: &str,
) -> Option<Vec<String>> {
    if node.kind() == "identifier" {
        return node_text(node, source).map(|name| vec![name]);
    }
    if node.kind() != chain {
        return None;
    }
    let mut segments = dotted_segments(node.child_by_field_name("object")?, source, chain, member)?;
    let last = node.child_by_field_name(member)?;
    if !matches!(last.kind(), "identifier" | "property_identifier") {
        return None;
    }
    segments.push(node_text(last, source)?);
    Some(segments)
}

/// The form of a call through `receiver`: [`CallForm::Path`] when the
/// receiver is a plain dotted name whose first segment is in `imported`,
/// else [`CallForm::Method`].
fn member_call_form(
    receiver: Node<'_>,
    source: &[u8],
    chain: &str,
    member: &str,
    imported: &BTreeSet<String>,
) -> CallForm {
    match dotted_segments(receiver, source, chain, member) {
        Some(segments) if segments.first().is_some_and(|first| imported.contains(first)) => {
            CallForm::Path { qualifier: Some(segments.join(".")) }
        }
        _ => CallForm::Method,
    }
}

/// A Python `call`: `helper()` is bare; `calc.add()` is a path when `calc`
/// is a module the file imports with `import`; any other attribute call,
/// such as `obj.add()` or `self.add()`, is a method. A call through a
/// subscript or a parenthesized expression is not recorded.
fn python_call(
    node: Node<'_>,
    source: &[u8],
    modules: &BTreeSet<String>,
) -> Option<(String, CallForm)> {
    if node.kind() != "call" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some((node_text(function, source)?, CallForm::Bare)),
        "attribute" => {
            let name = function.child_by_field_name("attribute")?;
            let receiver = function.child_by_field_name("object")?;
            let form = member_call_form(receiver, source, "attribute", "attribute", modules);
            Some((node_text(name, source)?, form))
        }
        _ => None,
    }
}

/// A TypeScript, TSX, or JavaScript `call_expression`: `helper()` is bare;
/// `math.add()` is a path when `math` is bound by `import * as math`; any
/// other member call with a named property, such as `obj.add()` or
/// `obj?.add()`, is a method. `obj.#add()`, `obj["add"]()`, and `new Add()`
/// are not recorded.
fn typescript_call(
    node: Node<'_>,
    source: &[u8],
    namespaces: &BTreeSet<String>,
) -> Option<(String, CallForm)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some((node_text(function, source)?, CallForm::Bare)),
        "member_expression" => {
            let name = function.child_by_field_name("property")?;
            if name.kind() != "property_identifier" {
                return None;
            }
            let receiver = function.child_by_field_name("object")?;
            let form =
                member_call_form(receiver, source, "member_expression", "property", namespaces);
            Some((node_text(name, source)?, form))
        }
        _ => None,
    }
}

/// A Go `call_expression`: `helper()` is bare; `pkg.Helper()` is a path when
/// `pkg` is a package the file imports; any other selector call, such as
/// `obj.Helper()` or `a.b.Helper()`, is a method. A generic instantiation
/// such as `helper[int]()` is not recorded.
fn go_call(
    node: Node<'_>,
    source: &[u8],
    packages: &BTreeSet<String>,
) -> Option<(String, CallForm)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some((node_text(function, source)?, CallForm::Bare)),
        "selector_expression" => {
            let name = function.child_by_field_name("field")?;
            let operand = function.child_by_field_name("operand")?;
            let package = (operand.kind() == "identifier")
                .then(|| node_text(operand, source))
                .flatten()
                .filter(|operand| packages.contains(operand));
            let form = match package {
                Some(package) => CallForm::Path { qualifier: Some(package) },
                None => CallForm::Method,
            };
            Some((node_text(name, source)?, form))
        }
        _ => None,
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

fn rust_symbol(node: Node<'_>, source: &[u8]) -> Option<(String, &'static str)> {
    let kind = rust_symbol_kind(node.kind())?;
    rust_symbol_name(node, source).map(|name| (name, kind))
}

/// Name and form of a Rust call expression.
///
/// `helper()` is [`CallForm::Bare`]. `foo::helper()` is [`CallForm::Path`]
/// with qualifier `foo`; a qualifier that is not plain names and `::`, such
/// as `<T as Trait>` or `Vec::<u8>`, is kept as [`None`]. `obj.helper()` is
/// [`CallForm::Method`]. A turbofish such as `helper::<u8>()` or
/// `obj.helper::<u8>()` is read through. A tuple struct or enum variant
/// constructor such as `Some(1)` or `Shape::Circle(1)` is written like a call
/// and is recorded as one. A call through a parenthesized expression such as
/// `(helper)()` is not recorded.
fn rust_call(node: Node<'_>, source: &[u8]) -> Option<(String, CallForm)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut function = node.child_by_field_name("function")?;
    if function.kind() == "generic_function" {
        function = function.child_by_field_name("function")?;
    }
    match function.kind() {
        "identifier" => Some((node_text(function, source)?, CallForm::Bare)),
        "scoped_identifier" => {
            let name = function.child_by_field_name("name")?;
            if name.kind() != "identifier" {
                return None;
            }
            let qualifier = field_text(function, source, "path").filter(|text| {
                text.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == ':')
            });
            Some((node_text(name, source)?, CallForm::Path { qualifier }))
        }
        "field_expression" => {
            let name = function.child_by_field_name("field")?;
            if name.kind() != "field_identifier" {
                return None;
            }
            Some((node_text(name, source)?, CallForm::Method))
        }
        _ => None,
    }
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

fn node_end_line(node: Node<'_>) -> u32 {
    u32::try_from(node.end_position().row.saturating_add(1)).unwrap_or(u32::MAX)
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
            push_parsed_symbol(index, name, prefix.trim(), path, (line, 0), ParserKind::Line);
        }
    }
}

fn push_parsed_symbol(
    index: &mut CodeIndex,
    name: String,
    kind: &str,
    path: &str,
    (line, end_line): (u32, u32),
    parser: ParserKind,
) {
    push_symbol(
        index,
        Symbol {
            name,
            kind: kind.to_string(),
            path: path.to_string(),
            line,
            end_line,
            relationship: Relationship::Parsed,
            parser,
            call_form: None,
        },
    );
}

/// A recorded call: kind `call`, [`Relationship::Inferred`],
/// [`ParserKind::TreeSitter`], and its [`CallForm`].
fn push_call(index: &mut CodeIndex, name: String, form: CallForm, path: &str, line: u32) {
    push_symbol(
        index,
        Symbol {
            name,
            kind: "call".to_string(),
            path: path.to_string(),
            line,
            end_line: 0,
            relationship: Relationship::Inferred,
            parser: ParserKind::TreeSitter,
            call_form: Some(form),
        },
    );
}

fn push_symbol(index: &mut CodeIndex, symbol: Symbol) {
    if !symbol.name.is_empty() {
        index.symbols.push(symbol);
    }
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
/// in a changed file first, then one that calls a changed definition by a
/// bare name or a path, then one that makes a method call with a changed
/// definition's name, then one whose file imports a changed file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedRule {
    /// The test is in a changed file.
    InChangedFile,
    /// The test records a [`CallForm::Bare`] or [`CallForm::Path`] call to a
    /// name a changed file defines.
    CallsChangedSymbol,
    /// The test records only a [`CallForm::Method`] call to a name a changed
    /// file defines. The receiver's type is unknown, so the call may reach a
    /// method of that name on any type.
    CallsChangedNameAsMethod,
    /// The test's file has an inferred import that [`impact`] matches to a
    /// changed file.
    ImportsChangedFile,
}

impl AffectedRule {
    /// The first two rules read the test itself and name the changed
    /// definition. A method-call match and the import rule are inferred.
    #[must_use]
    pub fn direct(self) -> bool {
        matches!(self, Self::InChangedFile | Self::CallsChangedSymbol)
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
/// matches, in [`AffectedRule`] order: it is in a changed file; or a bare or
/// path call recorded inside its span names a definition in a changed file;
/// or only a method call there does (inferred: the receiver's type is
/// unknown); or its file imports a changed file by [`impact`]'s inferred,
/// stem-based match. Results are sorted by rule, then path, then line. Paths
/// are compared as the index stores them, relative to the indexed root with
/// `/` separators, and a leading `./` on a changed path is ignored.
///
/// This is static and name-based. A path call's qualifier is shown in the
/// reason but not checked against the changed file, so `other::add()` matches
/// an `add` defined in `math.rs`. A call in a macro other than the standard
/// ones [`collect_rust_macro_calls`] reads, or only through a helper, is
/// missed. A common name defined in a changed file can select tests that call
/// another function of that name. It reads no coverage data and runs nothing.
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
        } else if let Some((call, file)) = index
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.kind == "call"
                    && symbol.path == test.path
                    && (test.line..=test.end_line).contains(&symbol.line)
            })
            .filter_map(|call| {
                defined.iter().find(|(name, _)| *name == call.name).map(|(_, file)| (call, *file))
            })
            .min_by_key(|(call, _)| call.call_form.as_ref().map_or(0, CallForm::rank))
        {
            let name = &call.name;
            let form = call.call_form.clone().unwrap_or(CallForm::Bare);
            let shown = form.describe(name, &call.path);
            if form == CallForm::Method {
                Some((
                    AffectedRule::CallsChangedNameAsMethod,
                    format!("calls .{shown} matching {name} defined in {file} (inferred)"),
                ))
            } else {
                Some((AffectedRule::CallsChangedSymbol, format!("calls {shown} defined in {file}")))
            }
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

/// Recorded call sites for `name`: bare calls first, then path calls, then
/// method calls, each group in index order.
///
/// Each string is `file:line name` for a symbol whose kind is `call` and whose
/// name equals `name`, followed by its form unless the call is bare:
/// `file:line add (path math::add)`, `file:line add (path)` for a qualifier
/// that is not plain names, or `file:line add (method, receiver type unknown)`.
/// A function definition of the same name is not included. The same text is
/// returned once. An unknown name returns an empty vector. Only symbols the
/// parser stored are read: a missing call is not invented, and a method call
/// is not resolved to a type.
#[must_use]
pub fn callers_of(index: &CodeIndex, name: &str) -> Vec<String> {
    let mut calls: Vec<&Symbol> = index
        .symbols
        .iter()
        .filter(|symbol| symbol.kind == "call" && symbol.name == name)
        .collect();
    calls.sort_by_key(|symbol| symbol.call_form.as_ref().map_or(0, CallForm::rank));
    let mut hits = Vec::new();
    for symbol in calls {
        let shown = symbol
            .call_form
            .as_ref()
            .map_or_else(|| symbol.name.clone(), |form| form.describe(&symbol.name, &symbol.path));
        let hit = format!("{}:{} {shown}", symbol.path, symbol.line);
        if !hits.contains(&hit) {
            hits.push(hit);
        }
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

/// The source text of each definition of `name`, read from `root`.
///
/// Each answer is a header line, `file:first-last name`, and then the lines of
/// the definition from its first line to the last line of its syntax node, cut
/// at `max_lines` with a note saying so. A definition with no recorded end (one
/// the line parser found) gives only its first line, and the header says the
/// end is unknown. A file that cannot be read gives the header and says so. The
/// same file and line are returned once, and an unknown name returns nothing.
/// A definition's doc comment, written above the node, is not included.
#[must_use]
pub fn definition_sources(
    index: &CodeIndex,
    root: &Path,
    name: &str,
    max_lines: usize,
) -> Vec<String> {
    let mut seen = Vec::<(&str, u32)>::new();
    let mut answers = Vec::new();
    for symbol in &index.symbols {
        if symbol.kind == "call" || symbol.name != name {
            continue;
        }
        if seen.iter().any(|(path, line)| *path == symbol.path && *line == symbol.line) {
            continue;
        }
        seen.push((symbol.path.as_str(), symbol.line));
        let Ok(text) = fs::read_to_string(root.join(&symbol.path)) else {
            answers.push(format!(
                "{}:{} {name} (the file could not be read)",
                symbol.path, symbol.line
            ));
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        let start = (symbol.line as usize).saturating_sub(1).min(lines.len());
        let known = symbol.end_line >= symbol.line && symbol.end_line > 0;
        let end =
            if known { (symbol.end_line as usize).min(lines.len()) } else { symbol.line as usize };
        let end = end.max(start);
        let shown = end.min(start.saturating_add(max_lines.max(1)));
        let mut header = format!("{}:{}-{} {name}", symbol.path, symbol.line, end);
        if !known {
            header.push_str(" (the end of the definition is not known; first line only)");
        }
        if shown < end {
            header.push_str(&format!(" (cut after {} lines)", shown - start));
        }
        answers.push(format!("{header}\n{}", lines[start..shown.min(lines.len())].join("\n")));
    }
    answers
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

/// What one dependency edge declares beyond its existence: whether the
/// dependency is optional and which of its features the depender turns on.
///
/// An edge declared more than once (the same dependency under `[dependencies]`
/// and under `[target.<cfg>.dependencies]`) is merged: optional only when every
/// entry is, default features on when any entry leaves them on, and the
/// features are the union.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeFeatures {
    pub optional: bool,
    /// `default-features` is not `false`.
    pub default_features: bool,
    pub features: BTreeSet<String>,
}

impl EdgeFeatures {
    fn merge(&mut self, other: Self) {
        self.optional &= other.optional;
        self.default_features |= other.default_features;
        self.features.extend(other.features);
    }
}

/// The workspace members and the dependency edges between them, sorted.
///
/// `features` holds, for each member, the feature names its manifest declares;
/// `edge_details` holds an [`EdgeFeatures`] for each edge. Both are read from
/// the manifests only: nothing resolves which features end up enabled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyGraph {
    pub crates: BTreeSet<String>,
    pub edges: BTreeSet<DependencyEdge>,
    pub features: BTreeMap<String, BTreeSet<String>>,
    pub edge_details: BTreeMap<DependencyEdge, EdgeFeatures>,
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

/// A relative path split into its components, without empty or `.` ones.
fn path_components(path: &str) -> Vec<String> {
    path.split('/').filter(|part| !part.is_empty() && *part != ".").map(str::to_string).collect()
}

/// The directories that may hold workspace members, and the directory named in
/// an error when there are none.
///
/// A root `Cargo.toml` with `[workspace] members = [...]` decides. Each entry is
/// a directory, or a glob in the `glob` crate's syntax, the one Cargo expands
/// `members` with: `*` and `?` within a path component, `[abc]` and `[!abc]`
/// classes, and `**` as a whole component for the directory and everything
/// below it (see the `workspace_glob` module). A glob match that has no
/// `Cargo.toml` is skipped, as Cargo skips it; a plain directory without one is
/// an error, and so is a glob that matches no directory.
///
/// `exclude` is read as Cargo reads it: each entry is a literal path, with no
/// glob expansion, and drops every member at or under it, unless a `members`
/// entry names that path literally. A workspace with no `members` list falls
/// back to the directories under `crates/`, or under the workspace itself when
/// there is no `crates/`. A path that is absolute or contains `..` is an error
/// rather than a silent skip, so a baseline never lacks a crate it should have.
fn member_directories(workspace: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let manifest = workspace.join("Cargo.toml");
    let declared = fs::read_to_string(&manifest)
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
        .and_then(|value| value.get("workspace").cloned())
        .and_then(|table| {
            let strings = |key: &str| {
                table.get(key).and_then(|list| list.as_array()).map(|list| {
                    list.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()
                })
            };
            let members: Option<Vec<String>> = strings("members");
            members
                .filter(|list| !list.is_empty())
                .map(|list| (list, strings("exclude").unwrap_or_default()))
        });
    let Some((members, exclude)) = declared else {
        let root = member_root(workspace);
        let entries = fs::read_dir(&root)
            .map_err(|error| format!("could not read {}: {error}", root.display()))?;
        let directories = entries.flatten().map(|entry| entry.path()).collect();
        return Ok((root, directories));
    };
    let clean = |pattern: &str| -> Result<String, String> {
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern).trim_end_matches('/');
        let unsafe_path =
            Path::new(pattern).is_absolute() || pattern.split('/').any(|part| part == "..");
        if unsafe_path {
            return Err(format!(
                "workspace member pattern {pattern:?} is not supported: use a path inside the workspace, without `..`"
            ));
        }
        Ok(pattern.to_string())
    };
    let patterns = members.iter().map(|pattern| clean(pattern)).collect::<Result<Vec<_>, _>>()?;
    let explicit: Vec<Vec<String>> =
        patterns.iter().map(|pattern| path_components(pattern)).collect();
    let excluded: Vec<Vec<String>> = exclude.iter().map(|path| path_components(path)).collect();
    let mut directories = BTreeSet::new();
    for pattern in &patterns {
        let found: Vec<PathBuf> = if workspace_glob::has_glob_syntax(pattern) {
            let matched =
                workspace_glob::expand(workspace, pattern, workspace_glob::Dialect::Cargo)?;
            if matched.is_empty() {
                return Err(format!("workspace member pattern {pattern:?} matches no directory"));
            }
            matched.into_iter().filter(|path| path.join("Cargo.toml").exists()).collect()
        } else {
            let path = workspace.join(pattern);
            if !path.join("Cargo.toml").exists() {
                return Err(format!(
                    "workspace member {pattern:?} has no Cargo.toml at {}",
                    path.display()
                ));
            }
            vec![path]
        };
        for path in found {
            let relative = path
                .strip_prefix(workspace)
                .map(|rest| path_components(&rest.to_string_lossy().replace('\\', "/")))
                .unwrap_or_default();
            let dropped = excluded.iter().any(|prefix| relative.starts_with(prefix))
                && !explicit.iter().any(|prefix| relative.starts_with(prefix));
            if !dropped {
                directories.insert(path);
            }
        }
    }
    Ok((workspace.to_path_buf(), directories.into_iter().collect()))
}

/// Whether `workspace` looks like a Cargo workspace: its root `Cargo.toml` has a
/// `[workspace]` table (or cannot be read as TOML, so the error surfaces where
/// the graph is built), or a member directory holds a `Cargo.toml`. This only
/// decides whether the Cargo graph is part of a genome; it checks nothing else.
#[must_use]
pub fn has_cargo_workspace(workspace: &Path) -> bool {
    let root = workspace.join("Cargo.toml");
    if root.exists() {
        match fs::read_to_string(&root)
            .ok()
            .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
        {
            Some(value) if value.get("workspace").is_none() => {}
            _ => return true,
        }
    }
    fs::read_dir(member_root(workspace))
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.path().join("Cargo.toml").exists())
}

/// The feature names a manifest declares: the keys of `[features]`, and the
/// implicit feature of each optional dependency that no `dep:` entry names.
fn declared_features(manifest: &toml::Value) -> BTreeSet<String> {
    let table = manifest.get("features").and_then(|value| value.as_table());
    let mut names: BTreeSet<String> =
        table.map(|table| table.keys().cloned().collect()).unwrap_or_default();
    let named_by_dep: BTreeSet<&str> = table
        .into_iter()
        .flat_map(|table| table.values())
        .filter_map(|value| value.as_array())
        .flatten()
        .filter_map(|item| item.as_str())
        .filter_map(|item| item.strip_prefix("dep:"))
        .collect();
    for (_, dependencies) in dependency_tables(manifest) {
        for (key, spec) in dependencies {
            let optional = spec.get("optional").and_then(|flag| flag.as_bool()) == Some(true);
            if optional && !named_by_dep.contains(key.as_str()) {
                names.insert(key.clone());
            }
        }
    }
    names
}

/// What a dependency entry declares about optionality and features. An entry
/// with `workspace = true` adds its own `features` to the ones on the
/// `[workspace.dependencies]` entry and takes `default-features` from that
/// entry; `optional` is always the member's own.
fn dependency_features(
    key: &str,
    spec: &toml::Value,
    workspace_deps: &toml::Table,
) -> EdgeFeatures {
    let flag = |value: &toml::Value, names: [&str; 2]| {
        names.iter().find_map(|name| value.get(name).and_then(|flag| flag.as_bool()))
    };
    let list = |value: &toml::Value| -> BTreeSet<String> {
        value
            .get("features")
            .and_then(|items| items.as_array())
            .map(|items| {
                items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()
            })
            .unwrap_or_default()
    };
    const DEFAULT: [&str; 2] = ["default-features", "default_features"];
    let mut features = list(spec);
    let mut default_features = flag(spec, DEFAULT).unwrap_or(true);
    let inherits = spec.get("workspace").and_then(|flag| flag.as_bool()) == Some(true);
    if let Some(inherited) = workspace_deps.get(key).filter(|_| inherits) {
        features.extend(list(inherited));
        default_features = flag(inherited, DEFAULT).unwrap_or(true);
    }
    EdgeFeatures {
        optional: flag(spec, ["optional", "optional"]).unwrap_or(false),
        default_features,
        features,
    }
}

/// The dependency graph between the crates of a Cargo workspace.
///
/// Members are the directories the root `Cargo.toml`'s `[workspace] members`
/// names (see `member_directories`), or, with no such list, each directory under
/// `crates/` (or under the workspace, when it has no `crates/`), as
/// [`check_workspace_boundaries`] finds them. A member is a directory
/// that holds a `Cargo.toml` with a `[package]` name. A dependency becomes an
/// edge only when the package it names is one of those members, so a registry
/// crate adds nothing. A `path` dependency is matched by the same name; an entry
/// with `workspace = true` is resolved through `[workspace.dependencies]` in the
/// workspace's own `Cargo.toml` when that table renames the package.
/// `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` stay apart
/// as [`DependencyKind`], including under `[target.<cfg>.*]`. Each member's
/// declared feature names and each edge's optional flag and enabled features
/// are recorded too (see [`EdgeFeatures`]). Nothing is run, and no lock file is
/// read. Path dependencies outside `members` that Cargo would add as implicit
/// members are not followed.
///
/// # Errors
/// When the member directory cannot be read, a member pattern is malformed, a
/// manifest cannot be read or is not valid TOML, or no member has a package
/// name. An unreadable manifest is an error here, not a skipped crate, so a
/// baseline never silently lacks one.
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
    let (root, directories) = member_directories(workspace)?;
    let mut members = Vec::<(String, toml::Value)>::new();
    for directory in directories {
        let manifest = directory.join("Cargo.toml");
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
    let mut features = BTreeMap::<String, BTreeSet<String>>::new();
    let mut edge_details = BTreeMap::<DependencyEdge, EdgeFeatures>::new();
    for (name, manifest) in &members {
        features.entry(name.clone()).or_default().extend(declared_features(manifest));
        for (kind, table) in dependency_tables(manifest) {
            for (key, spec) in table {
                let target = dependency_package(key, spec, &workspace_deps);
                if target != name && crates.contains(target) {
                    let edge = DependencyEdge { from: name.clone(), to: target.to_string(), kind };
                    let details = dependency_features(key, spec, &workspace_deps);
                    edge_details
                        .entry(edge.clone())
                        .and_modify(|known| known.merge(details.clone()))
                        .or_insert(details);
                    edges.insert(edge);
                }
            }
        }
    }
    Ok(DependencyGraph { crates, edges, features, edge_details })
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
        boundary_forbids, callers_of, check_workspace_boundaries, definition_sources,
        definitions_named, has_cargo_workspace, impact, importers_of, index_path,
        index_path_cached, parse_go_lines, parse_python_lines, parse_rust_lines,
        parse_typescript_lines, search_content, tests_affected, workspace_dependency_graph,
        AffectedRule, Boundary, CallForm, CodeIndex, ContentHit, DependencyEdge, DependencyKind,
        ImportEdge, IndexCache, ParserKind, Relationship, Symbol,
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

    fn write_at(root: &std::path::Path, dir: &str, manifest: &str) {
        let path = root.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("Cargo.toml"), manifest).unwrap();
    }

    #[test]
    fn dependency_graph_follows_the_declared_members_beyond_crates_and_honors_exclude() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\", \"tools/*\", \"apps/web\"]\nexclude = [\"tools/old\"]\n",
        )
        .unwrap();
        write_member(dir.path(), "core", "[package]\nname = \"core\"\n");
        write_at(dir.path(), "tools/gen", "[package]\nname = \"gen\"\n\n[dependencies]\ncore = { path = \"../../crates/core\" }\n");
        write_at(dir.path(), "tools/old", "[package]\nname = \"old\"\n");
        write_at(
            dir.path(),
            "apps/web",
            "[package]\nname = \"web\"\n\n[dependencies]\ngen = { path = \"../../tools/gen\" }\n",
        );
        // Not a member: it is not listed.
        write_at(dir.path(), "apps/other", "[package]\nname = \"other\"\n");
        write_at(dir.path(), "legacy/a", "[package]\nname = \"legacy-a\"\n");
        write_at(dir.path(), "legacy/b", "[package]\nname = \"legacy-b\"\n");
        let manifest = fs::read_to_string(dir.path().join("Cargo.toml")).unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            manifest.replace("\"apps/web\"]", "\"apps/web\", \"legacy/*\"]").replace(
                "exclude = [\"tools/old\"]",
                "exclude = [\"tools/old\", \"legacy/a\", \"nowhere/*\"]",
            ),
        )
        .unwrap();
        // `exclude` is a literal path, as in Cargo: `legacy/a` drops that member and
        // `nowhere/*` (a glob, which Cargo does not expand there) names nothing.
        let graph = workspace_dependency_graph(dir.path()).unwrap();
        assert_eq!(
            graph.crates.iter().map(String::as_str).collect::<Vec<_>>(),
            ["core", "gen", "legacy-b", "web"]
        );
        let expected: BTreeSet<DependencyEdge> = [
            edge("gen", "core", DependencyKind::Normal),
            edge("web", "gen", DependencyKind::Normal),
        ]
        .into_iter()
        .collect();
        assert_eq!(graph.edges, expected);
    }

    fn members_of(dir: &std::path::Path, members: &str, exclude: &str) -> Vec<String> {
        fs::write(
            dir.join("Cargo.toml"),
            format!("[workspace]\nmembers = [{members}]\nexclude = [{exclude}]\n"),
        )
        .unwrap();
        workspace_dependency_graph(dir).unwrap().crates.into_iter().collect()
    }

    #[test]
    fn member_globs_cover_recursive_prefix_suffix_and_class_patterns_and_literal_exclude() {
        let dir = tempfile::tempdir().unwrap();
        for (path, name) in [
            ("crates/core", "core"),
            ("crates/lib-a", "lib-a"),
            ("crates/lib-b", "lib-b"),
            ("crates/x-plugin", "x-plugin"),
            ("deep/one/two/leaf", "leaf"),
            ("deep/one/mid", "mid"),
            ("tools/t1", "t1"),
            ("tools/t2", "t2"),
        ] {
            write_at(dir.path(), path, &format!("[package]\nname = \"{name}\"\n"));
        }
        // A directory that matches a glob but has no Cargo.toml is skipped, as Cargo skips it.
        fs::create_dir_all(dir.path().join("crates/no-manifest")).unwrap();
        fs::create_dir_all(dir.path().join("deep/one/two/empty")).unwrap();
        let at = dir.path();
        assert_eq!(members_of(at, "\"crates/lib-*\"", ""), ["lib-a", "lib-b"]);
        assert_eq!(members_of(at, "\"crates/*-plugin\"", ""), ["x-plugin"]);
        assert_eq!(members_of(at, "\"crates/lib-?\"", ""), ["lib-a", "lib-b"]);
        assert_eq!(members_of(at, "\"crates/lib-[a]\"", ""), ["lib-a"]);
        assert_eq!(members_of(at, "\"crates/lib-[!a]\"", ""), ["lib-b"]);
        assert_eq!(members_of(at, "\"deep/**\"", ""), ["leaf", "mid"]);
        assert_eq!(members_of(at, "\"deep/**/leaf\"", ""), ["leaf"]);
        assert_eq!(members_of(at, "\"**/t?\"", ""), ["t1", "t2"]);
        assert_eq!(members_of(at, "\"cr*/c*\", \"tools/t1\"", ""), ["core", "t1"]);
        // `exclude` is a literal path prefix: it drops a directory and what is below it.
        assert_eq!(members_of(at, "\"deep/**\"", "\"deep/one/two\""), ["mid"]);
        assert_eq!(members_of(at, "\"crates/lib-*\"", "\"crates/lib-a\""), ["lib-b"]);
        // A member named literally wins over `exclude`; a glob member does not.
        assert_eq!(members_of(at, "\"crates/lib-a\"", "\"crates/lib-a\""), ["lib-a"]);
        // An `exclude` glob is not expanded, so it drops nothing here.
        assert_eq!(members_of(at, "\"tools/*\"", "\"tools/*\""), ["t1", "t2"]);
    }

    #[test]
    fn features_and_per_edge_feature_sets_are_recorded_and_merged() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n\
             util = { path = \"crates/util\", features = [\"base\"], default-features = false }\n",
        )
        .unwrap();
        write_member(
            dir.path(),
            "util",
            "[package]\nname = \"util\"\n[features]\nbase = []\nextra = []\n",
        );
        write_member(
            dir.path(),
            "core",
            "[package]\nname = \"core\"\n[features]\ndefault = [\"fast\"]\nfast = []\nnet = [\"dep:util\"]\n\
             [dependencies]\nutil = { path = \"../util\", optional = true, features = [\"extra\"] }\n\
             serde = { version = \"1\", optional = true }\n",
        );
        write_member(
            dir.path(),
            "app",
            "[package]\nname = \"app\"\n[dependencies]\ncore = { path = \"../core\", default-features = false, features = [\"net\", \"fast\"] }\n\
             util = { workspace = true, features = [\"extra\"] }\n\
             [target.'cfg(unix)'.dependencies]\ncore = { path = \"../core\", features = [\"fast\"], optional = true }\n\
             [dev-dependencies]\nutil = { path = \"../util\" }\n",
        );
        let graph = workspace_dependency_graph(dir.path()).unwrap();
        let names = |crate_name: &str| -> Vec<&str> {
            graph.features[crate_name].iter().map(String::as_str).collect()
        };
        assert_eq!(names("util"), ["base", "extra"]);
        // `net` uses `dep:util`, so `util` is not an implicit feature; `serde` is.
        assert_eq!(names("core"), ["default", "fast", "net", "serde"]);
        // An optional entry under `[target.<cfg>.dependencies]` is an implicit feature too.
        assert_eq!(names("app"), ["core"]);
        let details = |from: &str, to: &str, kind| &graph.edge_details[&edge(from, to, kind)];
        let features = |list: &[&str]| -> BTreeSet<String> {
            list.iter().map(|item| (*item).to_string()).collect()
        };
        // Two entries for one edge merge: the second is optional but the first is not,
        // defaults stay on because one entry leaves them on, and the features are united.
        let core = details("app", "core", DependencyKind::Normal);
        assert!(!core.optional && core.default_features);
        assert_eq!(core.features, features(&["fast", "net"]));
        // `workspace = true` adds its features to the workspace entry's and takes its default-features.
        let util = details("app", "util", DependencyKind::Normal);
        assert!(!util.optional && !util.default_features);
        assert_eq!(util.features, features(&["base", "extra"]));
        let dev = details("app", "util", DependencyKind::Dev);
        assert!(dev.default_features && dev.features.is_empty());
        let optional = details("core", "util", DependencyKind::Normal);
        assert!(optional.optional && optional.default_features);
        assert_eq!(optional.features, features(&["extra"]));
        assert_eq!(graph.edges.len(), graph.edge_details.len());
    }

    #[test]
    fn a_workspace_with_a_package_json_and_cargo_members_is_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_cargo_workspace(dir.path()));
        fs::write(dir.path().join("package.json"), "{\"workspaces\":[\"packages/*\"]}").unwrap();
        fs::create_dir_all(dir.path().join("packages/a")).unwrap();
        assert!(!has_cargo_workspace(dir.path()), "a bare package.json tree is not Cargo");
        write_member(dir.path(), "a", "[package]\nname = \"a\"\n");
        assert!(has_cargo_workspace(dir.path()), "a manifest under crates/");
        fs::remove_dir_all(dir.path().join("crates")).unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"solo\"\n").unwrap();
        assert!(!has_cargo_workspace(dir.path()), "a lone package is not a workspace");
        fs::write(dir.path().join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
        assert!(has_cargo_workspace(dir.path()));
        fs::write(dir.path().join("Cargo.toml"), "[workspace\n").unwrap();
        assert!(has_cargo_workspace(dir.path()), "a broken manifest must surface as an error");
    }

    #[test]
    fn a_member_pattern_it_cannot_expand_or_a_missing_member_is_an_error_not_a_skip() {
        let dir = tempfile::tempdir().unwrap();
        write_member(dir.path(), "core", "[package]\nname = \"core\"\n");
        for (members, wanted) in [
            ("\"../outside\"", "not supported"),
            ("\"/etc\"", "not supported"),
            ("\"crates/missing\"", "has no Cargo.toml"),
            ("\"crates/nothing-*\"", "matches no directory"),
            ("\"crates/[core\"", "invalid workspace pattern"),
            ("\"crates/co**\"", "invalid workspace pattern"),
        ] {
            fs::write(
                dir.path().join("Cargo.toml"),
                format!("[workspace]\nmembers = [{members}]\n"),
            )
            .unwrap();
            let error = workspace_dependency_graph(dir.path()).unwrap_err();
            assert!(error.contains(wanted), "{members}: {error}");
        }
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
    fn rust_tree_sitter_records_bare_path_and_method_calls_as_inferred() {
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
                    "helper".to_string(),
                    5,
                    "lib.rs".to_string(),
                    Relationship::Inferred,
                    ParserKind::TreeSitter,
                ),
                (
                    "helper".to_string(),
                    6,
                    "lib.rs".to_string(),
                    Relationship::Inferred,
                    ParserKind::TreeSitter,
                ),
                (
                    "helper".to_string(),
                    7,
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
        // `(helper)()` is not recorded, and `helper!()` is not a macro whose
        // arguments are read.
        assert_eq!(
            call_forms_in(&index, "lib.rs"),
            vec![
                ("helper".into(), 3, CallForm::Bare),
                ("other".into(), 4, CallForm::Bare),
                ("helper".into(), 5, CallForm::Method),
                ("helper".into(), 6, CallForm::Path { qualifier: Some("foo".into()) }),
                ("helper".into(), 7, CallForm::Bare),
            ]
        );
        assert!(index
            .symbols
            .iter()
            .all(|symbol| (symbol.kind == "call") == symbol.call_form.is_some()));
    }

    #[test]
    fn typescript_python_tsx_and_go_record_bare_calls_and_label_method_calls() {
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

        let inferred = |name: &str, line| {
            (name.to_string(), line, Relationship::Inferred, ParserKind::TreeSitter)
        };
        assert_eq!(
            call_records_in(&index, "sample.py"),
            vec![inferred("helper", 2), inferred("helper", 3)]
        );
        assert_eq!(
            call_records_in(&index, "sample.ts"),
            vec![inferred("helper", 1), inferred("helper", 1)]
        );
        assert_eq!(
            call_records_in(&index, "sample.tsx"),
            vec![inferred("helper", 1), inferred("helper", 1)]
        );
        assert_eq!(
            call_records_in(&index, "sample.go"),
            vec![inferred("helper", 4), inferred("Helper", 10)]
        );
        // Only the bare call is bare; `obj.helper()` and `c.Helper()` are
        // method calls, because `obj` and `c` are not imported modules.
        assert_eq!(
            call_forms_in(&index, "sample.py"),
            vec![("helper".into(), 2, CallForm::Bare), ("helper".into(), 3, CallForm::Method)]
        );
        for path in ["sample.ts", "sample.tsx"] {
            assert_eq!(
                call_forms_in(&index, path),
                vec![("helper".into(), 1, CallForm::Bare), ("helper".into(), 1, CallForm::Method)],
                "{path}"
            );
        }
        assert_eq!(
            call_forms_in(&index, "sample.go"),
            vec![("helper".into(), 4, CallForm::Bare), ("Helper".into(), 10, CallForm::Method)]
        );

        let helper_callers = callers_of(&index, "helper");
        assert!(helper_callers.iter().any(|hit| hit == "sample.py:2 helper"), "{helper_callers:?}");
        assert!(helper_callers.iter().any(|hit| hit == "sample.ts:1 helper"), "{helper_callers:?}");
        assert!(
            helper_callers.iter().any(|hit| hit == "sample.tsx:1 helper"),
            "{helper_callers:?}"
        );
        assert!(helper_callers.iter().any(|hit| hit == "sample.go:4 helper"), "{helper_callers:?}");
        assert!(
            helper_callers
                .iter()
                .any(|hit| hit == "sample.py:3 helper (method, receiver type unknown)"),
            "{helper_callers:?}"
        );
        assert_eq!(
            callers_of(&index, "Helper"),
            vec!["sample.go:10 Helper (method, receiver type unknown)".to_string()]
        );
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(callers_of(&index, "Documented"), Vec::<String>::new());

        assert_eq!(
            symbol_keys_in(&index, "sample.py"),
            vec![
                ("Crate".into(), "class".into()),
                ("documented".into(), "def".into()),
                ("helper".into(), "call".into()),
                ("helper".into(), "call".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.ts"),
            vec![
                ("Crate".into(), "class".into()),
                ("documented".into(), "function".into()),
                ("helper".into(), "call".into()),
                ("helper".into(), "call".into()),
                ("method".into(), "function".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.tsx"),
            vec![
                ("documented".into(), "function".into()),
                ("helper".into(), "call".into()),
                ("helper".into(), "call".into()),
            ]
        );
        assert_eq!(
            symbol_keys_in(&index, "sample.go"),
            vec![
                ("Crate".into(), "struct".into()),
                ("Documented".into(), "func".into()),
                ("Helper".into(), "call".into()),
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
    fn go_records_bare_calls_and_selector_calls_without_an_import_as_methods() {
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
            vec![
                ("helper".into(), 4, Relationship::Inferred, ParserKind::TreeSitter),
                ("Helper".into(), 5, Relationship::Inferred, ParserKind::TreeSitter),
                ("Helper".into(), 6, Relationship::Inferred, ParserKind::TreeSitter),
            ]
        );
        // The file imports nothing, so `pkg` is not known to be a package and
        // `pkg.Helper()` is a method call like `obj.Helper()`.
        assert_eq!(
            call_forms_in(&index, "sample.go"),
            vec![
                ("helper".into(), 4, CallForm::Bare),
                ("Helper".into(), 5, CallForm::Method),
                ("Helper".into(), 6, CallForm::Method),
            ]
        );
        assert!(callers_of(&index, "helper").iter().any(|hit| hit == "sample.go:4 helper"));
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
        assert_eq!(
            callers_of(&index, "Helper"),
            vec![
                "sample.go:5 Helper (method, receiver type unknown)".to_string(),
                "sample.go:6 Helper (method, receiver type unknown)".to_string(),
            ]
        );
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
    fn callers_of_lists_bare_then_path_then_method_in_index_order_without_duplicates() {
        let call = |path: &str, line: u32, name: &str, form: CallForm| Symbol {
            name: name.into(),
            kind: "call".into(),
            path: path.into(),
            line,
            end_line: 0,
            relationship: Relationship::Inferred,
            parser: ParserKind::TreeSitter,
            call_form: Some(form),
        };
        let path =
            |qualifier: Option<&str>| CallForm::Path { qualifier: qualifier.map(Into::into) };
        let index = CodeIndex {
            symbols: vec![
                Symbol {
                    name: "helper".into(),
                    kind: "fn".into(),
                    path: "lib.rs".into(),
                    line: 1,
                    end_line: 0,
                    relationship: Relationship::Parsed,
                    parser: ParserKind::TreeSitter,
                    call_form: None,
                },
                call("c.rs", 7, "helper", CallForm::Method),
                call("b.rs", 4, "helper", CallForm::Bare),
                call("b.rs", 5, "other", CallForm::Bare),
                call("c.py", 3, "helper", path(Some("util"))),
                call("a.rs", 2, "helper", CallForm::Bare),
                call("b.rs", 4, "helper", CallForm::Bare),
                call("b.rs", 4, "helper", CallForm::Method),
                call("c.rs", 8, "helper", path(Some("crate::util"))),
                call("c.rs", 9, "helper", path(None)),
                call("a.rs", 9, "helper", CallForm::Bare),
            ],
            ..CodeIndex::default()
        };
        assert_eq!(
            callers_of(&index, "helper"),
            vec![
                "b.rs:4 helper".to_string(),
                "a.rs:2 helper".to_string(),
                "a.rs:9 helper".to_string(),
                "c.py:3 helper (path util.helper)".to_string(),
                "c.rs:8 helper (path crate::util::helper)".to_string(),
                "c.rs:9 helper (path)".to_string(),
                "c.rs:7 helper (method, receiver type unknown)".to_string(),
                "b.rs:4 helper (method, receiver type unknown)".to_string(),
            ]
        );
        assert_eq!(callers_of(&index, "documented"), Vec::<String>::new());
    }

    #[test]
    fn callers_of_labels_a_method_call_without_resolving_its_receiver() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "fn documented() {\n    helper();\n    obj.helper();\n}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            callers_of(&index, "helper"),
            vec![
                "lib.rs:2 helper".to_string(),
                "lib.rs:3 helper (method, receiver type unknown)".to_string(),
            ]
        );
        let method = index.symbols.iter().find(|symbol| symbol.line == 3).expect("method call");
        assert_eq!(method.kind, "call");
        assert_eq!(method.call_form, Some(CallForm::Method));
        assert_eq!(method.relationship, Relationship::Inferred);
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
    fn a_definition_records_where_it_ends_and_its_source_can_be_read_back() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lib.rs"),
            "pub fn one() -> i32 {\n    1\n}\n\n// gap\n\npub fn two() -> i32 {\n    let x = 2;\n    x\n}\n",
        )
        .unwrap();
        let index = index_path(dir.path()).unwrap();
        let ends: Vec<(String, u32, u32)> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind != "call")
            .map(|symbol| (symbol.name.clone(), symbol.line, symbol.end_line))
            .collect();
        assert!(ends.contains(&("one".to_string(), 1, 3)), "{ends:?}");
        assert!(ends.contains(&("two".to_string(), 7, 10)), "{ends:?}");
        assert!(index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == "call")
            .all(|c| c.end_line == 0));

        let two = definition_sources(&index, dir.path(), "two", 50);
        assert_eq!(two.len(), 1, "{two:?}");
        assert_eq!(two[0], "lib.rs:7-10 two\npub fn two() -> i32 {\n    let x = 2;\n    x\n}");
        // The answer is cut at the line cap and says so.
        let cut = definition_sources(&index, dir.path(), "two", 2);
        assert!(cut[0].starts_with("lib.rs:7-10 two (cut after 2 lines)\n"), "{cut:?}");
        assert_eq!(cut[0].lines().count(), 3);
        assert!(definition_sources(&index, dir.path(), "missing", 50).is_empty());
    }

    #[test]
    fn a_definition_with_no_recorded_end_gives_its_first_line_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.rs"), "fn alpha() {\n    body();\n}\n").unwrap();
        let index = CodeIndex {
            symbols: vec![Symbol {
                name: "alpha".into(),
                kind: "fn".into(),
                path: "a.rs".into(),
                line: 1,
                end_line: 0,
                relationship: Relationship::Parsed,
                parser: ParserKind::Line,
                call_form: None,
            }],
            ..CodeIndex::default()
        };
        let answer = definition_sources(&index, dir.path(), "alpha", 50);
        assert_eq!(answer.len(), 1);
        assert!(answer[0].starts_with("a.rs:1-1 alpha (the end of the definition is not known"));
        assert!(answer[0].ends_with("fn alpha() {"), "{answer:?}");
        // A file that is gone is said so, not skipped.
        let gone =
            definition_sources(&index, std::path::Path::new("/nonexistent-root"), "alpha", 5);
        assert!(gone[0].contains("could not be read"), "{gone:?}");
    }

    #[test]
    fn definitions_named_keeps_index_order_without_duplicate_file_line() {
        let defined = |path: &str, line: u32, name: &str, kind: &str| Symbol {
            name: name.into(),
            kind: kind.into(),
            path: path.into(),
            line,
            end_line: 0,
            relationship: Relationship::Parsed,
            parser: ParserKind::TreeSitter,
            call_form: None,
        };
        let call = |path: &str, line: u32, name: &str| Symbol {
            name: name.into(),
            kind: "call".into(),
            path: path.into(),
            line,
            end_line: 0,
            relationship: Relationship::Inferred,
            parser: ParserKind::TreeSitter,
            call_form: Some(CallForm::Bare),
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
    fn a_root_that_sits_under_a_skipped_name_is_still_indexed() {
        // A sub-agent's worktree lives in `<repo>/.beast/worktrees/<name>`.
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join(".beast/worktrees/child");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir_all(root.join(".beast")).unwrap();
        fs::write(root.join("lib.rs"), "pub fn kept() {}\n").unwrap();
        fs::write(root.join("target/hidden.rs"), "pub fn in_target() {}\n").unwrap();
        fs::write(root.join(".beast/hidden.rs"), "pub fn in_beast() {}\n").unwrap();
        let index = index_path(&root).unwrap();
        let names: Vec<&str> = index.symbols.iter().map(|symbol| symbol.name.as_str()).collect();
        assert_eq!(names, ["kept"], "only the file outside the skipped names is indexed");
        assert_eq!(index.symbols[0].path, "lib.rs");
        let mut cache = IndexCache::default();
        let cached = index_path_cached(&root, &mut cache).unwrap();
        assert_eq!(cached.index.symbols.len(), 1);
        assert_eq!(search_content(&root, "in_target").unwrap(), Vec::<ContentHit>::new());
        assert_eq!(search_content(&root, "kept").unwrap().len(), 1);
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

    fn call_forms_in(index: &CodeIndex, path: &str) -> Vec<(String, u32, CallForm)> {
        index
            .symbols
            .iter()
            .filter(|symbol| symbol.path == path && symbol.kind == "call")
            .map(|symbol| (symbol.name.clone(), symbol.line, symbol.call_form.clone().unwrap()))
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
                "use mycrate::math;\n\n#[test]\nfn through_import() {\n    let f = math::add;\n    assert_eq!(f(1, 2), 3);\n}\n",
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
                    "tests/integration.rs::through_import".to_string(),
                    AffectedRule::ImportsChangedFile,
                    "file imports changed file src/math.rs (inferred)".to_string()
                ),
            ]
        );
        assert!(AffectedRule::InChangedFile.direct());
        assert!(AffectedRule::CallsChangedSymbol.direct());
        assert!(!AffectedRule::CallsChangedNameAsMethod.direct());
        assert!(!AffectedRule::ImportsChangedFile.direct());
        assert!(AffectedRule::CallsChangedSymbol < AffectedRule::CallsChangedNameAsMethod);
        assert!(AffectedRule::CallsChangedNameAsMethod < AffectedRule::ImportsChangedFile);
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
    fn tests_affected_selects_a_path_or_std_macro_call_and_misses_a_call_in_another_macro() {
        let dir = workspace(&[
            ("src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/checks.rs", "#[test]\nfn path_call() {\n    let sum = crate::math::add(1, 2);\n    assert_eq!(sum, 3);\n}\n\n#[test]\nfn macro_call() {\n    assert_eq!(add(1, 2), 3);\n}\n\n#[test]\nfn other_macro_call() {\n    my_check!(add(1, 2));\n}\n"),
        ]);
        assert_eq!(
            selected(&dir, &["src/math.rs"]),
            vec![
                (
                    "src/checks.rs::path_call".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add (path crate::math::add) defined in src/math.rs".to_string()
                ),
                (
                    "src/checks.rs::macro_call".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add defined in src/math.rs".to_string()
                ),
            ]
        );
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
    fn tests_affected_reads_a_python_module_attribute_call_as_a_path_call() {
        let dir = workspace(&[
            ("calc.py", "def add(a, b):\n    return a + b\n"),
            ("test_calc.py", "import calc\n\ndef test_add():\n    assert calc.add(1, 2) == 3\n"),
        ]);
        assert_eq!(
            selected(&dir, &["calc.py"]),
            vec![(
                "test_calc.py::test_add".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls add (path calc.add) defined in calc.py".to_string()
            )]
        );
    }

    #[test]
    fn rust_std_macro_arguments_record_calls_on_their_own_lines_and_nothing_else() {
        let dir = workspace(&[(
            "lib.rs",
            "\
fn checks(f: &mut String, value: Option<i32>) {
    assert_eq!(
        add(1, 2),
        math::sub(3, 1),
    );
    println!(\"{}\", format!(\"{}\", mul(2, 2)));
    let v = vec![one(), two()];
    matches!(value, Some(pattern(x)));
    assert!(left => add(9));
    my_macro!(hidden(1));
    std::assert!(calc.check(1), \"{}\", why());
    write!(f, \"{}\", shown()).unwrap();
}
",
        )]);
        let index = index_path(dir.path()).unwrap();
        let mut forms = call_forms_in(&index, "lib.rs");
        forms.sort_by(|left, right| (left.1, &left.0).cmp(&(right.1, &right.0)));
        assert_eq!(
            forms,
            vec![
                ("add".into(), 3, CallForm::Bare),
                ("sub".into(), 4, CallForm::Path { qualifier: Some("math".into()) }),
                ("mul".into(), 6, CallForm::Bare),
                ("one".into(), 7, CallForm::Bare),
                ("two".into(), 7, CallForm::Bare),
                ("check".into(), 11, CallForm::Method),
                ("why".into(), 11, CallForm::Bare),
                ("shown".into(), 12, CallForm::Bare),
                ("unwrap".into(), 12, CallForm::Method),
            ]
        );
        // `matches!` takes a pattern, `assert!(left => ...)` does not parse as
        // expressions, and `my_macro!` is not a standard macro: none of them
        // adds a call.
        for name in ["pattern", "Some", "hidden"] {
            assert_eq!(callers_of(&index, name), Vec::<String>::new(), "{name}");
        }
        assert_eq!(callers_of(&index, "add"), vec!["lib.rs:3 add".to_string()]);
    }

    #[test]
    fn rust_path_qualifiers_are_kept_when_plain_and_dropped_otherwise() {
        let dir = workspace(&[(
            "lib.rs",
            "fn calls() {\n    crate::m::f();\n    Self::f();\n    <T as Tr>::f();\n    Vec::<u8>::with_capacity(1);\n    ::top::f();\n    x.iter().collect::<Vec<_>>();\n}\n",
        )]);
        let index = index_path(dir.path()).unwrap();
        let path =
            |qualifier: Option<&str>| CallForm::Path { qualifier: qualifier.map(Into::into) };
        assert_eq!(
            call_forms_in(&index, "lib.rs"),
            vec![
                ("f".into(), 2, path(Some("crate::m"))),
                ("f".into(), 3, path(Some("Self"))),
                ("f".into(), 4, path(None)),
                ("with_capacity".into(), 5, path(None)),
                ("f".into(), 6, path(Some("::top"))),
                ("collect".into(), 7, CallForm::Method),
                ("iter".into(), 7, CallForm::Method),
            ]
        );
    }

    #[test]
    fn python_attribute_calls_are_paths_only_through_an_import_statement() {
        let dir = workspace(&[(
            "app.py",
            "import os.path\nimport calc as c\nfrom calc import ops\n\nclass App:\n    def run(self):\n        os.path.join(\"a\")\n        c.add(1)\n        ops.add(1)\n        self.add(1)\n        App().add(1)\n        items[0].add(1)\n",
        )]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            call_forms_in(&index, "app.py"),
            vec![
                ("join".into(), 7, CallForm::Path { qualifier: Some("os.path".into()) }),
                ("add".into(), 8, CallForm::Path { qualifier: Some("c".into()) }),
                ("add".into(), 9, CallForm::Method),
                ("add".into(), 10, CallForm::Method),
                ("add".into(), 11, CallForm::Method),
                ("App".into(), 11, CallForm::Bare),
                ("add".into(), 12, CallForm::Method),
            ]
        );
        assert_eq!(
            callers_of(&index, "add"),
            vec![
                "app.py:8 add (path c.add)".to_string(),
                "app.py:9 add (method, receiver type unknown)".to_string(),
                "app.py:10 add (method, receiver type unknown)".to_string(),
                "app.py:11 add (method, receiver type unknown)".to_string(),
                "app.py:12 add (method, receiver type unknown)".to_string(),
            ]
        );
    }

    #[test]
    fn typescript_and_javascript_member_calls_are_paths_only_through_a_namespace_import() {
        let source = "import * as math from \"./math\";\nimport def from \"./def\";\n\nmath.add(1);\nmath.inner.add(1);\ndef.add(1);\nobj?.add(1);\nobj.#add();\nobj[\"add\"]();\nnew Add();\n";
        let dir = workspace(&[("app.ts", source), ("app.jsx", source)]);
        let index = index_path(dir.path()).unwrap();
        for path in ["app.ts", "app.jsx"] {
            assert_eq!(
                call_forms_in(&index, path),
                vec![
                    ("add".into(), 4, CallForm::Path { qualifier: Some("math".into()) }),
                    ("add".into(), 5, CallForm::Path { qualifier: Some("math.inner".into()) }),
                    ("add".into(), 6, CallForm::Method),
                    ("add".into(), 7, CallForm::Method),
                ],
                "{path}"
            );
        }
    }

    #[test]
    fn go_selector_calls_are_paths_only_through_an_imported_package_name() {
        let dir = workspace(&[(
            "main.go",
            "package main\n\nimport (\n\t\"fmt\"\n\tm \"math\"\n\t_ \"embed\"\n\t\"gopkg.in/yaml.v3\"\n\t\"example.com/lib/v2\"\n)\n\nfunc main() {\n\tfmt.Println(1)\n\tm.Abs(1)\n\tyaml.Marshal(1)\n\tlib.Run()\n\tembed.Run()\n\tmath.Abs(1)\n\tx.y.Run()\n}\n",
        )]);
        let index = index_path(dir.path()).unwrap();
        let path = |qualifier: &str| CallForm::Path { qualifier: Some(qualifier.into()) };
        assert_eq!(
            call_forms_in(&index, "main.go"),
            vec![
                ("Println".into(), 12, path("fmt")),
                ("Abs".into(), 13, path("m")),
                ("Marshal".into(), 14, path("yaml")),
                ("Run".into(), 15, path("lib")),
                // A blank import binds no name, and `math` is imported as `m`.
                ("Run".into(), 16, CallForm::Method),
                ("Abs".into(), 17, CallForm::Method),
                ("Run".into(), 18, CallForm::Method),
            ]
        );
    }

    #[test]
    fn tests_affected_ranks_rust_path_calls_direct_and_method_calls_inferred() {
        let dir = workspace(&[
            ("src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/counter.rs", "pub struct Counter(i32);\n\nimpl Counter {\n    pub fn add(&mut self, n: i32) {\n        self.0 += n;\n    }\n}\n"),
            ("tests/checks.rs", "#[test]\nfn by_path() {\n    assert_eq!(mycrate::math::add(1, 2), 3);\n}\n\n#[test]\nfn by_method_on_an_unrelated_type() {\n    let mut counter = mycrate::counter::Counter(0);\n    counter.add(1);\n}\n\n#[test]\nfn by_bare_and_method() {\n    counter.add(1);\n    let _ = add(1, 2);\n}\n"),
        ]);
        // `counter.add(1)` reaches `Counter::add`, not `math::add`; the index
        // cannot tell, so it is reported, as an inferred method-name match.
        assert_eq!(
            selected(&dir, &["src/math.rs"]),
            vec![
                (
                    "tests/checks.rs::by_path".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add (path mycrate::math::add) defined in src/math.rs".to_string()
                ),
                (
                    "tests/checks.rs::by_bare_and_method".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add defined in src/math.rs".to_string()
                ),
                (
                    "tests/checks.rs::by_method_on_an_unrelated_type".to_string(),
                    AffectedRule::CallsChangedNameAsMethod,
                    "calls .add (method, receiver type unknown) matching add defined in src/math.rs (inferred)".to_string()
                ),
            ]
        );
    }

    #[test]
    fn tests_affected_ranks_python_path_calls_direct_and_method_calls_inferred() {
        let dir = workspace(&[
            ("calc.py", "def add(a, b):\n    return a + b\n"),
            ("counter.py", "class Counter:\n    def add(self, n):\n        return n\n"),
            ("test_calc.py", "import calc\nimport calc as c\nfrom counter import Counter\n\n\ndef test_module_path():\n    assert calc.add(1, 2) == 3\n\n\ndef test_alias_path():\n    assert c.add(1, 2) == 3\n\n\ndef test_method_on_an_unrelated_class():\n    assert Counter().add(1) == 1\n"),
        ]);
        assert_eq!(
            selected(&dir, &["calc.py"]),
            vec![
                (
                    "test_calc.py::test_module_path".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add (path calc.add) defined in calc.py".to_string()
                ),
                (
                    "test_calc.py::test_alias_path".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add (path c.add) defined in calc.py".to_string()
                ),
                (
                    "test_calc.py::test_method_on_an_unrelated_class".to_string(),
                    AffectedRule::CallsChangedNameAsMethod,
                    "calls .add (method, receiver type unknown) matching add defined in calc.py (inferred)".to_string()
                ),
            ]
        );
    }

    #[test]
    fn tests_affected_ranks_typescript_and_javascript_path_calls_direct_and_method_calls_inferred()
    {
        let dir = workspace(&[
            ("src/math.ts", "export function add(a: number, b: number): number {\n  return a + b;\n}\n"),
            ("src/counter.ts", "export class Counter {\n  add(n: number): number {\n    return n;\n  }\n}\n"),
            ("src/math.test.ts", "import * as math from \"./math\";\n\ntest(\"adds\", () => {\n  expect(math.add(1, 2)).toBe(3);\n});\n"),
            ("src/counter.spec.js", "const { Counter } = require(\"./counter\");\n\ntest(\"counts\", () => {\n  expect(new Counter().add(1)).toBe(1);\n});\n"),
        ]);
        assert_eq!(
            selected(&dir, &["src/math.ts"]),
            vec![
                (
                    "src/math.test.ts::<file>".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls add (path math.add) defined in src/math.ts".to_string()
                ),
                (
                    "src/counter.spec.js::<file>".to_string(),
                    AffectedRule::CallsChangedNameAsMethod,
                    "calls .add (method, receiver type unknown) matching add defined in src/math.ts (inferred)".to_string()
                ),
            ]
        );
    }

    #[test]
    fn tests_affected_ranks_go_package_calls_direct_and_method_calls_inferred() {
        let dir = workspace(&[
            ("calc/calc.go", "package calc\n\nfunc Add(a int, b int) int {\n\treturn a + b\n}\n"),
            ("counter/counter.go", "package counter\n\ntype Counter struct{}\n\nfunc (c *Counter) Add(n int) int {\n\treturn n\n}\n"),
            ("app/app_test.go", "package app\n\nimport (\n\t\"testing\"\n\n\t\"example.com/mod/calc\"\n\t\"example.com/mod/counter\"\n)\n\nfunc TestPath(t *testing.T) {\n\tif calc.Add(1, 2) != 3 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n\nfunc TestMethodOnAnUnrelatedType(t *testing.T) {\n\tc := counter.Counter{}\n\tif c.Add(1) != 1 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"),
        ]);
        assert_eq!(
            selected(&dir, &["calc/calc.go"]),
            vec![
                (
                    "app/app_test.go::TestPath".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls Add (path calc.Add) defined in calc/calc.go".to_string()
                ),
                (
                    "app/app_test.go::TestMethodOnAnUnrelatedType".to_string(),
                    AffectedRule::CallsChangedNameAsMethod,
                    "calls .Add (method, receiver type unknown) matching Add defined in calc/calc.go (inferred)".to_string()
                ),
            ]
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
