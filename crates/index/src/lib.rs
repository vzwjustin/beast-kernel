//! Repository index.
//!
//! Rust function, struct, enum, trait, and impl type names come from Tree-sitter
//! and are marked [`ParserKind::TreeSitter`]. Python, TypeScript, and Go stay on
//! the grammar-light line parser ([`ParserKind::Line`], [`Relationship::Parsed`]).
//! If Tree-sitter returns no syntax tree, Rust uses that same line parser and
//! those symbols stay [`ParserKind::Line`]. Import edges are
//! [`Relationship::Inferred`]. This crate does not claim compiler-verified call graphs.

use std::fs;
use std::path::{Path, PathBuf};

use petgraph::graph::DiGraph;
use serde::Deserialize;
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relationship {
    Parsed,
    Inferred,
}

/// Which parser produced a symbol.
///
/// Tree-sitter is recorded only when a Rust syntax tree was actually returned.
/// Regex hits from the line parser are always [`ParserKind::Line`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserKind {
    /// Grammar-light line parser, including the Rust fallback.
    Line,
    /// Tree-sitter syntax tree for Rust.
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

#[derive(Clone, Debug, Default)]
pub struct CodeIndex {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportEdge>,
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
        Some("ts" | "js" | "tsx" | "jsx") => Some("typescript"),
        Some("go") => Some("go"),
        _ => None,
    }
}

fn parse_file(path: &str, language: &str, text: &str, index: &mut CodeIndex) {
    if language == "rust" {
        parse_rust(path, text, index);
        return;
    }
    for (offset, line) in text.lines().enumerate() {
        let line_no = u32::try_from(offset + 1).unwrap_or(u32::MAX);
        let trimmed = line.trim().trim_start_matches("pub ").trim_start_matches("async ");
        match language {
            "python" => {
                capture_prefix(path, line_no, trimmed, &["def ", "class "], index);
                if let Some(rest) =
                    trimmed.strip_prefix("import ").or_else(|| trimmed.strip_prefix("from "))
                {
                    index.imports.push(ImportEdge {
                        from: path.to_string(),
                        target: rest.to_string(),
                        relationship: Relationship::Inferred,
                    });
                }
            }
            "typescript" => {
                capture_prefix(
                    path,
                    line_no,
                    trimmed,
                    &["function ", "class ", "export function ", "export class "],
                    index,
                );
                if trimmed.starts_with("import ") {
                    index.imports.push(ImportEdge {
                        from: path.to_string(),
                        target: trimmed.to_string(),
                        relationship: Relationship::Inferred,
                    });
                }
            }
            "go" => {
                capture_prefix(path, line_no, trimmed, &["func "], index);
                if trimmed.starts_with("import ") {
                    index.imports.push(ImportEdge {
                        from: path.to_string(),
                        target: trimmed.to_string(),
                        relationship: Relationship::Inferred,
                    });
                }
            }
            _ => {}
        }
    }
}

fn parse_rust(path: &str, text: &str, index: &mut CodeIndex) {
    if let Some(tree) = rust_syntax_tree(text) {
        collect_rust_symbols(path, text.as_bytes(), tree.root_node(), index);
        capture_rust_uses(path, text, index);
    } else {
        parse_rust_lines(path, text, index);
    }
}

/// Load Rust through `tree_sitter_rust::LANGUAGE`.
///
/// That constant is the grammar crate's safe language value. This crate keeps
/// `unsafe_code` denied and does not touch the raw grammar pointer.
fn rust_syntax_tree(text: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let language = tree_sitter::Language::from(tree_sitter_rust::LANGUAGE);
    parser.set_language(&language).ok()?;
    parser.parse(text, None)
}

fn collect_rust_symbols(path: &str, source: &[u8], node: Node<'_>, index: &mut CodeIndex) {
    if let Some(kind) = rust_symbol_kind(node.kind()) {
        if let Some(name) = rust_symbol_name(node, source) {
            push_parsed_symbol(index, name, kind, path, node_line(node), ParserKind::TreeSitter);
        }
    }
    for child_index in 0..node.named_child_count() {
        if let Some(child) = node.named_child(child_index) {
            collect_rust_symbols(path, source, child, index);
        }
    }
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

fn parse_rust_lines(path: &str, text: &str, index: &mut CodeIndex) {
    for_rust_lines(text, |line_no, trimmed| {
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

fn capture_rust_uses(path: &str, text: &str, index: &mut CodeIndex) {
    for_rust_lines(text, |_line_no, trimmed| capture_rust_use(path, trimmed, index));
}

fn for_rust_lines(text: &str, mut visit: impl FnMut(u32, &str)) {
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
    index.imports.push(ImportEdge {
        from: path.to_string(),
        target: rest.trim_end_matches(';').to_string(),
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
    if name.is_empty() {
        return;
    }
    index.symbols.push(Symbol {
        name,
        kind: kind.to_string(),
        path: path.to_string(),
        line,
        relationship: Relationship::Parsed,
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

#[must_use]
pub fn import_cycles(index: &CodeIndex) -> Vec<Vec<String>> {
    let mut graph = DiGraph::<String, ()>::new();
    let mut nodes = std::collections::HashMap::<String, petgraph::graph::NodeIndex>::new();
    let node = |graph: &mut DiGraph<String, ()>,
                nodes: &mut std::collections::HashMap<String, petgraph::graph::NodeIndex>,
                name: &str| {
        *nodes.entry(name.to_string()).or_insert_with(|| graph.add_node(name.to_string()))
    };
    for edge in &index.imports {
        let from = node(&mut graph, &mut nodes, &edge.from);
        let to = node(&mut graph, &mut nodes, &edge.target);
        graph.add_edge(from, to, ());
    }
    let mut cycles = Vec::new();
    petgraph::algo::tarjan_scc(&graph)
        .into_iter()
        .filter(|component| component.len() > 1)
        .for_each(|component| {
            cycles.push(
                component
                    .into_iter()
                    .filter_map(|index| graph.node_weight(index).cloned())
                    .collect(),
            );
        });
    cycles
}

pub fn check_workspace_boundaries(workspace: &Path, rules: &[Boundary]) -> Vec<String> {
    let mut violations = Vec::new();
    let crates = workspace.join("crates");
    let root = if crates.is_dir() { crates } else { workspace.to_path_buf() };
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

#[must_use]
pub fn relative_manifest(root: &Path, crate_name: &str) -> PathBuf {
    root.join("crates").join(crate_name).join("Cargo.toml")
}

#[cfg(test)]
mod tests {
    use super::{
        check_workspace_boundaries, impact, index_path, parse_rust_lines, Boundary, CodeIndex,
        ParserKind, Relationship,
    };
    use std::fs;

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
    fn python_symbols_are_not_tree_sitter_hits() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("sample.py"), "def documented():\n    return 1\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        let documented = index
            .symbols
            .iter()
            .find(|symbol| symbol.name == "documented" && symbol.kind == "def")
            .expect("def documented");
        assert_eq!(documented.relationship, Relationship::Parsed);
        assert_eq!(documented.parser, ParserKind::Line);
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
}
