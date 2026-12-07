//! Repository index.
//!
//! Symbols extracted by grammar-light parsers are marked `Parsed`. Import edges
//! are `Inferred`. This crate does not claim compiler-verified call graphs.

use std::fs;
use std::path::{Path, PathBuf};

use petgraph::graph::DiGraph;
use serde::Deserialize;
use walkdir::WalkDir;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Relationship {
    Parsed,
    Inferred,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub kind: String,
    pub path: String,
    pub line: u32,
    pub relationship: Relationship,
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
    for (offset, line) in text.lines().enumerate() {
        let line_no = u32::try_from(offset + 1).unwrap_or(u32::MAX);
        let trimmed = line.trim().trim_start_matches("pub ").trim_start_matches("async ");
        match language {
            "rust" => {
                capture_prefix(
                    path,
                    line_no,
                    trimmed,
                    &["fn ", "struct ", "enum ", "trait ", "mod "],
                    index,
                );
                if let Some(rest) = trimmed.strip_prefix("use ") {
                    index.imports.push(ImportEdge {
                        from: path.to_string(),
                        target: rest.trim_end_matches(';').to_string(),
                        relationship: Relationship::Inferred,
                    });
                }
            }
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
            index.symbols.push(Symbol {
                name,
                kind: prefix.trim().to_string(),
                path: path.to_string(),
                line,
                relationship: Relationship::Parsed,
            });
        }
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
    use super::{check_workspace_boundaries, impact, index_path, Boundary, Relationship};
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
}
