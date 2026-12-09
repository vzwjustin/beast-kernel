//! Mutation sites: small, local, syntactically valid swaps a test suite
//! should notice.
//!
//! Sites come from the Tree-sitter tree, never from a text search, so an
//! operator in a comment, a string, or a generic type such as `Vec<u8>` is not
//! a site. The operators are the binary comparison, arithmetic, and boolean
//! operators of [`swap`] and the boolean literals `true` and `false`. Rust code
//! inside a macro call or an attribute is left alone, because a macro's input
//! is tokens, not expressions. Test code is left alone: a Rust item under
//! `#[cfg(test)]` or a test attribute and any Rust file under a `tests/` or
//! `benches/` directory, a Python `test*` function or `Test*` class and any
//! `test_*.py` or `*_test.py` file, a Go `*_test.go` file, and a TypeScript or
//! JavaScript `*.test.*` or `*.spec.*` file.
//!
//! A site is syntactically valid after the swap. It may not type-check (`+`
//! on a Rust `String` swapped to `-`), and it may behave the same as the
//! original (an equivalent mutant). This module cannot tell either case.

use tree_sitter::Node;

use crate::{file_name, language, syntax_tree};

/// One mutation: replace `source[start..end]`, which is `original`, with
/// `replacement`. `line` is 1-based.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationSite {
    pub start: usize,
    pub end: usize,
    pub line: u32,
    pub original: String,
    pub replacement: String,
}

impl MutationSite {
    /// `source` with this site's replacement applied.
    #[must_use]
    pub fn apply(&self, source: &[u8]) -> Vec<u8> {
        let mut mutated = Vec::with_capacity(source.len() + self.replacement.len());
        mutated.extend_from_slice(&source[..self.start]);
        mutated.extend_from_slice(self.replacement.as_bytes());
        mutated.extend_from_slice(&source[self.end..]);
        mutated
    }
}

/// Mutation sites in `source`, ordered by byte offset.
///
/// `path` picks the grammar by extension (`.rs`, `.py`, `.ts`, `.js`, `.tsx`,
/// `.jsx`, `.go`) and names test files. An unsupported extension, or a file
/// whose tree has a syntax error, is an error: mutating code the parser does
/// not understand could produce text that is not a small swap.
pub fn mutation_sites(path: &str, source: &str) -> Result<Vec<MutationSite>, String> {
    let kind = language(std::path::Path::new(path)).ok_or_else(|| {
        format!("{path}: mutation supports .rs, .py, .ts, .js, .tsx, .jsx, and .go files")
    })?;
    let grammar: tree_sitter::Language = match kind {
        "rust" => tree_sitter_rust::LANGUAGE.into(),
        "python" => tree_sitter_python::LANGUAGE.into(),
        "typescript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "tsx" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        _ => tree_sitter_go::LANGUAGE.into(),
    };
    if test_file(kind, path) {
        return Ok(Vec::new());
    }
    let tree = syntax_tree(source, grammar).ok_or_else(|| format!("{path}: no syntax tree"))?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(format!("{path}: the file has a syntax error; mutation needs a clean parse"));
    }
    let mut sites = Vec::new();
    collect(kind, source.as_bytes(), root, &mut sites);
    sites.sort_by_key(|site| site.start);
    Ok(sites)
}

/// At most `max` of `sites`, evenly spaced and in their original order. The
/// same input always gives the same output. `max` of zero gives none.
#[must_use]
pub fn sample_sites(sites: Vec<MutationSite>, max: usize) -> Vec<MutationSite> {
    let total = sites.len();
    if total <= max {
        return sites;
    }
    let picks: Vec<usize> = (0..max).map(|i| i * total / max).collect();
    sites.into_iter().enumerate().filter(|(i, _)| picks.contains(i)).map(|(_, site)| site).collect()
}

fn test_file(kind: &str, path: &str) -> bool {
    let file = file_name(path);
    match kind {
        "rust" => path.split('/').any(|part| part == "tests" || part == "benches"),
        "python" => file.starts_with("test_") || file.ends_with("_test.py"),
        "go" => file.ends_with("_test.go"),
        _ => file.contains(".test.") || file.contains(".spec."),
    }
}

/// The replacement for operator `token` in a binary expression of `kind`.
fn swap(kind: &str, token: &str) -> Option<&'static str> {
    let common = match token {
        "==" => Some("!="),
        "!=" => Some("=="),
        "<" => Some(">="),
        ">=" => Some("<"),
        ">" => Some("<="),
        "<=" => Some(">"),
        "+" => Some("-"),
        "-" => Some("+"),
        "*" => Some("/"),
        "/" => Some("*"),
        _ => None,
    };
    common.or(match (kind, token) {
        ("python", "and") => Some("or"),
        ("python", "or") => Some("and"),
        ("python", _) => None,
        (_, "&&") => Some("||"),
        (_, "||") => Some("&&"),
        ("typescript" | "tsx", "===") => Some("!=="),
        ("typescript" | "tsx", "!==") => Some("==="),
        _ => None,
    })
}

fn binary_node(kind: &str, node_kind: &str) -> bool {
    match kind {
        "python" => {
            matches!(node_kind, "binary_operator" | "boolean_operator" | "comparison_operator")
        }
        _ => node_kind == "binary_expression",
    }
}

fn boolean_swap(kind: &str, text: &str) -> Option<&'static str> {
    match (kind, text) {
        ("python", "True") => Some("False"),
        ("python", "False") => Some("True"),
        ("python", _) => None,
        (_, "true") => Some("false"),
        (_, "false") => Some("true"),
        _ => None,
    }
}

fn collect(kind: &str, source: &[u8], node: Node<'_>, sites: &mut Vec<MutationSite>) {
    if skipped(kind, source, node) {
        return;
    }
    if binary_node(kind, node.kind()) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor).filter(|child| !child.is_named()) {
            if let Some(replacement) = swap(kind, child.kind()) {
                push(sites, source, child, replacement);
            }
        }
    } else if node.kind() == "boolean_literal"
        || (node.child_count() == 0 && matches!(node.kind(), "true" | "false"))
    {
        let text = node.utf8_text(source).unwrap_or_default();
        if let Some(replacement) = boolean_swap(kind, text) {
            push(sites, source, node, replacement);
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect(kind, source, child, sites);
    }
}

fn push(sites: &mut Vec<MutationSite>, source: &[u8], node: Node<'_>, replacement: &str) {
    sites.push(MutationSite {
        start: node.start_byte(),
        end: node.end_byte(),
        line: u32::try_from(node.start_position().row + 1).unwrap_or(u32::MAX),
        original: node.utf8_text(source).unwrap_or_default().to_string(),
        replacement: replacement.to_string(),
    });
}

/// Whether `node` and everything under it is left alone.
fn skipped(kind: &str, source: &[u8], node: Node<'_>) -> bool {
    match kind {
        "rust" => match node.kind() {
            "macro_invocation" | "macro_definition" | "attribute_item" | "inner_attribute_item" => {
                true
            }
            item if item.ends_with("_item") => rust_test_item(node, source),
            _ => false,
        },
        "python" => {
            let prefix = match node.kind() {
                "function_definition" => "test",
                "class_definition" => "Test",
                _ => return false,
            };
            node.child_by_field_name("name")
                .and_then(|name| name.utf8_text(source).ok())
                .is_some_and(|name| name.starts_with(prefix))
        }
        _ => false,
    }
}

/// Whether the attributes directly above a Rust item include `#[cfg(test)]`,
/// `#[test]`, or one whose path ends in `::test` such as `#[tokio::test]`.
fn rust_test_item(node: Node<'_>, source: &[u8]) -> bool {
    let mut sibling = node.prev_named_sibling();
    while let Some(previous) = sibling {
        match previous.kind() {
            "attribute_item" => {
                let text: String = previous
                    .utf8_text(source)
                    .unwrap_or_default()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let inner = text.trim_start_matches("#[").trim_end_matches(']');
                let path = inner.split('(').next().unwrap_or("");
                if inner == "cfg(test)" || path == "test" || path.ends_with("::test") {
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

#[cfg(test)]
mod tests {
    use super::{mutation_sites, sample_sites, MutationSite};

    fn swaps(path: &str, source: &str) -> Vec<(u32, String, String)> {
        mutation_sites(path, source)
            .unwrap()
            .into_iter()
            .map(|site| (site.line, site.original, site.replacement))
            .collect()
    }

    fn pair(line: u32, original: &str, replacement: &str) -> (u32, String, String) {
        (line, original.to_string(), replacement.to_string())
    }

    #[test]
    fn rust_operators_and_booleans_are_sites_in_byte_order() {
        let source = "fn f(a: i32, b: i32) -> bool {\n    let s = a + b * 2;\n    let d = a - b / 2;\n    (s == d || a != b) && a < b && a >= b && a > b && a <= b && true != false\n}\n";
        assert_eq!(
            swaps("src/lib.rs", source),
            vec![
                pair(2, "+", "-"),
                pair(2, "*", "/"),
                pair(3, "-", "+"),
                pair(3, "/", "*"),
                pair(4, "==", "!="),
                pair(4, "||", "&&"),
                pair(4, "!=", "=="),
                pair(4, "&&", "||"),
                pair(4, "<", ">="),
                pair(4, "&&", "||"),
                pair(4, ">=", "<"),
                pair(4, "&&", "||"),
                pair(4, ">", "<="),
                pair(4, "&&", "||"),
                pair(4, "<=", ">"),
                pair(4, "&&", "||"),
                pair(4, "true", "false"),
                pair(4, "!=", "=="),
                pair(4, "false", "true"),
            ]
        );
    }

    #[test]
    fn rust_comments_strings_generics_macros_and_attributes_are_not_sites() {
        let source = "// a + b == c\n/* x < y */\n#[cfg(feature = \"a\")]\nfn f(v: Vec<Option<u8>>) -> Result<(), String> {\n    let s = \"a + b && true\";\n    let r = 'a';\n    let x: std::collections::HashMap<u8, Vec<u8>> = Default::default();\n    assert!(1 + 1 == 2);\n    println!(\"{}\", true);\n    let _ = (v, s, r, x);\n    Ok(())\n}\n";
        assert_eq!(swaps("src/lib.rs", source), Vec::new());
    }

    #[test]
    fn rust_test_code_is_not_a_site() {
        let source = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() {\n        let _ = 1 + 2 == 3;\n    }\n}\n\n#[test]\nfn outer() { let _ = 4 - 1; }\n\n#[tokio::test]\nasync fn tokio_one() { let _ = 4 * 1; }\n\n#[cfg(test)]\nfn helper() -> bool { true }\n";
        assert_eq!(swaps("src/lib.rs", source), vec![pair(2, "+", "-")]);
        assert_eq!(swaps("tests/cli.rs", "fn helper() -> i32 { 1 + 2 }\n"), Vec::new());
        assert_eq!(swaps("benches/b.rs", "fn helper() -> i32 { 1 + 2 }\n"), Vec::new());
    }

    #[test]
    fn rust_compound_assignment_shift_and_unary_minus_are_not_sites() {
        let source = "fn f(mut a: i32) -> i32 {\n    a += 1;\n    a = a << 2;\n    -a\n}\n";
        assert_eq!(swaps("src/lib.rs", source), Vec::new());
    }

    #[test]
    fn python_operators_booleans_and_negative_cases() {
        let source = "# a + b\ndef add(a, b):\n    s = \"a < b and True\"\n    return a + b if a < b and True else a * b\n\n\ndef test_add():\n    assert add(1, 2) == 3\n\n\nclass TestAdd:\n    def check(self):\n        return 1 - 1\n\n\ndef f(x: list[int]) -> bool:\n    return x != [] or False\n";
        assert_eq!(
            swaps("calc.py", source),
            vec![
                pair(4, "+", "-"),
                pair(4, "<", ">="),
                pair(4, "and", "or"),
                pair(4, "True", "False"),
                pair(4, "*", "/"),
                pair(17, "!=", "=="),
                pair(17, "or", "and"),
                pair(17, "False", "True"),
            ]
        );
        assert_eq!(swaps("test_calc.py", "def helper():\n    return 1 + 1\n"), Vec::new());
        assert_eq!(swaps("calc_test.py", "def helper():\n    return 1 + 1\n"), Vec::new());
    }

    #[test]
    fn typescript_operators_booleans_and_negative_cases() {
        let source = "// a + b\nexport function f(a: number, b: Array<number>): boolean {\n  const s = \"a < b && true\";\n  const t = `x ${1}`;\n  return a + 1 === 2 && a <= b.length || false;\n}\n";
        assert_eq!(
            swaps("src/f.ts", source),
            vec![
                pair(5, "+", "-"),
                pair(5, "===", "!=="),
                pair(5, "&&", "||"),
                pair(5, "<=", ">"),
                pair(5, "||", "&&"),
                pair(5, "false", "true"),
            ]
        );
        assert_eq!(swaps("src/f.test.ts", "const x = 1 + 1;\n"), Vec::new());
    }

    #[test]
    fn go_operators_booleans_and_negative_cases() {
        let source = "package calc\n\n// a + b\nfunc Add(a int, b []int) bool {\n\ts := \"a < b\"\n\t_ = s\n\treturn a+1 > len(b) || true\n}\n\nfunc Max[T int | float64](a T) T { return a }\n";
        assert_eq!(
            swaps("calc.go", source),
            vec![
                pair(7, "+", "-"),
                pair(7, ">", "<="),
                pair(7, "||", "&&"),
                pair(7, "true", "false")
            ]
        );
        assert_eq!(
            swaps("calc_test.go", "package calc\n\nfunc helper() int { return 1 + 1 }\n"),
            Vec::new()
        );
    }

    #[test]
    fn unsupported_files_and_syntax_errors_are_refused() {
        assert!(mutation_sites("notes.md", "a + b").unwrap_err().contains("supports"));
        assert!(mutation_sites("src/lib.rs", "fn f( {").unwrap_err().contains("syntax error"));
    }

    #[test]
    fn apply_replaces_only_the_site_bytes() {
        let source = "fn f(a: i32) -> bool { a <= 1 }\n";
        let sites = mutation_sites("src/lib.rs", source).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].apply(source.as_bytes()), b"fn f(a: i32) -> bool { a > 1 }\n".to_vec());
    }

    #[test]
    fn sampling_is_even_ordered_and_deterministic() {
        let sites: Vec<MutationSite> = (0..10)
            .map(|i| MutationSite {
                start: i,
                end: i + 1,
                line: 1,
                original: "+".into(),
                replacement: "-".into(),
            })
            .collect();
        let starts = |picked: Vec<MutationSite>| picked.iter().map(|s| s.start).collect::<Vec<_>>();
        assert_eq!(starts(sample_sites(sites.clone(), 4)), vec![0, 2, 5, 7]);
        assert_eq!(starts(sample_sites(sites.clone(), 4)), vec![0, 2, 5, 7]);
        assert_eq!(starts(sample_sites(sites.clone(), 20)), (0..10).collect::<Vec<_>>());
        assert!(sample_sites(sites, 0).is_empty());
    }
}
