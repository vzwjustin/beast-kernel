//! Rust `use` leaves and out-of-line `mod name;` declarations, read from the
//! Tree-sitter tree. The `use` text is split by a small reader of the use-tree
//! grammar (`a::{b, c::d as e, f::*}`), so this does not depend on how the
//! grammar shapes a use tree.
//!
//! shortcut: comments inside a use tree are not skipped, so a use with one is
//! read wrongly or not at all; upgrade to a tree walk if that shows up.

use tree_sitter::Node;

use crate::{node_line, node_text, CodeIndex};

/// One name a Rust `use` brings in, after nested braces are flattened.
///
/// `path` is the whole path as written, leaf included (`use a::b::{c as d}` is
/// `["a", "b", "c"]` with local `d`); for a glob it is the module path and
/// `glob` is set. `public` is any `pub` form (`pub`, `pub(crate)`, ...).
/// `nested` is a `use` inside an inline `mod { ... }`, where `self` and `super`
/// cannot be placed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustUse {
    pub file: String,
    pub line: u32,
    pub path: Vec<String>,
    pub local: Option<String>,
    pub glob: bool,
    pub public: bool,
    pub nested: bool,
    /// The predicate of each `#[cfg(...)]` directly above the declaration, then
    /// those of the inline `mod` blocks around it.
    pub cfg: Vec<String>,
}

/// A `mod name;` declaration (no body), with the `#[path = "..."]` attribute
/// when it has one. A `mod name { ... }` with a body is a [`crate::RustModule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustModDecl {
    pub file: String,
    pub name: String,
    pub path_attr: Option<String>,
    pub line: u32,
    pub cfg: Vec<String>,
}

pub(crate) fn collect(path: &str, source: &[u8], node: Node<'_>, index: &mut CodeIndex) {
    match node.kind() {
        "use_declaration" => {
            let Some(text) = node_text(node, source) else {
                return;
            };
            let body = text.trim_end_matches(';').trim();
            let (public, body) = match body.strip_prefix("pub") {
                Some(rest) if rest.starts_with(['(', ' ']) => {
                    let rest = rest.trim_start();
                    let rest = if rest.starts_with('(') {
                        rest.split_once(')').map_or("", |(_, tail)| tail)
                    } else {
                        rest
                    };
                    (true, rest.trim_start())
                }
                _ => (false, body),
            };
            let Some(tree) = body.strip_prefix("use").map(str::trim_start) else {
                return;
            };
            let mut nested = false;
            let mut parent = node.parent();
            while let Some(ancestor) = parent {
                nested |= ancestor.kind() == "mod_item";
                parent = ancestor.parent();
            }
            let mut leaves = Vec::new();
            read_tree(tree.as_bytes(), &mut 0, &[], &mut leaves);
            for (path_segments, local, glob) in leaves {
                index.rust_uses.push(RustUse {
                    file: path.to_string(),
                    line: node_line(node),
                    path: path_segments,
                    local,
                    glob,
                    public,
                    nested,
                    cfg: item_cfg(node, source),
                });
            }
        }
        "mod_item" if node.child_by_field_name("body").is_none() => {
            let Some(name) = node.child_by_field_name("name").and_then(|n| node_text(n, source))
            else {
                return;
            };
            let mut path_attr = None;
            let mut sibling = node.prev_named_sibling();
            while let Some(previous) = sibling {
                if !matches!(previous.kind(), "attribute_item" | "line_comment" | "block_comment") {
                    break;
                }
                if let Some(text) = node_text(previous, source) {
                    path_attr = path_attr.or_else(|| path_attribute(&text));
                }
                sibling = previous.prev_named_sibling();
            }
            index.rust_mod_decls.push(RustModDecl {
                file: path.to_string(),
                name,
                path_attr,
                line: node_line(node),
                cfg: item_cfg(node, source),
            });
        }
        _ => {}
    }
}

/// The predicates that gate `node`: its own `#[cfg(...)]` attributes, then
/// those of each inline `mod { ... }` it is inside, innermost first.
fn item_cfg(node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut found = cfg_predicates(node, source);
    let mut parent = node.parent();
    while let Some(ancestor) = parent {
        if ancestor.kind() == "mod_item" {
            found.extend(cfg_predicates(ancestor, source));
        }
        parent = ancestor.parent();
    }
    found
}

/// The predicate of each `#[cfg(...)]` attribute directly above `node`
/// (comments and other attributes between them are skipped).
fn cfg_predicates(node: Node<'_>, source: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut sibling = node.prev_named_sibling();
    while let Some(previous) = sibling {
        if !matches!(previous.kind(), "attribute_item" | "line_comment" | "block_comment") {
            break;
        }
        if let Some(text) = node_text(previous, source) {
            found.extend(cfg_attribute(&text));
        }
        sibling = previous.prev_named_sibling();
    }
    found
}

/// The predicate of `#[cfg(pred)]`, else [`None`].
fn cfg_attribute(text: &str) -> Option<String> {
    let inner = text.trim().strip_prefix("#[")?.strip_suffix(']')?.trim();
    let rest = inner.strip_prefix("cfg")?.trim_start();
    Some(rest.strip_prefix('(')?.strip_suffix(')')?.trim().to_string())
}

/// The string of `#[path = "x.rs"]`, else [`None`].
fn path_attribute(text: &str) -> Option<String> {
    let inner = text.trim().strip_prefix("#[")?.strip_suffix(']')?.trim();
    let value = inner.strip_prefix("path")?.trim_start().strip_prefix('=')?.trim();
    Some(value.strip_prefix('"')?.strip_suffix('"')?.to_string())
}

type Leaf = (Vec<String>, Option<String>, bool);

fn peek(text: &[u8], at: usize) -> u8 {
    text.get(at).copied().unwrap_or(0)
}

fn skip_space(text: &[u8], at: &mut usize) {
    while peek(text, *at).is_ascii_whitespace() {
        *at += 1;
    }
}

fn identifier(text: &[u8], at: &mut usize) -> String {
    let start = *at;
    while matches!(peek(text, *at), b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'#') {
        *at += 1;
    }
    String::from_utf8_lossy(&text[start..*at]).into_owned()
}

/// Reads one use tree starting at `at` below `prefix`, pushing its leaves.
fn read_tree(text: &[u8], at: &mut usize, prefix: &[String], out: &mut Vec<Leaf>) {
    let mut path = prefix.to_vec();
    skip_space(text, at);
    if text.get(*at..).is_some_and(|rest| rest.starts_with(b"::")) {
        *at += 2;
    }
    loop {
        skip_space(text, at);
        match peek(text, *at) {
            b'{' => {
                *at += 1;
                loop {
                    skip_space(text, at);
                    if matches!(peek(text, *at), b'}' | 0) {
                        *at += 1;
                        return;
                    }
                    let before = *at;
                    read_tree(text, at, &path, out);
                    skip_space(text, at);
                    if peek(text, *at) == b',' {
                        *at += 1;
                    } else if *at == before {
                        return;
                    }
                }
            }
            b'*' => {
                *at += 1;
                out.push((path, None, true));
                return;
            }
            _ => {}
        }
        let segment = identifier(text, at);
        if segment.is_empty() {
            return;
        }
        path.push(segment);
        skip_space(text, at);
        if text.get(*at..).is_some_and(|rest| rest.starts_with(b"::")) {
            *at += 2;
            continue;
        }
        let mut alias = None;
        if text.get(*at..).is_some_and(|rest| rest.starts_with(b"as"))
            && peek(text, *at + 2).is_ascii_whitespace()
        {
            *at += 2;
            skip_space(text, at);
            alias = Some(identifier(text, at));
        }
        if path.last().is_some_and(|last| last == "self") && path.len() > 1 {
            path.pop();
        }
        let local = alias.or_else(|| path.last().cloned());
        out.push((path, local, false));
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(text: &str) -> Vec<(String, Option<String>, bool)> {
        let mut out = Vec::new();
        read_tree(text.as_bytes(), &mut 0, &[], &mut out);
        out.into_iter().map(|(path, local, glob)| (path.join("::"), local, glob)).collect()
    }

    #[test]
    fn use_trees_flatten_renames_globs_and_groups() {
        assert_eq!(
            leaves("a::{b, c::d as e, f::*, g::{self, h}}"),
            vec![
                ("a::b".to_string(), Some("b".to_string()), false),
                ("a::c::d".to_string(), Some("e".to_string()), false),
                ("a::f".to_string(), None, true),
                ("a::g".to_string(), Some("g".to_string()), false),
                ("a::g::h".to_string(), Some("h".to_string()), false),
            ]
        );
        assert_eq!(
            leaves("crate::x::Item"),
            vec![("crate::x::Item".into(), Some("Item".into()), false)]
        );
        assert_eq!(path_attribute("#[path = \"deep/x.rs\"]"), Some("deep/x.rs".to_string()));
        assert_eq!(path_attribute("#[cfg(test)]"), None);
        assert_eq!(cfg_attribute("#[cfg(feature = \"a\")]"), Some("feature = \"a\"".to_string()));
        assert_eq!(cfg_attribute("#[cfg_attr(test, x)]"), None);
    }
}
