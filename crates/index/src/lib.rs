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
//! `from`, `require`, and `use` edges are [`Relationship::Inferred`].
//! This crate does not claim compiler-verified call graphs, and it does not
//! resolve which definition a call reaches, with one narrow exception: a call
//! through a name that a Python `import` or `from pkg import mod`, or a
//! TypeScript or JavaScript default import, `import * as`, or `require`, binds
//! to an indexed file (an [`ImportBinding`]) is followed to that file by
//! [`callers_of`], [`impact`] and [`tests_affected`]. So is a bare call of a
//! name that a Python `from pkg import f` or a TypeScript or JavaScript
//! `import { f } from "./dir"` takes from an indexed module (a [`NamedImport`]),
//! and, in Rust, a call `module::f()` whose qualifier names one indexed module
//! file or inline `mod` that defines `f`. A name that module forwards is
//! followed to the file that defines it, through at most four re-exports:
//! `from .mod import f [as g]` and `from .mod import *` in Python,
//! `export { f [as g] } from "./mod"` and `export * from "./mod"` in TypeScript
//! or JavaScript, and `pub use path::Item [as Alias];` and `pub use path::*;` in
//! Rust (a plain `use` rename and a `mod x;` with `#[path]` are read too). A
//! Python `from m import *` forwards the names in the target's `__all__` when it
//! has one. A re-export chain that loops, is longer, or reaches a name two
//! star re-exports both define stays unresolved, and so does a name the file
//! only forwards some other way (an assignment, `import { f } ... export { f }`,
//! `module.exports =`, a macro). Shadowing of the bound name and path aliases
//! are not followed.
//!
//! A Go import is mapped to files through the `go.mod` `module` line (the
//! longest module path that prefixes the import path; a `replace` in the
//! importer's `go.mod` or in a `go.work`, and the `use` list of a `go.work`
//! that holds the importer's module, are read too; a file whose `//go:build` or
//! `// +build` constraint is off is left out, judged with the Go build tags of
//! [`IndexOptions::go_tags`] (none by default); a module with `vendor/modules.txt`
//! resolves outside imports through `vendor/`, and so does a `go 1.22` `go.work`
//! with a `go work vendor` directory; see `go_resolve`): the package
//! directory's non-test `.go` files. A call
//! `pkg.F()` is followed to the one of them that defines `F`, and [`impact`]
//! and [`tests_affected`] judge a Go file by its resolved imports. A Rust path
//! that starts with the name of a library crate whose `Cargo.toml` was found
//! (see [`RustCrate`]) resolves into that crate's files. A Python or
//! TypeScript import line whose module resolved to an indexed file is judged
//! by that edge rather than by the stem text. [`impact`] judges an import the
//! syntax tree read as a binding or named import by its resolved edge only:
//! one that resolves nowhere is external and reaches nothing. A stem-or-path
//! text match is kept only for an import line that was not read that way (a
//! file the parser could not read) and for Go without a `go.mod`. A TypeScript
//! or JavaScript side-effect `import "./x";` is read as a module edge. So is a
//! dynamic `import("./x")` whose argument is a string literal: `const m = await
//! import("./x")` binds `m` like `import * as m`, `const { f } = await
//! import("./x")` is a named import, and any other use is a module edge; a
//! computed specifier is not read. A Rust `use` or `mod x;` under `#[cfg(feature = "x")]` (or inside
//! an inline `mod` with one) is left out when `x` is neither a default feature
//! of the crate's own `Cargo.toml` nor turned on by a crate of the repository
//! that depends on it; any other `#[cfg]` is kept as active and noted in
//! [`CodeIndex::notes`].
//!
//! [`search_content`] is a separate literal line scan of the same source files.
//! A comment or a string can match there without becoming a symbol.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use petgraph::graph::DiGraph;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};
use walkdir::WalkDir;

mod go_resolve;
mod mutation;
mod npm_graph;
mod rust_cfg;
mod rust_path;
mod rust_use;
mod workspace_glob;

pub use go_resolve::{GoBuild, GoModule, GoReplace, GoVendor, GoWork};
pub use mutation::{mutation_sites, sample_sites, MutationSite};
pub use rust_use::{RustModDecl, RustUse};
mod rank;
pub use npm_graph::{npm_workspace_graph, NpmDependencyKind, NpmEdge, NpmGraph};
pub use rank::{query_terms, rank_symbols, RankOptions, RankedSymbol};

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
    /// `import calc`, or `from pkg import mod` when `pkg/mod.py` is indexed; a
    /// TypeScript `import * as math`, or a default import or `require` of an
    /// indexed relative file; a Go import). The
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

/// How an import statement bound a name that a later call can be made
/// through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingKind {
    /// Python `import calc`, `import calc.ops` or `import calc as c`: the bound
    /// name is a module, whether or not the file is indexed.
    PythonModule,
    /// Python `from pkg import mod` or `from pkg import mod as m`. `mod` is a
    /// module only when an indexed file `pkg/mod.py` or `pkg/mod/__init__.py`
    /// says so; it may as well be a function, a class or a variable.
    PythonFrom,
    /// TypeScript or JavaScript `import * as ns from "./x"`.
    TsNamespace,
    /// TypeScript or JavaScript `import foo from "./foo"`: the default export.
    TsDefault,
    /// `const x = require("./x")` or `import x = require("./x")`.
    TsRequire,
}

impl BindingKind {
    /// Whether the bound name is a module only if its specifier resolves to an
    /// indexed file. A call through such a name that does not resolve stays a
    /// [`CallForm::Method`], as it was before bindings were recorded.
    fn needs_resolution(self) -> bool {
        matches!(self, Self::PythonFrom | Self::TsDefault | Self::TsRequire)
    }
}

/// A name an import binds that a call can be made through, and the indexed
/// file it resolves to.
///
/// `local` is the text a call's qualifier is compared with: `m` for
/// `from pkg import mod as m`, or `calc.ops` for `import calc.ops`. `spec` is
/// the module as written: a dotted Python module path (leading dots for a
/// relative import; for `from pkg import mod` it is `pkg.mod`), or the
/// specifier string of a TypeScript or JavaScript import. `resolved` is the
/// indexed file the module is, set when the index is built: [`None`] for a
/// package that is not indexed, a non-relative TypeScript specifier, or a name
/// that matches more than one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportBinding {
    pub file: String,
    pub local: String,
    pub spec: String,
    pub kind: BindingKind,
    pub resolved: Option<String>,
}

/// The default export of a TypeScript or JavaScript file. `name` is the
/// function, class or identifier it is declared as, [`None`] when it is
/// anonymous or an expression other than a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultExport {
    pub file: String,
    pub name: Option<String>,
}

/// How a [`NamedImport`] names something in another module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedKind {
    /// Python `from mod import a [as b]`, or TypeScript or JavaScript
    /// `import { a [as b] } from "./mod"`: binds `b` (or `a`) in the file. In a
    /// Python file it is also an export of that name, which is how
    /// `from .mod import f` in `__init__.py` forwards `f`.
    Import,
    /// Rust `pub use path::Item [as Alias];`: binds the name in the file and
    /// exports it. A Rust `use` that is not `pub` is [`NamedKind::Import`], and a
    /// glob `use path::*;` is [`NamedKind::Import`] with name `*` and no local.
    ImportExport,
    /// TypeScript or JavaScript `export { a [as b] } from "./mod"`: exports
    /// `b` (or `a`) from the file without binding it.
    ReExport,
    /// Python `from mod import *`, or TypeScript or JavaScript
    /// `export * from "./mod"`: every name `mod` exports is exported here.
    Star,
    /// TypeScript or JavaScript `import "./mod";`: runs the module and binds
    /// nothing (the name is empty and there is no local), so it forwards no name
    /// and a file that imports it depends on the module as a whole.
    SideEffect,
}

impl NamedKind {
    /// Whether a statement of this kind in `file` makes the name visible to
    /// files that import `file`.
    fn exports(self, file: &str) -> bool {
        match self {
            Self::ReExport | Self::Star | Self::ImportExport => true,
            Self::Import => file.ends_with(".py"),
            Self::SideEffect => false,
        }
    }
}

/// A name taken from another module by a `from ... import` (Python), an
/// `import { ... } from` or an `export ... from` (TypeScript or JavaScript)
/// statement, and the indexed file that module is.
///
/// `local` is the name the statement binds or exports ([`None`] for a star).
/// `name` is the name looked up in the module (`f` for `from .mod import f as
/// g`, and `default` for `export { default as g } from`). `spec` is the module
/// as written (`.mod`, or the specifier string). `resolved` is the indexed file
/// the module is, set when the index is built: [`None`] when it is not indexed,
/// not relative (TypeScript), or matches more than one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedImport {
    pub file: String,
    pub local: Option<String>,
    pub name: String,
    pub spec: String,
    pub kind: NamedKind,
    pub resolved: Option<String>,
}

/// The string names a Python module lists in `__all__`: list or tuple literals
/// assigned or added with `+=`, in any statement of the file. `complete` is
/// false when something else is added (a non-literal element, `__all__.extend`,
/// a call or another expression), so the list is only a lower bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonAll {
    pub file: String,
    pub names: Vec<String>,
    pub complete: bool,
}

/// A Go `import` and the indexed package it names. `local` is the name the
/// import binds (its alias, else the last segment of `path`), [`None`] for a
/// blank, dot or oddly named import. `files` are the non-test `.go` files of the
/// package directory the import path maps to under a [`GoModule`], set when the
/// index is built and empty when no module covers the path (the standard
/// library, an external module, a package that is not indexed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoImport {
    pub file: String,
    pub local: Option<String>,
    pub path: String,
    pub files: Vec<String>,
}

/// A Cargo package with a library: the name other crates write in a path (`-`
/// is `_`; a `[lib] name` wins) and the file its library starts in (`src/lib.rs`
/// or the `[lib] path`), read from a `Cargo.toml` the index walked past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCrate {
    pub name: String,
    pub root: String,
}

/// A Rust `mod name { ... }` with a body, so the module is the file it is
/// written in. A `mod name;` declaration is not recorded: its module is the
/// file `name.rs` or `name/mod.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustModule {
    pub file: String,
    pub name: String,
    pub line: u32,
    pub end_line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct CodeIndex {
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportEdge>,
    pub tests: Vec<TestSite>,
    /// Names Python and TypeScript or JavaScript imports bind as modules, with
    /// the indexed file each resolves to. See [`ImportBinding`].
    pub bindings: Vec<ImportBinding>,
    pub default_exports: Vec<DefaultExport>,
    /// Names taken from a module by name, and re-exports. See [`NamedImport`].
    pub named_imports: Vec<NamedImport>,
    /// Rust modules written inline in a file. See [`RustModule`].
    pub rust_modules: Vec<RustModule>,
    /// Every Rust `use` leaf and `mod name;` declaration. See [`RustUse`].
    pub rust_uses: Vec<RustUse>,
    pub rust_mod_decls: Vec<RustModDecl>,
    /// Python `__all__` lists. See [`PythonAll`].
    pub python_all: Vec<PythonAll>,
    /// Go imports and the `go.mod` files that map them to directories.
    pub go_imports: Vec<GoImport>,
    pub go_modules: Vec<GoModule>,
    /// `go.work` files, and the `//go:build` line of each Go file that has one.
    pub go_works: Vec<GoWork>,
    pub go_builds: Vec<GoBuild>,
    /// Each `vendor/modules.txt` found.
    pub go_vendors: Vec<GoVendor>,
    /// The Go build tags the index was built with ([`IndexOptions::go_tags`]).
    pub go_tags: Vec<String>,
    /// The library crates of the `Cargo.toml` files found, so a `use` that
    /// starts with a crate's name reaches that crate's files. See [`RustCrate`].
    pub rust_crates: Vec<RustCrate>,
    /// Decisions the index made that a reader should know about, one line
    /// each: a Rust item skipped or kept under `#[cfg]`.
    pub notes: Vec<String>,
    /// Every source file the index read, as the symbols store its path.
    pub files: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Boundary {
    pub crate_name: String,
    pub forbidden_dependencies: Vec<String>,
}

/// What a caller may set when it builds an index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexOptions {
    /// Go build tags, as `go build -tags` takes them. A `//go:build` or
    /// `// +build` constraint that needs one of them is on, so the file stays in
    /// its package; with none set, a constraint on a tag that no default build sets
    /// leaves the file out. Each tag is a Go identifier (letters, digits, `_`, `.`).
    pub go_tags: Vec<String>,
}

impl IndexOptions {
    /// Options whose Go tags come from `-tags` text: names separated by commas
    /// or spaces. A name that is not a Go build tag is an error, so a typo is not
    /// read as a tag that never matches.
    pub fn with_go_tags<'a>(tags: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut go_tags: Vec<String> = Vec::new();
        for tag in tags.into_iter().flat_map(|text| text.split([',', ' '])) {
            if tag.is_empty() {
                continue;
            }
            if !tag.chars().all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '.')) {
                return Err(format!(
                    "{tag:?} is not a Go build tag (letters, digits, `_` and `.`)"
                ));
            }
            if !go_tags.iter().any(|known| known == tag) {
                go_tags.push(tag.to_string());
            }
        }
        go_tags.sort();
        Ok(Self { go_tags })
    }
}

pub fn index_path(root: &Path) -> Result<CodeIndex, String> {
    index_path_with(root, &IndexOptions::default())
}

/// [`index_path`] with `options`.
pub fn index_path_with(root: &Path, options: &IndexOptions) -> Result<CodeIndex, String> {
    let mut index = CodeIndex { go_tags: options.go_tags.clone(), ..CodeIndex::default() };
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if skipped(root, path) {
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        if path.file_name().is_some_and(|name| name == "go.mod") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_modules.extend(go_resolve::go_module(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "go.work") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_works.push(go_resolve::go_work(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "modules.txt") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_vendors.extend(go_resolve::go_vendor(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.rust_crates.extend(rust_crate(&relative, &text));
            continue;
        }
        let Some(kind) = language(path) else {
            continue;
        };
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        parse_file(&relative, kind, &text, &mut index);
        files.push(relative);
    }
    rust_cfg::apply(root, &mut index);
    link_bindings(&mut index, &files);
    Ok(index)
}

/// The symbols and imports of one file's text, as [`index_path`] would record
/// them for a file at `path` (a path relative to the root, which only its
/// extension decides the language by). An unknown extension gives an empty
/// index. Imports are not resolved to other files, since no other file is read.
///
/// Used to read definition extents (`line..=end_line`) out of text that is not on
/// disk, such as a file at a git revision.
#[must_use]
pub fn index_text(path: &str, text: &str) -> CodeIndex {
    let mut index = CodeIndex::default();
    if let Some(kind) = language(Path::new(path)) {
        parse_file(path, kind, text, &mut index);
        index.files.push(path.to_string());
    }
    index
}

/// What one file contributed to an index, kept with a hash of the text it was
/// parsed from.
#[derive(Debug)]
struct CachedFile {
    hash: u64,
    symbols: Vec<Symbol>,
    imports: Vec<ImportEdge>,
    tests: Vec<TestSite>,
    bindings: Vec<ImportBinding>,
    default_exports: Vec<DefaultExport>,
    named_imports: Vec<NamedImport>,
    rust_modules: Vec<RustModule>,
    rust_uses: Vec<RustUse>,
    rust_mod_decls: Vec<RustModDecl>,
    python_all: Vec<PythonAll>,
    go_imports: Vec<GoImport>,
    go_builds: Vec<GoBuild>,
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
    index_path_cached_with(root, cache, &IndexOptions::default())
}

/// [`index_path_cached`] with `options`. The cache holds each file's constraint
/// text, not its value, so changing the Go tags needs no new cache.
pub fn index_path_cached_with(
    root: &Path,
    cache: &mut IndexCache,
    options: &IndexOptions,
) -> Result<CachedIndex, String> {
    let mut index = CodeIndex { go_tags: options.go_tags.clone(), ..CodeIndex::default() };
    let (mut parsed, mut reused) = (0usize, 0usize);
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if skipped(root, path) {
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        if path.file_name().is_some_and(|name| name == "go.mod") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_modules.extend(go_resolve::go_module(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "go.work") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_works.push(go_resolve::go_work(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "modules.txt") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.go_vendors.extend(go_resolve::go_vendor(&relative, &text));
            continue;
        }
        if path.file_name().is_some_and(|name| name == "Cargo.toml") {
            let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
            index.rust_crates.extend(rust_crate(&relative, &text));
            continue;
        }
        let Some(kind) = language(path) else {
            continue;
        };
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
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
                    bindings: fresh.bindings,
                    default_exports: fresh.default_exports,
                    named_imports: fresh.named_imports,
                    rust_modules: fresh.rust_modules,
                    rust_uses: fresh.rust_uses,
                    rust_mod_decls: fresh.rust_mod_decls,
                    python_all: fresh.python_all,
                    go_imports: fresh.go_imports,
                    go_builds: fresh.go_builds,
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
            index.bindings.extend(file.bindings.iter().cloned());
            index.default_exports.extend(file.default_exports.iter().cloned());
            index.named_imports.extend(file.named_imports.iter().cloned());
            index.rust_modules.extend(file.rust_modules.iter().cloned());
            index.rust_uses.extend(file.rust_uses.iter().cloned());
            index.rust_mod_decls.extend(file.rust_mod_decls.iter().cloned());
            index.python_all.extend(file.python_all.iter().cloned());
            index.go_imports.extend(file.go_imports.iter().cloned());
            index.go_builds.extend(file.go_builds.iter().cloned());
        }
        files.push(relative.clone());
        seen.insert(relative);
    }
    cache.files.retain(|path, _| seen.contains(path));
    rust_cfg::apply(root, &mut index);
    link_bindings(&mut index, &files);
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
        let bindings = python_bindings(path, tree.root_node(), source);
        let modules = binding_roots(&bindings);
        index.bindings.extend(bindings);
        index.named_imports.extend(python_named_imports(path, tree.root_node(), source));
        index.python_all.extend(python_all(path, tree.root_node(), source));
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
        let scan = typescript_import_scan(path, tree.root_node(), source);
        let namespaces = binding_roots(&scan.bindings);
        index.bindings.extend(scan.bindings);
        index.default_exports.extend(scan.default_export);
        index.named_imports.extend(scan.named);
        for specifier in scan.requires {
            push_import(index, path, &format!("require({specifier:?})"));
        }
        for specifier in scan.dynamic_imports {
            push_import(index, path, &format!("import({specifier:?})"));
        }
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
    index.go_builds.extend(go_resolve::go_build(path, text));
    if let Some(tree) = syntax_tree(text, tree_sitter_go::LANGUAGE.into()) {
        let source = text.as_bytes();
        let packages = imported_names(tree.root_node(), source, &go_package_bindings);
        visit_nodes(tree.root_node(), &mut |node| {
            if let Some((local, import_path)) = go_import_spec(node, source) {
                index.go_imports.push(GoImport {
                    file: path.to_string(),
                    local,
                    path: import_path,
                    files: Vec::new(),
                });
            }
        });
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
    rust_use::collect(path, source, node, index);
    if node.kind() == "mod_item" && node.child_by_field_name("body").is_some() {
        if let Some(name) = field_text(node, source, "name") {
            index.rust_modules.push(RustModule {
                file: path.to_string(),
                name,
                line: node_line(node),
                end_line: node_end_line(node),
            });
        }
    }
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

/// The first segment of each binding's `local`: the names a call's receiver
/// may start with for it to be read as a path call.
fn binding_roots(bindings: &[ImportBinding]) -> BTreeSet<String> {
    bindings
        .iter()
        .filter_map(|binding| binding.local.split('.').next())
        .filter(|root| !root.is_empty())
        .map(str::to_string)
        .collect()
}

/// Every node under `node`, depth first, for `visit`.
fn visit_nodes<'tree>(node: Node<'tree>, visit: &mut impl FnMut(Node<'tree>)) {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        visit(current);
        for child_index in (0..current.named_child_count()).rev() {
            if let Some(child) = current.named_child(child_index) {
                stack.push(child);
            }
        }
    }
}

/// The module names the Python imports in a file bind, in source order.
///
/// `import calc.ops` binds `calc` and `calc.ops` (both to the module of that
/// dotted path), `import calc as c` binds `c`, and `from pkg import mod [as m]`
/// binds `mod` or `m` as a [`BindingKind::PythonFrom`] whose `spec` is
/// `pkg.mod`: whether `mod` is a module is decided against the indexed files by
/// [`link_bindings`]. A relative `from . import mod` has the spec `.mod` and
/// `from ..pkg import mod` has `..pkg.mod`. `from pkg import *` binds nothing.
fn python_bindings(path: &str, root: Node<'_>, source: &[u8]) -> Vec<ImportBinding> {
    let mut bindings = Vec::new();
    let mut bind = |local: String, spec: String, kind: BindingKind| {
        if !local.is_empty() && !spec.is_empty() {
            bindings.push(ImportBinding {
                file: path.to_string(),
                local,
                spec,
                kind,
                resolved: None,
            });
        }
    };
    visit_nodes(root, &mut |node| match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for imported in node.children_by_field_name("name", &mut cursor) {
                match imported.kind() {
                    "dotted_name" => {
                        let Some(text) = node_text(imported, source) else {
                            continue;
                        };
                        let segments: Vec<&str> = text.split('.').map(str::trim).collect();
                        for end in 1..=segments.len() {
                            let prefix = segments[..end].join(".");
                            bind(prefix.clone(), prefix, BindingKind::PythonModule);
                        }
                    }
                    "aliased_import" => {
                        if let (Some(spec), Some(alias)) = (
                            field_text(imported, source, "name"),
                            field_text(imported, source, "alias"),
                        ) {
                            bind(alias, spec, BindingKind::PythonModule);
                        }
                    }
                    _ => {}
                }
            }
        }
        "import_from_statement" => {
            let Some(module) = field_text(node, source, "module_name") else {
                return;
            };
            let mut cursor = node.walk();
            for imported in node.children_by_field_name("name", &mut cursor) {
                let (member, local) = match imported.kind() {
                    "dotted_name" => {
                        let text = node_text(imported, source);
                        (text.clone(), text)
                    }
                    "aliased_import" => (
                        field_text(imported, source, "name"),
                        field_text(imported, source, "alias"),
                    ),
                    _ => continue,
                };
                let (Some(member), Some(local)) = (member, local) else {
                    continue;
                };
                let spec = if module.ends_with('.') {
                    format!("{module}{member}")
                } else {
                    format!("{module}.{member}")
                };
                bind(local, spec, BindingKind::PythonFrom);
            }
        }
        _ => {}
    });
    bindings
}

/// Every name a Python `from module import ...` statement takes, in source
/// order: `from .mod import f as g` is a [`NamedImport`] with local `g`, name
/// `f` and spec `.mod`, and `from .mod import *` is a [`NamedKind::Star`] of
/// the spec `.mod`. A statement anywhere in the file counts, including inside a
/// function or a `try` block, because the scan does not track scopes.
fn python_named_imports(path: &str, root: Node<'_>, source: &[u8]) -> Vec<NamedImport> {
    let mut found = Vec::new();
    visit_nodes(root, &mut |node| {
        if node.kind() != "import_from_statement" {
            return;
        }
        let Some(spec) = field_text(node, source, "module_name") else {
            return;
        };
        let mut push = |local: Option<String>, name: String, kind: NamedKind| {
            found.push(NamedImport {
                file: path.to_string(),
                local,
                name,
                spec: spec.clone(),
                kind,
                resolved: None,
            });
        };
        let mut cursor = node.walk();
        if node.children(&mut cursor).any(|child| child.kind() == "wildcard_import") {
            push(None, "*".to_string(), NamedKind::Star);
            return;
        }
        let mut cursor = node.walk();
        for imported in node.children_by_field_name("name", &mut cursor) {
            let (member, local) = match imported.kind() {
                "dotted_name" => {
                    let text = node_text(imported, source);
                    (text.clone(), text)
                }
                "aliased_import" => {
                    (field_text(imported, source, "name"), field_text(imported, source, "alias"))
                }
                _ => continue,
            };
            if let (Some(member), Some(local)) = (member, local) {
                push(Some(local), member, NamedKind::Import);
            }
        }
    });
    found
}

/// The text of a plain Python string literal (no `f` or `b` prefix, no
/// interpolation), else [`None`].
fn python_string(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let text = node_text(node, source)?;
    let body = text.trim_start_matches(['r', 'R', 'u', 'U']);
    let quote = body.chars().next().filter(|ch| matches!(ch, '"' | '\''))?;
    let triple = quote.to_string().repeat(3);
    if body.len() >= 6 && body.starts_with(&triple) && body.ends_with(&triple) {
        return Some(body[3..body.len() - 3].to_string());
    }
    Some(body.strip_prefix(quote)?.strip_suffix(quote)?.to_string())
}

/// Collects the strings of a list or tuple literal, `a + b` of two, or a
/// parenthesized one. False when anything else appears.
fn python_all_literals(node: Node<'_>, source: &[u8], names: &mut Vec<String>) -> bool {
    match node.kind() {
        "list" | "tuple" => {
            let mut cursor = node.walk();
            let mut complete = true;
            for child in node.named_children(&mut cursor).filter(|c| c.kind() != "comment") {
                match python_string(child, source) {
                    Some(name) => names.push(name),
                    None => complete = false,
                }
            }
            complete
        }
        "binary_operator" => {
            let left = node
                .child_by_field_name("left")
                .is_some_and(|child| python_all_literals(child, source, names));
            let right = node
                .child_by_field_name("right")
                .is_some_and(|child| python_all_literals(child, source, names));
            left && right
        }
        "parenthesized_expression" => {
            node.named_child(0).is_some_and(|child| python_all_literals(child, source, names))
        }
        _ => false,
    }
}

/// The module's `__all__`: every `__all__ = [...]`, `__all__ = (...)` and
/// `__all__ += [...]` in the file, merged. [`None`] when the file never names
/// `__all__`.
fn python_all(path: &str, root: Node<'_>, source: &[u8]) -> Option<PythonAll> {
    let (mut names, mut complete, mut seen) = (Vec::new(), true, false);
    visit_nodes(root, &mut |node| {
        let is_all = |target: Option<Node<'_>>| {
            target.is_some_and(|target| {
                target.kind() == "identifier"
                    && node_text(target, source).as_deref() == Some("__all__")
            })
        };
        match node.kind() {
            "assignment" | "augmented_assignment" if is_all(node.child_by_field_name("left")) => {
                seen = true;
                complete &= node
                    .child_by_field_name("right")
                    .is_some_and(|right| python_all_literals(right, source, &mut names));
            }
            "call" => {
                let function = node.child_by_field_name("function");
                if function.is_some_and(|function| {
                    function.kind() == "attribute" && is_all(function.child_by_field_name("object"))
                }) {
                    seen = true;
                    complete = false;
                }
            }
            _ => {}
        }
    });
    names.sort();
    names.dedup();
    seen.then(|| PythonAll { file: path.to_string(), names, complete })
}

/// What the import statements, `require` calls and default export of one
/// TypeScript or JavaScript file say.
struct TypescriptScan {
    bindings: Vec<ImportBinding>,
    /// `import { a as b } from "./x"`, `export { a as b } from "./x"` and
    /// `export * from "./x"`.
    named: Vec<NamedImport>,
    default_export: Option<DefaultExport>,
    /// The string of every `require("...")` call, bound to a name or not.
    requires: Vec<String>,
    /// The string of every dynamic `import("...")` call, bound to a name or not.
    dynamic_imports: Vec<String>,
}

/// The string a TypeScript string literal node holds, without quotes. A
/// template string is not read.
fn string_value(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let text = node_text(node, source)?;
    let inner = text.get(1..text.len().checked_sub(1)?)?;
    Some(inner.to_string())
}

/// The string `require("...")` names when `call` is exactly that: a call of
/// the identifier `require` with one string literal argument.
fn require_specifier(call: Node<'_>, source: &[u8]) -> Option<String> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "identifier" || node_text(function, source)? != "require" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    string_value(arguments.named_child(0)?, source)
}

/// The string a dynamic `import("...")` names when `call` is exactly that: a call
/// of the `import` keyword whose first argument is a string literal (a second
/// argument is the import attributes). A template string or any other
/// expression is not read.
fn dynamic_import_specifier(call: Node<'_>, source: &[u8]) -> Option<String> {
    if call.kind() != "call_expression" {
        return None;
    }
    if call.child_by_field_name("function")?.kind() != "import" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    if !(1..=2).contains(&arguments.named_child_count()) {
        return None;
    }
    string_value(arguments.named_child(0)?, source)
}

/// `(name, local)` of each plain entry of an object destructuring pattern:
/// `{ a, b: c }` is `("a", "a")` and `("b", "c")`. A rest element, a nested
/// pattern and a default value are skipped.
fn pattern_names(pattern: Node<'_>, source: &[u8]) -> Vec<(String, String)> {
    let mut cursor = pattern.walk();
    pattern
        .named_children(&mut cursor)
        .filter_map(|entry| match entry.kind() {
            "shorthand_property_identifier_pattern" => {
                node_text(entry, source).map(|name| (name.clone(), name))
            }
            "pair_pattern" => {
                let key = entry.child_by_field_name("key")?;
                let value = entry.child_by_field_name("value")?;
                (key.kind() == "property_identifier" && value.kind() == "identifier")
                    .then(|| Some((node_text(key, source)?, node_text(value, source)?)))
                    .flatten()
            }
            _ => None,
        })
        .collect()
}

/// The name an `export default` statement exports, when it is a function, a
/// class, or an identifier. `export default function () {}` and
/// `export default { ... }` give [`None`].
fn default_export_name(statement: Node<'_>, source: &[u8]) -> Option<String> {
    let exported = statement
        .child_by_field_name("declaration")
        .or_else(|| statement.child_by_field_name("value"))?;
    match exported.kind() {
        "identifier" => node_text(exported, source),
        _ => exported
            .child_by_field_name("name")
            .filter(|name| matches!(name.kind(), "identifier" | "type_identifier"))
            .and_then(|name| node_text(name, source)),
    }
}

/// `(name, local)` for each `import_specifier` or `export_specifier` under
/// `clause`: `a as b` is `("a", "b")` and `a` is `("a", "a")`. A specifier whose
/// name is a string literal is skipped.
fn specifier_names(clause: Node<'_>, source: &[u8]) -> Vec<(String, String)> {
    let mut cursor = clause.walk();
    clause
        .named_children(&mut cursor)
        .filter(|child| matches!(child.kind(), "import_specifier" | "export_specifier"))
        .filter_map(|specifier| {
            let name = specifier
                .child_by_field_name("name")
                .filter(|name| name.kind() != "string")
                .and_then(|name| node_text(name, source))?;
            let local = specifier
                .child_by_field_name("alias")
                .filter(|alias| alias.kind() != "string")
                .and_then(|alias| node_text(alias, source))
                .unwrap_or_else(|| name.clone());
            Some((name, local))
        })
        .collect()
}

/// Record a [`NamedImport`] of `scan` when the statement has a string module.
fn scan_named(
    scan: &mut TypescriptScan,
    path: &str,
    (local, name): (Option<String>, String),
    spec: Option<String>,
    kind: NamedKind,
) {
    if let Some(spec) = spec {
        scan.named.push(NamedImport {
            file: path.to_string(),
            local,
            name,
            spec,
            kind,
            resolved: None,
        });
    }
}

/// Bindings, `require` calls and the default export of a TypeScript, TSX or
/// JavaScript file.
///
/// `import foo from "./foo"` binds `foo` ([`BindingKind::TsDefault`]),
/// `import * as ns from "./x"` binds `ns` ([`BindingKind::TsNamespace`]),
/// `import "./x"` is a [`NamedKind::SideEffect`] edge, and
/// `const x = require("./x")` or `import x = require("./x")` binds `x`
/// ([`BindingKind::TsRequire`]). A named import binds no module (it is a
/// [`NamedImport`], as are `export { a } from` and `export * from`), and neither
/// does a destructuring `require`. A dynamic `import("./x")` whose argument is a
/// string literal is read like this: `const m = await import("./x")` binds `m`
/// ([`BindingKind::TsNamespace`]), `const { f, g: h } = await import("./x")` is
/// a named import of `f` and `g`, and any other use (a bare call, `.then`, an
/// unnamed `await`, a destructuring with no plain entry) is a
/// [`NamedKind::SideEffect`] edge. A computed or template specifier is not
/// read. The default export is recorded for the
/// `export default` statement at any depth; a file with two keeps the first.
fn typescript_import_scan(path: &str, root: Node<'_>, source: &[u8]) -> TypescriptScan {
    let mut scan = TypescriptScan {
        bindings: Vec::new(),
        named: Vec::new(),
        default_export: None,
        requires: Vec::new(),
        dynamic_imports: Vec::new(),
    };
    // The `import()` calls a declaration above already bound to a name.
    let mut bound_calls: HashSet<usize> = HashSet::new();
    let bind = |scan: &mut TypescriptScan, local: Option<String>, spec: Option<String>, kind| {
        if let (Some(local), Some(spec)) = (local, spec) {
            scan.bindings.push(ImportBinding {
                file: path.to_string(),
                local,
                spec,
                kind,
                resolved: None,
            });
        }
    };
    visit_nodes(root, &mut |node| match node.kind() {
        "import_statement" => {
            let spec = node.child_by_field_name("source").and_then(|s| string_value(s, source));
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let mut inner = child.walk();
                match child.kind() {
                    "import_clause" => {
                        for part in child.named_children(&mut inner) {
                            match part.kind() {
                                "identifier" => bind(
                                    &mut scan,
                                    node_text(part, source),
                                    spec.clone(),
                                    BindingKind::TsDefault,
                                ),
                                "namespace_import" => {
                                    let name = part
                                        .named_children(&mut part.walk())
                                        .find(|name| name.kind() == "identifier");
                                    bind(
                                        &mut scan,
                                        name.and_then(|name| node_text(name, source)),
                                        spec.clone(),
                                        BindingKind::TsNamespace,
                                    );
                                }
                                "named_imports" => {
                                    for (name, local) in specifier_names(part, source) {
                                        scan_named(
                                            &mut scan,
                                            path,
                                            (Some(local), name),
                                            spec.clone(),
                                            NamedKind::Import,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "import_require_clause" => {
                        let name = child.named_child(0).filter(|name| name.kind() == "identifier");
                        let required = child
                            .child_by_field_name("source")
                            .and_then(|s| string_value(s, source));
                        bind(
                            &mut scan,
                            name.and_then(|name| node_text(name, source)),
                            required,
                            BindingKind::TsRequire,
                        );
                    }
                    _ => {}
                }
            }
            // `import "./x";` has a source and no clause at all.
            let mut cursor = node.walk();
            let clause = node
                .named_children(&mut cursor)
                .any(|child| matches!(child.kind(), "import_clause" | "import_require_clause"));
            if !clause {
                scan_named(&mut scan, path, (None, String::new()), spec, NamedKind::SideEffect);
            }
        }
        "variable_declarator" => {
            let name = node.child_by_field_name("name").filter(|name| name.kind() == "identifier");
            let required =
                node.child_by_field_name("value").and_then(|v| require_specifier(v, source));
            if let (Some(name), Some(required)) = (name, required) {
                bind(&mut scan, node_text(name, source), Some(required), BindingKind::TsRequire);
            }
            // `const m = await import("./x")` and `const { f } = await import("./x")`.
            let awaited = node
                .child_by_field_name("value")
                .filter(|value| value.kind() == "await_expression")
                .and_then(|value| value.named_child(0));
            let imported =
                awaited.and_then(|call| Some((call, dynamic_import_specifier(call, source)?)));
            if let (Some((call, spec)), Some(target)) = (imported, node.child_by_field_name("name"))
            {
                match target.kind() {
                    "identifier" => {
                        bind(
                            &mut scan,
                            node_text(target, source),
                            Some(spec),
                            BindingKind::TsNamespace,
                        );
                        bound_calls.insert(call.id());
                    }
                    "object_pattern" => {
                        let names = pattern_names(target, source);
                        if !names.is_empty() {
                            bound_calls.insert(call.id());
                        }
                        for (name, local) in names {
                            scan_named(
                                &mut scan,
                                path,
                                (Some(local), name),
                                Some(spec.clone()),
                                NamedKind::Import,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        "call_expression" => {
            if let Some(required) = require_specifier(node, source) {
                scan.requires.push(required);
            }
            if let Some(spec) = dynamic_import_specifier(node, source) {
                scan.dynamic_imports.push(spec.clone());
                if !bound_calls.contains(&node.id()) {
                    scan_named(
                        &mut scan,
                        path,
                        (None, String::new()),
                        Some(spec),
                        NamedKind::SideEffect,
                    );
                }
            }
        }
        "export_statement" => {
            let is_default = (0..node.child_count())
                .filter_map(|index| node.child(index))
                .any(|child| child.kind() == "default");
            if is_default && scan.default_export.is_none() {
                scan.default_export = Some(DefaultExport {
                    file: path.to_string(),
                    name: default_export_name(node, source),
                });
            }
            let spec = node.child_by_field_name("source").and_then(|s| string_value(s, source));
            if spec.is_some() {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
                if let Some(clause) = children.iter().find(|child| child.kind() == "export_clause")
                {
                    for (name, local) in specifier_names(*clause, source) {
                        scan_named(
                            &mut scan,
                            path,
                            (Some(local), name),
                            spec.clone(),
                            NamedKind::ReExport,
                        );
                    }
                } else if children.iter().any(|child| child.kind() == "*")
                    && !children.iter().any(|child| child.kind() == "namespace_export")
                {
                    scan_named(&mut scan, path, (None, "*".to_string()), spec, NamedKind::Star);
                }
            }
        }
        _ => {}
    });
    scan
}

/// The package name a Go import spec binds: its alias, else the last segment
/// of the import path, skipping a `/v2`-style major version segment and a
/// `.v2`-style suffix. A blank (`_`) or dot import binds none. A package whose
/// declared name differs from its path (such as `go-sqlite3`) is not bound,
/// so its calls stay [`CallForm::Method`].
fn go_package_bindings(node: Node<'_>, source: &[u8], names: &mut BTreeSet<String>) {
    if let Some((Some(name), _)) = go_import_spec(node, source) {
        names.insert(name);
    }
}

/// An `import_spec` as the name it binds (see [`go_package_bindings`]) and its
/// import path without the quotes.
fn go_import_spec(node: Node<'_>, source: &[u8]) -> Option<(Option<String>, String)> {
    if node.kind() != "import_spec" {
        return None;
    }
    let path = field_text(node, source, "path")?;
    let path = path.trim_matches(|ch| ch == '"' || ch == '`').to_string();
    if let Some(alias) = node.child_by_field_name("name") {
        let name = (alias.kind() == "package_identifier").then(|| node_text(alias, source));
        return Some((name.flatten(), path));
    }
    let major_version = |segment: &str| {
        segment
            .strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit()))
    };
    let segment = path.rsplit('/').find(|segment| !major_version(segment)).map(|segment| {
        match segment.rsplit_once('.') {
            Some((stem, suffix)) if major_version(suffix) => stem,
            _ => segment,
        }
    });
    let identifier = segment.filter(|segment| {
        !segment.is_empty()
            && !segment.starts_with(|ch: char| ch.is_ascii_digit())
            && segment.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
    });
    let name = identifier.map(str::to_string);
    Some((name, path))
}

/// The library crate a `Cargo.toml` declares, or none for a virtual manifest, a
/// manifest that is not valid TOML, or a package with no library target path.
fn rust_crate(manifest: &str, text: &str) -> Option<RustCrate> {
    let value = toml::from_str::<toml::Value>(text).ok()?;
    let library = value.get("lib");
    fn field<'a>(table: Option<&'a toml::Value>, key: &str) -> Option<&'a str> {
        table.and_then(|table| table.get(key)).and_then(|value| value.as_str())
    }
    let name = field(library, "name").or_else(|| field(value.get("package"), "name"))?;
    let root = in_directory(directory_of(manifest), field(library, "path").unwrap_or("src/lib.rs"));
    Some(RustCrate { name: name.replace('-', "_"), root })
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

fn directory_of(file: &str) -> &str {
    file.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn in_directory(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_string()
    } else {
        format!("{directory}/{name}")
    }
}

/// `parts` joined with `/`, `.` segments dropped and `..` removing the segment
/// before it. [`None`] when a `..` leaves the root.
fn normalized_path<'a>(parts: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    for part in parts {
        match part {
            "" | "." => {}
            ".." => {
                kept.pop()?;
            }
            other => kept.push(other),
        }
    }
    Some(kept.join("/"))
}

/// The indexed file a TypeScript or JavaScript relative specifier names from
/// `importer`: the path itself, or with `.ts`, `.tsx`, `.js` or `.jsx` added,
/// or an `index` file of that name, in that order. A `./foo.js` specifier also
/// tries `foo.ts`, which is how TypeScript sources are imported. A specifier
/// that is not relative (a package or a path alias) is not resolved.
fn resolve_typescript(files: &HashSet<&str>, importer: &str, spec: &str) -> Option<String> {
    let relative = spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../");
    if !relative {
        return None;
    }
    let joined = normalized_path(directory_of(importer).split('/').chain(spec.split('/')))?;
    const EXTENSIONS: [&str; 4] = ["ts", "tsx", "js", "jsx"];
    let mut candidates = Vec::new();
    if let Some((stem, extension)) = joined.rsplit_once('.') {
        if EXTENSIONS.contains(&extension) {
            candidates.push(joined.clone());
            candidates.extend(EXTENSIONS.iter().map(|other| format!("{stem}.{other}")));
        }
    }
    candidates.extend(EXTENSIONS.iter().map(|extension| format!("{joined}.{extension}")));
    candidates.extend(
        EXTENSIONS.iter().map(|extension| in_directory(&joined, &format!("index.{extension}"))),
    );
    candidates.into_iter().find(|candidate| files.contains(candidate.as_str()))
}

/// The indexed file a Python module path names, or [`None`].
///
/// `spec` is dotted; leading dots make it relative to `importer`'s directory
/// (one dot) or a parent of it. An absolute path `pkg.mod` is looked up as
/// `pkg/mod.py` or `pkg/mod/__init__.py` from the root of the index first, and
/// otherwise below any directory, which covers a `src/` layout. More than one
/// match is ambiguous and gives [`None`]. For `from pkg import mod`
/// (`from_import`), a function, class or variable named `mod` defined in the
/// package's `__init__.py` wins over a submodule, as it does at run time, and
/// gives [`None`]. Names bound in `__init__.py` by an import or an assignment
/// are not seen, so a re-exported `mod` is still read as the submodule.
fn resolve_python(
    files: &HashSet<&str>,
    defs: &HashSet<(&str, &str)>,
    importer: &str,
    spec: &str,
    from_import: bool,
) -> Option<String> {
    let dots = spec.chars().take_while(|ch| *ch == '.').count();
    let segments: Vec<&str> = spec[dots..].split('.').filter(|part| !part.is_empty()).collect();
    let module = segments.join("/");
    let (module_file, package_file) = (format!("{module}.py"), format!("{module}/__init__.py"));
    if segments.is_empty() {
        // `from . import f` names the importer's own package.
        if dots == 0 || from_import {
            return None;
        }
        let mut base = directory_of(importer);
        for _ in 1..dots {
            if base.is_empty() {
                return None;
            }
            base = directory_of(base);
        }
        return files
            .get(in_directory(base, "__init__.py").as_str())
            .map(|file| (*file).to_string());
    }
    let mut found: Vec<&str> = Vec::new();
    if dots == 0 {
        found.extend(
            [&module_file, &package_file]
                .into_iter()
                .filter(|name| files.contains(name.as_str()))
                .map(String::as_str),
        );
        if found.is_empty() {
            let below = |name: &String| format!("/{name}");
            let (module_below, package_below) = (below(&module_file), below(&package_file));
            found.extend(files.iter().copied().filter(|file| {
                file.ends_with(module_below.as_str()) || file.ends_with(package_below.as_str())
            }));
        }
    } else {
        let mut base = directory_of(importer);
        for _ in 1..dots {
            if base.is_empty() {
                return None;
            }
            base = directory_of(base);
        }
        found.extend(
            [in_directory(base, &module_file), in_directory(base, &package_file)]
                .iter()
                .filter_map(|name| files.get(name.as_str()).copied()),
        );
    }
    let [file] = found.as_slice() else {
        return None;
    };
    let file: &str = file;
    if from_import {
        let package = file.strip_suffix("/__init__.py").unwrap_or(file);
        let init = in_directory(directory_of(package), "__init__.py");
        let member = segments.last().copied().unwrap_or("");
        if defs.contains(&(init.as_str(), member)) {
            return None;
        }
    }
    Some(file.to_string())
}

/// Resolve each import binding to an indexed file, then demote the calls that
/// a binding only might have made a path call.
///
/// A call recorded as [`CallForm::Path`] through a [`BindingKind::PythonFrom`],
/// [`BindingKind::TsDefault`] or [`BindingKind::TsRequire`] name is kept as a
/// path call only when that name resolves to an indexed file. Otherwise it
/// becomes a [`CallForm::Method`] again: `from pkg import Config` followed by
/// `Config.load()` calls a method of a class, not a module function. A call
/// through a name that is also bound by a Python `import` or a TypeScript
/// `import * as` stays a path call, as it always did.
fn link_bindings(index: &mut CodeIndex, files: &[String]) {
    index.files = files.to_vec();
    go_resolve::resolve_go_imports(index);
    if index.bindings.is_empty() && index.named_imports.is_empty() && index.rust_uses.is_empty() {
        return;
    }
    let (resolved, demoted, named) = {
        let file_set: HashSet<&str> = files.iter().map(String::as_str).collect();
        let defs: HashSet<(&str, &str)> = index
            .symbols
            .iter()
            .filter(|symbol| symbol.kind != "call")
            .map(|symbol| (symbol.path.as_str(), symbol.name.as_str()))
            .collect();
        let resolved: Vec<Option<String>> = index
            .bindings
            .iter()
            .map(|binding| match binding.kind {
                BindingKind::PythonModule | BindingKind::PythonFrom => resolve_python(
                    &file_set,
                    &defs,
                    &binding.file,
                    &binding.spec,
                    binding.kind == BindingKind::PythonFrom,
                ),
                BindingKind::TsNamespace | BindingKind::TsDefault | BindingKind::TsRequire => {
                    resolve_typescript(&file_set, &binding.file, &binding.spec)
                }
            })
            .collect();
        let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
        for (position, binding) in index.bindings.iter().enumerate() {
            by_file.entry(binding.file.as_str()).or_default().push(position);
        }
        let demoted: Vec<usize> = index
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| {
                let Some(CallForm::Path { qualifier: Some(qualifier) }) = &symbol.call_form else {
                    return false;
                };
                let root = qualifier.split('.').next().unwrap_or("");
                let Some(positions) = by_file.get(symbol.path.as_str()) else {
                    return false;
                };
                let related: Vec<usize> = positions
                    .iter()
                    .copied()
                    .filter(|position| {
                        index.bindings[*position].local.split('.').next() == Some(root)
                    })
                    .collect();
                !related.is_empty()
                    && related
                        .iter()
                        .all(|position| index.bindings[*position].kind.needs_resolution())
                    && !related.iter().any(|position| {
                        index.bindings[*position].local == *qualifier
                            && resolved[*position].is_some()
                    })
            })
            .map(|(position, _)| position)
            .collect();
        let named: Vec<Option<String>> = index
            .named_imports
            .iter()
            .map(|import| {
                if import.file.ends_with(".py") {
                    resolve_python(&file_set, &defs, &import.file, &import.spec, false)
                } else {
                    resolve_typescript(&file_set, &import.file, &import.spec)
                }
            })
            .collect();
        (resolved, demoted, named)
    };
    for (binding, resolved) in index.bindings.iter_mut().zip(resolved) {
        binding.resolved = resolved;
    }
    for (import, resolved) in index.named_imports.iter_mut().zip(named) {
        import.resolved = resolved;
    }
    for position in demoted {
        index.symbols[position].call_form = Some(CallForm::Method);
    }
    let rust_imports = rust_named_imports(index);
    index.named_imports.extend(rust_imports);
}

/// Each Rust `use` leaf as a [`NamedImport`] whose `resolved` is the file of
/// the module its path names, so the re-export follower reads Rust like the
/// other languages. A `pub use` (any `pub` form, outside an inline module) is
/// [`NamedKind::ImportExport`] or, for a glob, [`NamedKind::Star`]; the rest are
/// [`NamedKind::Import`], and a private glob has name `*` and no local.
fn rust_named_imports(index: &CodeIndex) -> Vec<NamedImport> {
    let paths = rust_path::RustPaths::new(index);
    index
        .rust_uses
        .iter()
        .map(|item| {
            let segments: Vec<&str> = item.path.iter().map(String::as_str).collect();
            let (module, name) = if item.glob {
                (segments.as_slice(), "*")
            } else {
                match segments.split_last() {
                    Some((last, parents)) => (parents, *last),
                    None => (&segments[..], ""),
                }
            };
            let exported = item.public && !item.nested;
            let kind = match (item.glob, exported) {
                (true, true) => NamedKind::Star,
                (false, true) => NamedKind::ImportExport,
                _ => NamedKind::Import,
            };
            NamedImport {
                file: item.file.clone(),
                local: item.local.clone(),
                name: name.to_string(),
                spec: module.join("::"),
                kind,
                resolved: paths
                    .path_file(item.file.as_str(), item.nested, module)
                    .map(str::to_string),
            }
        })
        .collect()
}

/// How a call reaches the file a [`Link`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkKind {
    /// `mod.f()` or `ns.f()` through a module binding, or `module::f()` in Rust.
    Path,
    /// A bare call of a TypeScript or JavaScript default import's local name.
    Default,
    /// A bare call of a name a Python `from mod import f` or a TypeScript
    /// `import { f } from "./mod"` took from a module.
    Named,
}

/// Where a call resolves to through an import binding.
struct Link<'a> {
    /// The indexed file the call reaches: the file that defines the name, after
    /// following re-exports.
    file: &'a str,
    /// The name the call has in that file. [`None`] for a default import whose
    /// export is anonymous.
    name: Option<&'a str>,
    kind: LinkKind,
    /// The file the import named, when the definition is in another file that
    /// it re-exports (an `__init__.py` or an `index.ts`).
    via: Option<&'a str>,
}

impl Link<'_> {
    /// `, re-exported by pkg/__init__.py` when the definition is in a file the
    /// import reached through another one, else nothing.
    fn through(&self) -> String {
        self.via.map_or_else(String::new, |via| format!(", re-exported by {via}"))
    }
}

/// A definition found by following re-exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin<'a> {
    file: &'a str,
    name: Option<&'a str>,
}

/// How many re-exports are followed from the file an import names to the file
/// that defines the name. A longer chain is not resolved.
const MAX_REEXPORT_HOPS: usize = 4;

/// Import bindings, default exports and definitions of an index, looked up by
/// file, for the queries that follow a call to the file that defines it.
struct Linker<'a> {
    bindings: HashMap<&'a str, Vec<&'a ImportBinding>>,
    /// The names each file takes from a module by name (kind
    /// [`NamedKind::Import`]).
    named: HashMap<&'a str, Vec<&'a NamedImport>>,
    /// The names each file forwards: what [`NamedKind::exports`] allows.
    exports: HashMap<&'a str, Vec<&'a NamedImport>>,
    /// The glob imports of each file (name `*`, no local): Python
    /// `from m import *` and Rust `use m::*;`, `pub` or not.
    globs: HashMap<&'a str, Vec<&'a NamedImport>>,
    /// Python `__all__` lists by file.
    all: HashMap<&'a str, &'a PythonAll>,
    defaults: HashMap<&'a str, Option<&'a str>>,
    defs: HashSet<(&'a str, &'a str)>,
    /// Go imports that map to indexed package files, by importing file.
    go: HashMap<&'a str, Vec<&'a GoImport>>,
    rust: rust_path::RustPaths<'a>,
}

impl<'a> Linker<'a> {
    fn new(index: &'a CodeIndex) -> Self {
        let mut bindings: HashMap<&str, Vec<&ImportBinding>> = HashMap::new();
        for binding in index.bindings.iter().filter(|binding| binding.resolved.is_some()) {
            bindings.entry(binding.file.as_str()).or_default().push(binding);
        }
        let mut named: HashMap<&str, Vec<&NamedImport>> = HashMap::new();
        let mut exports: HashMap<&str, Vec<&NamedImport>> = HashMap::new();
        let mut globs: HashMap<&str, Vec<&NamedImport>> = HashMap::new();
        for import in &index.named_imports {
            if matches!(import.kind, NamedKind::Import | NamedKind::ImportExport)
                && import.local.is_some()
            {
                named.entry(import.file.as_str()).or_default().push(import);
            }
            if import.local.is_none() && import.name == "*" {
                globs.entry(import.file.as_str()).or_default().push(import);
            }
            if import.kind.exports(&import.file) {
                exports.entry(import.file.as_str()).or_default().push(import);
            }
        }
        let mut go: HashMap<&str, Vec<&GoImport>> = HashMap::new();
        for import in index.go_imports.iter().filter(|import| !import.files.is_empty()) {
            go.entry(import.file.as_str()).or_default().push(import);
        }
        Self {
            bindings,
            named,
            exports,
            globs,
            all: index.python_all.iter().map(|all| (all.file.as_str(), all)).collect(),
            defaults: index
                .default_exports
                .iter()
                .map(|export| (export.file.as_str(), export.name.as_deref()))
                .collect(),
            defs: index
                .symbols
                .iter()
                .filter(|symbol| symbol.kind != "call")
                .map(|symbol| (symbol.path.as_str(), symbol.name.as_str()))
                .collect(),
            go,
            rust: rust_path::RustPaths::new(index),
        }
    }

    /// The file a call reaches through a resolved binding: `mod.f()` or
    /// `ns.f()` where `mod` or `ns` is bound to an indexed file, `foo()` where
    /// `foo` is a default import, `f()` where `f` is taken from an indexed
    /// module by name, or `module::f()` in Rust where `module` names one indexed
    /// file that defines `f`. A name the module forwards from another file
    /// (see [`Self::origin`]) reaches the file that defines it. [`None`] for
    /// every other call.
    fn link(&self, call: &'a Symbol) -> Option<Link<'a>> {
        let name = call.name.as_str();
        match call.call_form.as_ref()? {
            CallForm::Path { qualifier: Some(qualifier) } if call.path.ends_with(".rs") => {
                let module = self.rust.module_file(call, qualifier)?;
                // The module may define the name or forward it with `pub use`.
                let origin = self.origin(module, name)?;
                Some(Link {
                    file: origin.file,
                    name: origin.name,
                    kind: LinkKind::Path,
                    via: (origin.file != module).then_some(module),
                })
            }
            CallForm::Path { qualifier: Some(qualifier) } if call.path.ends_with(".go") => {
                // `pkg.F()` reaches the one file of the imported package that
                // defines `F`; none or several leave the call unresolved.
                let import = self
                    .go
                    .get(call.path.as_str())?
                    .iter()
                    .find(|import| import.local.as_deref() == Some(qualifier.as_str()))?;
                let mut definers =
                    import.files.iter().filter(|file| self.defs.contains(&(file.as_str(), name)));
                let file = definers.next().filter(|_| definers.next().is_none())?;
                Some(Link { file, name: Some(name), kind: LinkKind::Path, via: None })
            }
            CallForm::Path { qualifier: Some(qualifier) } => {
                let bindings = self.bindings.get(call.path.as_str())?;
                let binding = bindings.iter().find(|binding| binding.local == *qualifier)?;
                let module = binding.resolved.as_deref()?;
                Some(match self.origin(module, name) {
                    Some(origin) if origin.file != module => Link {
                        file: origin.file,
                        name: origin.name,
                        kind: LinkKind::Path,
                        via: Some(module),
                    },
                    _ => Link { file: module, name: Some(name), kind: LinkKind::Path, via: None },
                })
            }
            CallForm::Bare => {
                let default = self.bindings.get(call.path.as_str()).and_then(|bindings| {
                    bindings.iter().find(|binding| {
                        binding.kind == BindingKind::TsDefault && binding.local == call.name
                    })
                });
                if let Some(binding) = default {
                    let module = binding.resolved.as_deref()?;
                    return Some(match self.origin(module, "default") {
                        Some(origin) => Link {
                            file: origin.file,
                            name: origin.name,
                            kind: LinkKind::Default,
                            via: (origin.file != module).then_some(module),
                        },
                        None => Link {
                            file: module,
                            name: self.defaults.get(module).copied().flatten(),
                            kind: LinkKind::Default,
                            via: None,
                        },
                    });
                }
                self.named_link(call)
            }
            _ => None,
        }
    }

    /// A bare call of a name the file takes from a module by name. A name the
    /// file defines itself is not followed, and neither is one that two imports
    /// of the file take from different places.
    fn named_link(&self, call: &'a Symbol) -> Option<Link<'a>> {
        if self.defines(&call.path, &call.name) {
            return None;
        }
        let mut found: Option<(&'a str, Origin<'a>)> = None;
        for import in self.named.get(call.path.as_str()).into_iter().flatten() {
            if import.local.as_deref() != Some(call.name.as_str()) {
                continue;
            }
            let module = import.resolved.as_deref()?;
            let origin = self.origin(module, import.name.as_str())?;
            match found {
                Some((_, previous)) if previous != origin => return None,
                _ => found = Some((module, origin)),
            }
        }
        if found.is_none() {
            // Only a name no named import takes can come from a glob; two
            // globs that reach different definitions leave it unresolved.
            for glob in self.globs.get(call.path.as_str()).into_iter().flatten() {
                let Some(module) = glob.resolved.as_deref() else {
                    continue;
                };
                if self.star_exports(module, call.name.as_str()) != Some(true) {
                    continue;
                }
                let Some(origin) = self.origin(module, call.name.as_str()) else {
                    continue;
                };
                match found {
                    Some((_, previous)) if previous != origin => return None,
                    _ => found = Some((module, origin)),
                }
            }
        }
        let (module, origin) = found?;
        Some(Link {
            file: origin.file,
            name: origin.name,
            kind: LinkKind::Named,
            via: (origin.file != module).then_some(module),
        })
    }

    /// The file that defines `name` as `file` exports it, following at most
    /// [`MAX_REEXPORT_HOPS`] re-exports.
    ///
    /// A definition in `file` itself wins. Otherwise a named re-export of
    /// `name` in `file` is followed (`from .mod import f [as g]` in a Python
    /// file; `export { f [as g] } from "./mod"` in TypeScript or JavaScript),
    /// and when there is none, each star re-export (`from .mod import *`;
    /// `export * from "./mod"`) is tried. The answer is [`None`] when nothing
    /// defines the name, when two star re-exports define it in different
    /// places, when the chain loops, or when it is longer than the limit.
    /// `default` asks for the default export of a TypeScript or JavaScript
    /// file, which a star does not forward.
    fn origin(&self, file: &'a str, name: &'a str) -> Option<Origin<'a>> {
        self.origin_at(file, name, &mut Vec::new())
    }

    fn origin_at(
        &self,
        file: &'a str,
        name: &'a str,
        trail: &mut Vec<(&'a str, &'a str)>,
    ) -> Option<Origin<'a>> {
        if trail.len() > MAX_REEXPORT_HOPS || trail.contains(&(file, name)) {
            return None;
        }
        if name == "default" {
            if let Some(default) = self.defaults.get(file) {
                return Some(Origin { file, name: *default });
            }
        } else if self.defs.contains(&(file, name)) {
            return Some(Origin { file, name: Some(name) });
        }
        trail.push((file, name));
        let found = self.forwarded(file, name, trail);
        trail.pop();
        found
    }

    /// [`Self::origin`] through the re-exports of `file`.
    fn forwarded(
        &self,
        file: &'a str,
        name: &'a str,
        trail: &mut Vec<(&'a str, &'a str)>,
    ) -> Option<Origin<'a>> {
        let exports = self.exports.get(file)?;
        let named: Vec<&'a NamedImport> = exports
            .iter()
            .copied()
            .filter(|export| {
                export.kind != NamedKind::Star && export.local.as_deref() == Some(name)
            })
            .collect();
        let starred = named.is_empty() && name != "default";
        let mut found: Vec<Origin<'a>> = Vec::new();
        if starred {
            for export in exports.iter().filter(|export| export.kind == NamedKind::Star) {
                if let Some(target) = export.resolved.as_deref() {
                    if self.star_exports(target, name) == Some(true) {
                        found.extend(self.origin_at(target, name, trail));
                    }
                }
            }
        } else {
            for export in named {
                // A name the file takes from a module that is not indexed is
                // defined somewhere unknown: stop rather than guess.
                let target = export.resolved.as_deref()?;
                found.push(self.origin_at(target, export.name.as_str(), trail)?);
            }
        }
        let mut distinct: Vec<Origin<'a>> = Vec::new();
        for origin in found {
            if !distinct.contains(&origin) {
                distinct.push(origin);
            }
        }
        match distinct.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }

    fn defines(&self, file: &str, name: &str) -> bool {
        self.defs.contains(&(file, name))
    }

    /// Whether `from target import *` (Python) or `pub use target::*` gives
    /// `name`: `Some(false)` when it does not, [`None`] when it cannot be told.
    /// A Python module with an `__all__` exports exactly the names listed, and
    /// is [`None`] for a name it does not list when the list is not complete;
    /// without `__all__` every name that does not start with an underscore is
    /// exported. Other languages forward every name.
    fn star_exports(&self, target: &str, name: &str) -> Option<bool> {
        if !target.ends_with(".py") {
            return Some(true);
        }
        match self.all.get(target) {
            Some(all) if all.names.iter().any(|listed| listed == name) => Some(true),
            Some(all) => all.complete.then_some(false),
            None => Some(!name.starts_with('_')),
        }
    }

    /// Every file `name` can come from when imported from `file`, `file`
    /// included: the explicit re-exports of that name, and the globs that
    /// define or forward it. When no file defines it (a constant, a type alias
    /// or a macro is not recorded as a definition) every glob target is kept,
    /// because the name could be in any of them. Returns whether a definition
    /// was found.
    fn trace(
        &self,
        file: &'a str,
        name: &'a str,
        trail: &mut Vec<(&'a str, &'a str)>,
        out: &mut BTreeSet<&'a str>,
    ) -> bool {
        out.insert(file);
        let defined = if name == "default" {
            self.defaults.contains_key(file)
        } else {
            self.defs.contains(&(file, name))
        };
        if defined {
            return true;
        }
        if trail.len() > MAX_REEXPORT_HOPS || trail.contains(&(file, name)) {
            return false;
        }
        let Some(exports) = self.exports.get(file) else {
            return false;
        };
        trail.push((file, name));
        let named: Vec<&'a NamedImport> = exports
            .iter()
            .copied()
            .filter(|export| {
                export.kind != NamedKind::Star && export.local.as_deref() == Some(name)
            })
            .collect();
        let mut found = false;
        if !named.is_empty() {
            for export in named {
                if let Some(target) = export.resolved.as_deref() {
                    found |= self.trace(target, export.name.as_str(), trail, out);
                }
            }
        } else if name != "default" {
            let mut unplaced = BTreeSet::new();
            for export in exports.iter().filter(|export| export.kind == NamedKind::Star) {
                let Some(target) = export.resolved.as_deref() else {
                    continue;
                };
                if self.star_exports(target, name) == Some(false) {
                    continue;
                }
                let mut reached = BTreeSet::new();
                if self.trace(target, name, trail, &mut reached) {
                    out.extend(reached);
                    found = true;
                } else {
                    unplaced.extend(reached);
                }
            }
            if !found {
                out.extend(unplaced);
            }
        }
        trail.pop();
        found
    }

    /// Every file `file` forwards names from, through at most
    /// [`MAX_REEXPORT_HOPS`] re-exports: what an import of the whole module
    /// (a binding, or a glob) may depend on. A Python `from .m import f` forwards
    /// only in `__init__.py`.
    fn closure(&self, file: &'a str) -> BTreeSet<&'a str> {
        let mut reached = BTreeSet::from([file]);
        let mut frontier = vec![file];
        for _ in 0..=MAX_REEXPORT_HOPS {
            let mut next = Vec::new();
            for current in frontier {
                for export in self.exports.get(current).into_iter().flatten() {
                    let forwards = export.kind != NamedKind::Import
                        || current.rsplit('/').next() == Some("__init__.py");
                    if let Some(target) = export.resolved.as_deref().filter(|_| forwards) {
                        if reached.insert(target) {
                            next.push(target);
                        }
                    }
                }
            }
            frontier = next;
        }
        reached
    }
}

/// Files that import `file`.
///
/// This reads resolved imports. A module import (Python
/// `import pkg.mod`, a TypeScript or JavaScript default, namespace or `require`
/// binding, a glob) reaches the module and every file it forwards names from,
/// through at most [`MAX_REEXPORT_HOPS`] re-exports: when `pkg/__init__.py` has
/// `from .mod import f`, or an `index.ts` has `export * from "./mod"`, a file
/// that imports the package or directory is an importer of `mod`. A named import
/// (`from pkg import f`, `import { f } from "./dir"`, `use crate::m::f;`)
/// reaches the module and only the files that supply that name. A Python
/// `from .m import f` forwards only in `__init__.py` for the whole-module case.
///
/// An import whose module resolves to no indexed file (an external package, a
/// Rust path outside the workspace, a Go package no `go.mod` module covers)
/// reaches nothing. The one textual fallback guesses by the file's stem or
/// path, and applies only to an import line the index did not read as a module
/// edge: a file the syntax parser could not read, and Go imports in a
/// repository with no `go.mod`. A side-effect `import "./x";` is read as an edge
/// to the module, which reaches what the module forwards. A stem such as `lib` or
/// `util` over-selects there.
#[must_use]
pub fn impact(index: &CodeIndex, file: &str) -> Vec<String> {
    let stem = Path::new(file).file_stem().and_then(|stem| stem.to_str()).unwrap_or(file);
    let wanted = file.trim_start_matches("./");
    let linker = Linker::new(index);
    let mut hits = Vec::new();
    // A Rust file whose `use` declarations were read from the syntax tree is
    // judged by their resolved leaves below, not by the text of its import
    // lines.
    let read_rust: HashSet<&str> = index.rust_uses.iter().map(|item| item.file.as_str()).collect();
    let mut add = |from: &str| {
        if from != file && from != wanted && !hits.iter().any(|hit| hit == from) {
            hits.push(from.to_string());
        }
    };
    // A Go file whose imports were read is judged by them below. A Python or
    // TypeScript import line whose module the syntax tree gave as a binding or a
    // named import is judged by the resolved edge below; if the module resolved
    // to no indexed file it is external and reaches nothing.
    let read_go: HashSet<&str> = index.go_imports.iter().map(|item| item.file.as_str()).collect();
    let read_specs: HashSet<(&str, &str)> = index
        .bindings
        .iter()
        .map(|binding| (binding.file.as_str(), binding.spec.as_str()))
        .chain(
            index.named_imports.iter().map(|import| (import.file.as_str(), import.spec.as_str())),
        )
        .collect();
    // Fallback, text only: an import line the index did not read as an edge to
    // a module (a file the parser could not read as a syntax tree) is matched by
    // the file's stem or path. A
    // target that merely contains the stem matches, so a stem such as `lib` or
    // `util` over-selects. It is the only place `impact` guesses.
    for edge in index
        .imports
        .iter()
        .filter(|edge| {
            !read_rust.contains(edge.from.as_str()) && !read_go.contains(edge.from.as_str())
        })
        .filter(|edge| !edge_is_read(&read_specs, edge))
    {
        if edge.target.contains(stem) || edge.target.contains(file) {
            add(edge.from.as_str());
        }
    }
    // Without a `go.mod` a Go import path cannot be mapped, so the same text
    // fallback applies; with one, an import that maps to no indexed package is
    // external.
    for import in &index.go_imports {
        let reaches = if index.go_modules.is_empty() && index.go_works.is_empty() {
            import.path.contains(stem) || import.path.contains(file)
        } else {
            import.files.iter().any(|candidate| candidate == wanted)
        };
        if reaches {
            add(import.file.as_str());
        }
    }
    // A module import depends on everything the module forwards. A named
    // import depends on the module and on the chain that supplies that name.
    for binding in &index.bindings {
        if let Some(module) = binding.resolved.as_deref() {
            if linker.closure(module).contains(wanted) {
                add(binding.file.as_str());
            }
        }
    }
    // A Rust `use` whose whole path is a module (`use crate::util;`,
    // `use other_crate::shapes;`) imports that module like a binding does.
    for item in index.rust_uses.iter().filter(|item| !item.glob) {
        let path: Vec<&str> = item.path.iter().map(String::as_str).collect();
        let module = linker.rust.path_file(item.file.as_str(), item.nested, &path);
        if module.is_some_and(|module| linker.closure(module).contains(wanted)) {
            add(item.file.as_str());
        }
    }
    for import in &index.named_imports {
        let Some(module) = import.resolved.as_deref() else {
            continue;
        };
        let reached = if import.name == "*"
            || matches!(import.kind, NamedKind::Star | NamedKind::SideEffect)
        {
            linker.closure(module)
        } else {
            let mut reached = BTreeSet::new();
            linker.trace(module, import.name.as_str(), &mut Vec::new(), &mut reached);
            reached
        };
        if reached.contains(wanted) {
            add(import.file.as_str());
        }
    }
    hits
}

/// Whether every module the import line names was read as a binding or a named
/// import of the same file with that module text, resolved or not.
/// Python `from m import x` and `import a.b as c, d` give their module texts; a
/// TypeScript or JavaScript line gives its quoted specifier. Any other file, or
/// a line that gives none, is not resolved.
fn edge_is_read(read: &HashSet<(&str, &str)>, edge: &ImportEdge) -> bool {
    let modules: Vec<&str> = if edge.from.ends_with(".py") {
        match edge.target.split_once(" import ") {
            Some((module, _)) => vec![module.trim()],
            None => edge
                .target
                .split(',')
                .map(|name| name.split(" as ").next().unwrap_or("").trim())
                .collect(),
        }
    } else if [".ts", ".tsx", ".js", ".jsx"].iter().any(|ext| edge.from.ends_with(ext)) {
        let Some(quote) = edge.target.rfind(['"', '\'']) else {
            return false;
        };
        let before = &edge.target[..quote];
        let Some(open) = before.rfind(&edge.target[quote..=quote]) else {
            return false;
        };
        vec![&before[open + 1..]]
    } else {
        return false;
    };
    !modules.is_empty()
        && modules.iter().all(|module| read.contains(&(edge.from.as_str(), *module)))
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
/// reason but is checked against the changed file only when the file binds it
/// by an import that resolves to an indexed file (Python `import calc`,
/// `import pkg.mod as m`, `from pkg import mod`; TypeScript or JavaScript
/// `import * as ns`, a default import, or `require`, of a relative path): then
/// `mod.add()` matches a change to the file `mod` is, and only that one. A
/// default import called bare, `foo()`, matches a change to the file when it
/// has a default export. A bare call of a name taken from an indexed module by
/// `from mod import f` or `import { f } from "./mod"` matches a change to the
/// file that defines `f`, following the module's re-exports (see
/// [`Linker::origin`]; the reason then ends `(re-exported by pkg/__init__.py)`).
/// A Rust path call `other::add()` is checked the same way when its qualifier
/// names exactly one indexed module file (`other.rs`, `other/mod.rs`) or inline
/// `mod other` that defines `add`, so it does not match an `add` in `math.rs`.
/// Any other qualifier is not checked, so `other::add()`, with `other` a type, a
/// crate or a module the index cannot place, matches an `add` defined in
/// `math.rs`. A call in a macro other than the standard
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
    defined.dedup();
    let linker = Linker::new(index);
    let importers: Vec<(String, &str)> = changed
        .iter()
        .flat_map(|file| impact(index, file).into_iter().map(move |from| (from, *file)))
        .collect();
    let mut hits = Vec::new();
    for test in &index.tests {
        let selected = if changed.contains(test.path.as_str()) {
            Some((AffectedRule::InChangedFile, format!("in changed file {}", test.path)))
        } else if let Some((call, file, default_import, via)) = index
            .symbols
            .iter()
            .filter(|symbol| {
                symbol.kind == "call"
                    && symbol.path == test.path
                    && (test.line..=test.end_line).contains(&symbol.line)
            })
            .filter_map(|call| {
                // A call through a resolved import binding reaches one file, and
                // matches only a change to that file. Any other call matches the
                // first changed file that defines its name.
                let (file, default_import, via) = match linker.link(call) {
                    Some(link) => {
                        let reached = match link.name {
                            Some(name) => defined
                                .iter()
                                .any(|(known, file)| *known == name && *file == link.file),
                            None => changed.contains(link.file),
                        };
                        (reached.then_some(link.file)?, link.kind == LinkKind::Default, link.via)
                    }
                    None => {
                        let (_, file) = defined.iter().find(|(name, _)| *name == call.name)?;
                        (*file, false, None)
                    }
                };
                Some((call, file, default_import, via))
            })
            .min_by_key(|(call, _, _, _)| call.call_form.as_ref().map_or(0, CallForm::rank))
        {
            let name = &call.name;
            let form = call.call_form.clone().unwrap_or(CallForm::Bare);
            let shown = if default_import {
                format!("{name} (default import)")
            } else {
                form.describe(name, &call.path)
            };
            let through = via.map_or_else(String::new, |via| format!(" (re-exported by {via})"));
            if form == CallForm::Method {
                Some((
                    AffectedRule::CallsChangedNameAsMethod,
                    format!("calls .{shown} matching {name} defined in {file} (inferred)"),
                ))
            } else {
                Some((
                    AffectedRule::CallsChangedSymbol,
                    format!("calls {shown} defined in {file}{through}"),
                ))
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
///
/// A path call through an import binding that resolves to an indexed file
/// (see [`ImportBinding`]) names that file: `file:line add (path m.add,
/// resolved to pkg/mod.py)`, with `, which defines no add` when that file has
/// no definition of the name (it forwards it in a way that is not followed). A
/// name the module re-exports is shown at the file that defines it, with
/// `, re-exported by pkg/__init__.py` added. A bare call of a name taken from a
/// module by name is listed as `file:line add (imported from pkg/mod.py)`, and
/// under the name it has in that file when it is renamed: `file:line add
/// (imported as plus from pkg/mod.py)`. A Rust call `module::add()` whose
/// qualifier names one indexed file that defines `add` is listed as `(path
/// module::add, resolved to src/module.rs)`. A bare call of a TypeScript or JavaScript default import is listed under its
/// local name with `(default import from file)`, and also under the name of the
/// default export when the file declares one: `file:line add (default import
/// foo from lib/add.ts)`.
#[must_use]
pub fn callers_of(index: &CodeIndex, name: &str) -> Vec<String> {
    let linker = Linker::new(index);
    let mut found: Vec<(u8, String)> = Vec::new();
    for symbol in index.symbols.iter().filter(|symbol| symbol.kind == "call") {
        let rank = symbol.call_form.as_ref().map_or(0, CallForm::rank);
        let matches = symbol.name == name;
        // A call under another name matters only as a bare call of an import
        // that is called `name` where it is defined.
        let link = if matches || symbol.call_form == Some(CallForm::Bare) {
            linker.link(symbol)
        } else {
            None
        };
        let shown = if matches {
            let mut shown = symbol.call_form.as_ref().map_or_else(
                || symbol.name.clone(),
                |form| form.describe(&symbol.name, &symbol.path),
            );
            match &link {
                Some(link) if link.kind == LinkKind::Default => {
                    shown = format!("{shown} (default import from {})", link.file);
                }
                Some(link) if link.kind == LinkKind::Named => {
                    shown = format!("{shown} (imported from {}{})", link.file, link.through());
                }
                Some(link) => {
                    shown.pop();
                    shown.push_str(&format!(", resolved to {}{}", link.file, link.through()));
                    if !linker.defines(link.file, name) {
                        shown.push_str(&format!(", which defines no {name}"));
                    }
                    shown.push(')');
                }
                None => {}
            }
            shown
        } else {
            match link {
                Some(link) if link.kind == LinkKind::Default && link.name == Some(name) => {
                    format!("{name} (default import {} from {})", symbol.name, link.file)
                }
                Some(link) if link.kind == LinkKind::Named && link.name == Some(name) => {
                    format!("{name} (imported as {} from {})", symbol.name, link.file)
                }
                _ => continue,
            }
        };
        found.push((rank, format!("{}:{} {shown}", symbol.path, symbol.line)));
    }
    found.sort_by_key(|(rank, _)| *rank);
    let mut hits = Vec::new();
    for (_, hit) in found {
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
pub(crate) fn member_directories(workspace: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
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
    add_implicit_members(workspace, &mut directories, &excluded);
    Ok((workspace.to_path_buf(), directories.into_iter().collect()))
}

/// Adds the members Cargo adds without a `members` entry: the root package when
/// the root manifest has a `[package]`, and every `path` dependency (of any kind,
/// also under `[target.<cfg>.*]`, or inherited with `workspace = true` from a
/// `[workspace.dependencies]` path) of a member that lies inside the workspace
/// directory, transitively. A directory under an `exclude` entry is not added,
/// and a path that leaves the workspace directory is not followed.
fn add_implicit_members(
    workspace: &Path,
    directories: &mut BTreeSet<PathBuf>,
    excluded: &[Vec<String>],
) {
    let Some(root) = fs::read_to_string(workspace.join("Cargo.toml"))
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
    else {
        return;
    };
    let shared = root
        .get("workspace")
        .and_then(|table| table.get("dependencies"))
        .and_then(|table| table.as_table())
        .cloned()
        .unwrap_or_default();
    if root.get("package").is_some() {
        directories.insert(workspace.to_path_buf());
    }
    let mut pending: Vec<PathBuf> = directories.iter().cloned().collect();
    while let Some(directory) = pending.pop() {
        let Some(manifest) = fs::read_to_string(directory.join("Cargo.toml"))
            .ok()
            .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
        else {
            continue;
        };
        let inside = directory
            .strip_prefix(workspace)
            .map(|rest| path_components(&rest.to_string_lossy().replace('\\', "/")))
            .unwrap_or_default();
        for (_, table) in dependency_tables(&manifest) {
            for (key, spec) in table {
                let inherited = spec.get("workspace").and_then(|flag| flag.as_bool()) == Some(true);
                let (base, path) = if inherited {
                    (Vec::new(), shared.get(key).and_then(|entry| entry.get("path")))
                } else {
                    (inside.clone(), spec.get("path"))
                };
                let Some(path) = path.and_then(|path| path.as_str()) else {
                    continue;
                };
                let Some(relative) = normalized_path(
                    base.iter()
                        .map(String::as_str)
                        .chain(path.split('/').filter(|p| !p.is_empty())),
                ) else {
                    continue;
                };
                let found = workspace.join(&relative);
                let dropped =
                    excluded.iter().any(|prefix| path_components(&relative).starts_with(prefix));
                if !dropped
                    && found.join("Cargo.toml").is_file()
                    && directories.insert(found.clone())
                {
                    pending.push(found);
                }
            }
        }
    }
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

/// The features of dependencies that the manifest's `[features]` table turns on,
/// by dependency key: `"dep/feat"` and `"dep?/feat"` entries, wherever they sit
/// (an entry under one feature that another feature lists is found too, as no
/// feature is resolved). `"dep:dep"` and plain feature names add none.
fn features_enabled_by_features(manifest: &toml::Value) -> BTreeMap<&str, BTreeSet<String>> {
    let mut enabled = BTreeMap::<&str, BTreeSet<String>>::new();
    let entries = manifest.get("features").and_then(|value| value.as_table());
    for item in entries.into_iter().flat_map(|table| table.values()).filter_map(|v| v.as_array()) {
        for (dependency, feature) in item.iter().filter_map(|item| item.as_str()?.split_once('/')) {
            enabled
                .entry(dependency.strip_suffix('?').unwrap_or(dependency))
                .or_default()
                .insert(feature.to_string());
        }
    }
    enabled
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
/// are recorded too (see [`EdgeFeatures`]); an edge's features include the ones
/// a `[features]` entry `"dep/feat"` or `"dep?/feat"` enables, for a normal or
/// build dependency (Cargo does not allow it for a dev-dependency). Nothing is
/// run, and no lock file is read. The members Cargo adds on its own are added
/// here too: the root package, and the `path` dependencies of members that lie
/// inside the workspace directory and are not under an `exclude` entry (see
/// `add_implicit_members`). A `[workspace]` root with no `members` list keeps the
/// directory fallback and gets neither.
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
        let through_features = features_enabled_by_features(manifest);
        for (kind, table) in dependency_tables(manifest) {
            for (key, spec) in table {
                let target = dependency_package(key, spec, &workspace_deps);
                if target != name && crates.contains(target) {
                    let edge = DependencyEdge { from: name.clone(), to: target.to_string(), kind };
                    let mut details = dependency_features(key, spec, &workspace_deps);
                    if kind != DependencyKind::Dev {
                        details.features.extend(
                            through_features.get(key.as_str()).cloned().unwrap_or_default(),
                        );
                    }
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
    fn index_text_gives_the_extent_of_each_definition_without_a_file_on_disk() {
        let text = "pub fn one() -> i32 {\n    1\n}\n\nstruct Point {\n    x: i32,\n}\n";
        let index = super::index_text("src/lib.rs", text);
        let extent = |name: &str| {
            let symbol = index.symbols.iter().find(|s| s.name == name && s.kind != "call").unwrap();
            (symbol.path.as_str(), symbol.line, symbol.end_line)
        };
        assert_eq!(extent("one"), ("src/lib.rs", 1, 3));
        assert_eq!(extent("Point"), ("src/lib.rs", 5, 7));
        // An extension the index does not read has no symbols.
        assert!(super::index_text("notes.txt", text).symbols.is_empty());
    }

    #[test]
    fn indexes_symbols_and_inferred_impact() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\nstruct Point {}\nmod other;\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/other.rs"), "pub fn helper() {}\n").unwrap();
        fs::write(dir.path().join("src/main.rs"), "use crate::other;\nfn main() {}\n").unwrap();
        let index = index_path(dir.path()).unwrap();
        assert!(index
            .symbols
            .iter()
            .any(|symbol| { symbol.name == "add" && symbol.relationship == Relationship::Parsed }));
        assert!(index.imports.iter().all(|edge| edge.relationship == Relationship::Inferred));
        let hits = impact(&index, "src/other.rs");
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

    /// The names of the packages Cargo itself puts in the workspace at `root`.
    fn cargo_members(root: &std::path::Path) -> BTreeSet<String> {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let output = std::process::Command::new(cargo)
            .args(["metadata", "--offline", "--no-deps", "--format-version", "1"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let members: BTreeSet<String> = value["workspace_members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap().to_string())
            .collect();
        value["packages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|package| members.contains(package["id"].as_str().unwrap()))
            .map(|package| package["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_graph_has_the_members_cargo_adds_without_a_members_entry() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        };
        // A root package that inherits from `[workspace.package]`, one listed
        // member, and path dependencies of every kind that nothing lists.
        write(
            "Cargo.toml",
            "[package]\nname = \"rootpkg\"\nversion.workspace = true\nedition.workspace = true\n\n\
             [workspace]\nmembers = [\"crates/app\"]\nexclude = [\"libs/skipped\"]\n\n\
             [workspace.package]\nversion = \"0.3.0\"\nedition = \"2021\"\n\n\
             [workspace.dependencies]\ninherited = { path = \"libs/inherited\" }\n",
        );
        write("src/lib.rs", "");
        write(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion.workspace = true\nedition.workspace = true\n\n\
             [dependencies]\nshared = { path = \"../../libs/shared\" }\ninherited.workspace = true\n\n\
             [dev-dependencies]\ndev_only = { path = \"../../libs/dev_only\" }\n\n\
             [target.'cfg(unix)'.build-dependencies]\nbuilder = { path = \"../../libs/builder\" }\n",
        );
        write("crates/app/src/lib.rs", "");
        write(
            "libs/shared/Cargo.toml",
            "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ndeep = { path = \"../deep\" }\nskipped = { path = \"../skipped\" }\n",
        );
        for (name, extra) in
            [("deep", ""), ("skipped", ""), ("inherited", ""), ("dev_only", ""), ("builder", "")]
        {
            write(
                &format!("libs/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra}"),
            );
        }
        for name in ["shared", "deep", "skipped", "inherited", "dev_only", "builder"] {
            write(&format!("libs/{name}/src/lib.rs"), "");
        }
        // A package outside the workspace directory is not a member.
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(outside.path().join("src")).unwrap();
        fs::write(
            outside.path().join("Cargo.toml"),
            "[package]\nname = \"outsider\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(outside.path().join("src/lib.rs"), "").unwrap();
        let mut app = fs::read_to_string(dir.path().join("crates/app/Cargo.toml")).unwrap();
        app.push_str(&format!("outsider = {{ path = {:?} }}\n", outside.path()));
        fs::write(dir.path().join("crates/app/Cargo.toml"), app).unwrap();

        let expected: BTreeSet<String> =
            ["rootpkg", "app", "shared", "deep", "inherited", "dev_only", "builder"]
                .iter()
                .map(|name| (*name).to_string())
                .collect();
        // Cargo itself agrees: this is the member list it computes.
        assert_eq!(cargo_members(dir.path()), expected);
        let graph = workspace_dependency_graph(dir.path()).unwrap();
        assert_eq!(graph.crates, expected);
        assert!(graph.edges.contains(&edge("app", "shared", DependencyKind::Normal)));
        assert!(graph.edges.contains(&edge("app", "inherited", DependencyKind::Normal)));
        assert!(graph.edges.contains(&edge("app", "dev_only", DependencyKind::Dev)));
        assert!(graph.edges.contains(&edge("app", "builder", DependencyKind::Build)));
        assert!(graph.edges.contains(&edge("shared", "deep", DependencyKind::Normal)));
        // The excluded package is not a member, so no edge points at it.
        assert!(!graph.edges.iter().any(|edge| edge.to == "skipped"));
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
    fn a_feature_that_enables_a_dependency_feature_adds_it_to_the_edge() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n")
            .unwrap();
        write_member(
            dir.path(),
            "util",
            "[package]\nname = \"util\"\n[features]\nserde = []\nlog = []\nfmt = []\nasync = []\n",
        );
        write_member(
            dir.path(),
            "core",
            "[package]\nname = \"core\"\n\
             [features]\nall = [\"full\"]\nfull = [\"u/serde\", \"u?/log\", \"dep:u\", \"other\"]\n\
             other = [\"dev-only/fmt\", \"registry/anything\"]\n\
             [dependencies]\nu = { package = \"util\", path = \"../util\", optional = true, features = [\"fmt\"] }\n\
             registry = \"1\"\n\
             [build-dependencies]\nutil = { path = \"../util\" }\n\
             [dev-dependencies]\ndev-only = { package = \"util\", path = \"../util\" }\n",
        );
        let graph = workspace_dependency_graph(dir.path()).unwrap();
        let features = |kind| -> Vec<&str> {
            graph.edge_details[&edge("core", "util", kind)]
                .features
                .iter()
                .map(String::as_str)
                .collect()
        };
        // The entry is keyed by the dependency's name in this manifest (`u`), found
        // through another feature, with or without `?`; the edge keeps its own list too.
        assert_eq!(features(DependencyKind::Normal), ["fmt", "log", "serde"]);
        // A build dependency under another key is not touched; a dev-dependency never is.
        assert!(features(DependencyKind::Build).is_empty());
        assert!(features(DependencyKind::Dev).is_empty());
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
            ("Cargo.toml", "[package]\nname = \"mycrate\"\n"),
            ("src/lib.rs", "pub mod math;\n"),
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

    /// What `local` resolves to in `file`, for the bindings of that name.
    fn resolved_binding(index: &CodeIndex, file: &str, local: &str) -> Option<String> {
        index
            .bindings
            .iter()
            .find(|binding| binding.file == file && binding.local == local)
            .and_then(|binding| binding.resolved.clone())
    }

    /// [`selected`], keeping only the tests that call a changed definition:
    /// every test in a file that imports a changed file also matches the
    /// weaker import rule, which these tests do not look at.
    fn selected_by_call(
        dir: &tempfile::TempDir,
        changed: &[&str],
    ) -> Vec<(String, AffectedRule, String)> {
        selected(dir, changed)
            .into_iter()
            .filter(|(_, rule, _)| *rule != AffectedRule::ImportsChangedFile)
            .collect()
    }

    fn path_form(qualifier: &str) -> CallForm {
        CallForm::Path { qualifier: Some(qualifier.into()) }
    }

    #[test]
    fn python_from_import_of_a_module_makes_its_calls_path_calls_resolved_to_the_file() {
        let dir = workspace(&[
            ("pkg/__init__.py", "class Config:\n    pass\n\ndef shadowed():\n    pass\n"),
            ("pkg/mod.py", "def func():\n    return 1\n"),
            ("pkg/other.py", "def func():\n    return 2\n"),
            ("pkg/shadowed.py", "def func():\n    return 3\n"),
            (
                "app.py",
                "from pkg import mod\nfrom pkg import other as o\nfrom pkg import Config, shadowed, missing\n\ndef run():\n    mod.func()\n    o.func()\n    Config.func()\n    shadowed.func()\n    missing.func()\n    mod.sub.func()\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        // `mod` and `o` are modules. `Config` is a class, `shadowed` is a
        // function that `pkg/__init__.py` defines (an attribute wins over a
        // submodule), and `missing` is not indexed: those stay method calls.
        assert_eq!(
            call_forms_in(&index, "app.py"),
            vec![
                ("func".into(), 6, path_form("mod")),
                ("func".into(), 7, path_form("o")),
                ("func".into(), 8, CallForm::Method),
                ("func".into(), 9, CallForm::Method),
                ("func".into(), 10, CallForm::Method),
                ("func".into(), 11, CallForm::Method),
            ]
        );
        assert_eq!(resolved_binding(&index, "app.py", "mod"), Some("pkg/mod.py".into()));
        assert_eq!(resolved_binding(&index, "app.py", "o"), Some("pkg/other.py".into()));
        assert_eq!(resolved_binding(&index, "app.py", "Config"), None);
        assert_eq!(resolved_binding(&index, "app.py", "shadowed"), None);
        assert_eq!(
            callers_of(&index, "func"),
            vec![
                "app.py:6 func (path mod.func, resolved to pkg/mod.py)".to_string(),
                "app.py:7 func (path o.func, resolved to pkg/other.py)".to_string(),
                "app.py:8 func (method, receiver type unknown)".to_string(),
                "app.py:9 func (method, receiver type unknown)".to_string(),
                "app.py:10 func (method, receiver type unknown)".to_string(),
                "app.py:11 func (method, receiver type unknown)".to_string(),
            ]
        );
    }

    #[test]
    fn python_relative_from_imports_and_packages_resolve_from_the_importing_file() {
        let dir = workspace(&[
            ("lib/__init__.py", ""),
            ("lib/util.py", "def helper():\n    pass\n"),
            ("lib/sub/__init__.py", "def deep():\n    pass\n"),
            ("lib/sub/leaf.py", "def deep():\n    pass\n"),
            (
                "lib/use.py",
                "from . import util\nfrom .sub import leaf\nfrom .. import util as outer\n\ndef run():\n    util.helper()\n    leaf.deep()\n    outer.helper()\n",
            ),
            ("lib/sub/inner.py", "from .. import util\nfrom . import leaf\n\ndef run():\n    util.helper()\n    leaf.deep()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(resolved_binding(&index, "lib/use.py", "util"), Some("lib/util.py".into()));
        assert_eq!(resolved_binding(&index, "lib/use.py", "leaf"), Some("lib/sub/leaf.py".into()));
        // `from .. import util` in `lib/use.py` leaves the index root.
        assert_eq!(resolved_binding(&index, "lib/use.py", "outer"), None);
        assert_eq!(
            resolved_binding(&index, "lib/sub/inner.py", "util"),
            Some("lib/util.py".into())
        );
        assert_eq!(
            resolved_binding(&index, "lib/sub/inner.py", "leaf"),
            Some("lib/sub/leaf.py".into())
        );
        assert_eq!(
            call_forms_in(&index, "lib/use.py"),
            vec![
                ("helper".into(), 6, path_form("util")),
                ("deep".into(), 7, path_form("leaf")),
                ("helper".into(), 8, CallForm::Method),
            ]
        );
    }

    #[test]
    fn python_from_import_of_a_package_resolves_to_its_init_file_and_a_src_layout_resolves() {
        let dir = workspace(&[
            ("src/shop/__init__.py", ""),
            ("src/shop/cart/__init__.py", "def total():\n    return 0\n"),
            ("src/shop/prices.py", "def total():\n    return 1\n"),
            (
                "tests/test_cart.py",
                "from shop import cart\nfrom shop import prices\n\ndef test_cart():\n    assert cart.total() == 0\n\ndef test_prices():\n    assert prices.total() == 1\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            resolved_binding(&index, "tests/test_cart.py", "cart"),
            Some("src/shop/cart/__init__.py".into())
        );
        assert_eq!(
            resolved_binding(&index, "tests/test_cart.py", "prices"),
            Some("src/shop/prices.py".into())
        );
        // A package's `__init__.py` is the file a change to the package touches.
        assert_eq!(
            selected_by_call(&dir, &["src/shop/cart/__init__.py"]),
            vec![(
                "tests/test_cart.py::test_cart".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls total (path cart.total) defined in src/shop/cart/__init__.py".to_string()
            )]
        );
        assert_eq!(
            impact(&index, "src/shop/cart/__init__.py"),
            vec!["tests/test_cart.py".to_string()]
        );
    }

    #[test]
    fn python_module_names_that_match_more_than_one_file_are_not_resolved() {
        let dir = workspace(&[
            ("a/dup.py", "def total():\n    pass\n"),
            ("b/dup.py", "def total():\n    pass\n"),
            ("c/test_amb.py", "import dup\nfrom a import dup as first\n\ndef test_amb():\n    dup.total()\n    first.total()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        // `dup` matches `a/dup.py` and `b/dup.py`. `import dup` stays a path
        // call, as it always did, but it names no file.
        assert_eq!(resolved_binding(&index, "c/test_amb.py", "dup"), None);
        assert_eq!(
            call_forms_in(&index, "c/test_amb.py"),
            vec![("total".into(), 5, path_form("dup")), ("total".into(), 6, path_form("first"))]
        );
        // `from a import dup` names `a/dup.py` exactly, so it is unique. `a`
        // has no `__init__.py`; a namespace package is accepted.
        assert_eq!(resolved_binding(&index, "c/test_amb.py", "first"), Some("a/dup.py".into()));
    }

    #[test]
    fn python_import_forms_of_a_module_are_resolved_against_the_defining_file() {
        let dir = workspace(&[
            ("pkg/__init__.py", ""),
            ("pkg/mod.py", "def func():\n    return 1\n"),
            ("pkg/other.py", "def func():\n    return 2\n"),
            (
                "test_forms.py",
                "import pkg.mod as m\nimport pkg.other\nfrom pkg import mod\n\ndef test_alias():\n    assert m.func() == 1\n\ndef test_dotted():\n    assert pkg.other.func() == 2\n\ndef test_from():\n    assert mod.func() == 1\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(resolved_binding(&index, "test_forms.py", "m"), Some("pkg/mod.py".into()));
        assert_eq!(
            resolved_binding(&index, "test_forms.py", "pkg.other"),
            Some("pkg/other.py".into())
        );
        // `import pkg.other` also binds `pkg`, to `pkg/__init__.py`.
        assert_eq!(
            resolved_binding(&index, "test_forms.py", "pkg"),
            Some("pkg/__init__.py".into())
        );
        // `pkg/other.py` changed: only the test that reaches it is selected,
        // though `pkg/mod.py` defines a `func` too.
        assert_eq!(
            selected_by_call(&dir, &["pkg/other.py"]),
            vec![(
                "test_forms.py::test_dotted".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls func (path pkg.other.func) defined in pkg/other.py".to_string()
            )]
        );
        assert_eq!(
            selected_by_call(&dir, &["pkg/mod.py"]),
            vec![
                (
                    "test_forms.py::test_alias".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls func (path m.func) defined in pkg/mod.py".to_string()
                ),
                (
                    "test_forms.py::test_from".to_string(),
                    AffectedRule::CallsChangedSymbol,
                    "calls func (path mod.func) defined in pkg/mod.py".to_string()
                ),
            ]
        );
    }

    #[test]
    fn python_from_import_binding_makes_impact_and_tests_affected_follow_it() {
        let dir = workspace(&[
            ("pkg/__init__.py", ""),
            ("pkg/mod.py", "def func():\n    return 1\n"),
            ("pkg/elsewhere.py", "def func():\n    return 2\n"),
            ("app.py", "from pkg import mod\n\ndef run():\n    return mod.func()\n"),
            ("test_app.py", "from pkg import mod\n\ndef test_it():\n    assert mod.func() == 1\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut importers = impact(&index, "pkg/mod.py");
        importers.sort();
        assert_eq!(importers, vec!["app.py".to_string(), "test_app.py".to_string()]);
        // Before bindings, a change to `pkg/elsewhere.py` selected this test by
        // the name `func` alone. `mod` is `pkg/mod.py`, so it no longer does.
        assert!(selected(&dir, &["pkg/elsewhere.py"]).is_empty());
        assert_eq!(selected(&dir, &["pkg/mod.py"]).len(), 1);
    }

    #[test]
    fn typescript_default_namespace_and_require_bindings_resolve_to_the_relative_file() {
        let dir = workspace(&[
            ("src/foo.ts", "export default function foo() {}\nexport function bar() {}\n"),
            ("src/ns.ts", "export function f() {}\n"),
            ("src/cjs.js", "function g() {}\nmodule.exports = { g };\n"),
            ("src/widgets/index.ts", "export function draw() {}\n"),
            (
                "src/app.ts",
                "import foo from \"./foo\";\nimport * as ns from \"./ns\";\nimport widgets from \"./widgets\";\nimport React from \"react\";\nconst cjs = require(\"./cjs\");\nconst lodash = require(\"lodash\");\n\nfoo.bar();\nfoo();\nns.f();\ncjs.g();\nwidgets.draw();\nReact.useState();\nlodash.map();\nother.bar();\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            call_forms_in(&index, "src/app.ts"),
            vec![
                ("require".into(), 5, CallForm::Bare),
                ("require".into(), 6, CallForm::Bare),
                ("bar".into(), 8, path_form("foo")),
                ("foo".into(), 9, CallForm::Bare),
                ("f".into(), 10, path_form("ns")),
                ("g".into(), 11, path_form("cjs")),
                ("draw".into(), 12, path_form("widgets")),
                // Not relative, so not an indexed file: a method call as before.
                ("useState".into(), 13, CallForm::Method),
                ("map".into(), 14, CallForm::Method),
                ("bar".into(), 15, CallForm::Method),
            ]
        );
        assert_eq!(resolved_binding(&index, "src/app.ts", "foo"), Some("src/foo.ts".into()));
        assert_eq!(resolved_binding(&index, "src/app.ts", "ns"), Some("src/ns.ts".into()));
        assert_eq!(resolved_binding(&index, "src/app.ts", "cjs"), Some("src/cjs.js".into()));
        assert_eq!(
            resolved_binding(&index, "src/app.ts", "widgets"),
            Some("src/widgets/index.ts".into())
        );
        assert_eq!(resolved_binding(&index, "src/app.ts", "React"), None);
        assert_eq!(
            index.default_exports.iter().map(|export| export.name.clone()).collect::<Vec<_>>(),
            vec![Some("foo".to_string())]
        );
        assert_eq!(
            callers_of(&index, "bar"),
            vec![
                "src/app.ts:8 bar (path foo.bar, resolved to src/foo.ts)".to_string(),
                "src/app.ts:15 bar (method, receiver type unknown)".to_string(),
            ]
        );
        assert_eq!(
            callers_of(&index, "g"),
            vec!["src/app.ts:11 g (path cjs.g, resolved to src/cjs.js)".to_string()]
        );
        // `foo()` is a call of the default export, whatever the importer calls it.
        assert_eq!(
            callers_of(&index, "foo"),
            vec!["src/app.ts:9 foo (default import from src/foo.ts)".to_string()]
        );
    }

    #[test]
    fn typescript_default_import_called_bare_reaches_the_default_export_by_name_or_file() {
        let dir = workspace(&[
            ("lib/add.ts", "export default function add(a: number, b: number) {\n  return a + b;\n}\n"),
            ("lib/anon.ts", "export default function () {\n  return 1;\n}\n"),
            ("lib/klass.ts", "class Widget {}\nexport default Widget;\n"),
            (
                "main.ts",
                "import plus from \"./lib/add\";\nimport anon from \"./lib/anon\";\nimport W from \"./lib/klass\";\n\nplus(1, 2);\nanon();\nnew W();\n",
            ),
            ("main.test.ts", "import plus from \"./lib/add\";\nimport anon from \"./lib/anon\";\n\ntest(\"plus\", () => {\n  plus(1, 2);\n});\n\ntest(\"anon\", () => {\n  anon();\n});\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut defaults: Vec<_> = index
            .default_exports
            .iter()
            .map(|export| (export.file.clone(), export.name.clone()))
            .collect();
        defaults.sort();
        assert_eq!(
            defaults,
            vec![
                ("lib/add.ts".to_string(), Some("add".to_string())),
                ("lib/anon.ts".to_string(), None),
                ("lib/klass.ts".to_string(), Some("Widget".to_string())),
            ]
        );
        // Files are listed in directory order, so the two hits are sorted.
        let mut add_callers = callers_of(&index, "add");
        add_callers.sort();
        assert_eq!(
            add_callers,
            vec![
                "main.test.ts:5 add (default import plus from lib/add.ts)".to_string(),
                "main.ts:5 add (default import plus from lib/add.ts)".to_string(),
            ]
        );
        // The file is the test: it matches when a changed file is the default
        // export's file, by name for a named export and by file for an anonymous one.
        assert_eq!(
            selected(&dir, &["lib/add.ts"]),
            vec![(
                "main.test.ts::<file>".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls plus (default import) defined in lib/add.ts".to_string()
            )]
        );
        assert_eq!(
            selected(&dir, &["lib/anon.ts"]),
            vec![(
                "main.test.ts::<file>".to_string(),
                AffectedRule::CallsChangedSymbol,
                "calls anon (default import) defined in lib/anon.ts".to_string()
            )]
        );
        assert!(selected(&dir, &["lib/klass.ts"]).is_empty());
    }

    #[test]
    fn typescript_bindings_pick_the_changed_file_not_a_file_that_shares_a_function_name() {
        let dir = workspace(&[
            ("src/a.ts", "export function run() {}\n"),
            ("src/b.ts", "export function run() {}\n"),
            ("src/c.ts", "export function run() {}\n"),
            (
                "src/all.test.ts",
                "import a from \"./a\";\nimport * as b from \"./b\";\nconst c = require(\"./c\");\n\ntest(\"a\", () => { a.run(); });\ntest(\"b\", () => { b.run(); });\ntest(\"c\", () => { c.run(); });\n",
            ),
        ]);
        for changed in ["src/a.ts", "src/b.ts", "src/c.ts"] {
            let hits = selected(&dir, &[changed]);
            let letter = &changed[4..5];
            assert_eq!(hits.len(), 1, "{changed}: {hits:?}");
            assert_eq!(hits[0].1, AffectedRule::CallsChangedSymbol);
            assert_eq!(
                hits[0].2,
                format!("calls run (path {letter}.run) defined in {changed}"),
                "{changed}"
            );
        }
    }

    #[test]
    fn require_calls_are_import_edges_and_impact_follows_them() {
        let dir = workspace(&[
            ("util.js", "exports.f = function f() {};\n"),
            ("main.js", "const u = require('./util');\nu.f();\n"),
            ("side.js", "require(\"./util\");\n"),
            ("pkg.js", "const fs = require('fs');\nconst dyn = require(name);\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            import_targets(&index),
            vec![
                "require(\"./util\")".to_string(),
                "require(\"./util\")".to_string(),
                "require(\"fs\")".to_string(),
            ]
        );
        let mut importers = impact(&index, "util.js");
        importers.sort();
        assert_eq!(importers, vec!["main.js".to_string(), "side.js".to_string()]);
    }

    #[test]
    fn typescript_import_equals_require_binds_like_a_require_call() {
        let dir = workspace(&[
            ("util.ts", "export function f() {}\n"),
            ("legacy.ts", "import util = require(\"./util\");\n\nutil.f();\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(resolved_binding(&index, "legacy.ts", "util"), Some("util.ts".into()));
        assert_eq!(call_forms_in(&index, "legacy.ts"), vec![("f".into(), 3, path_form("util"))]);
        assert_eq!(impact(&index, "util.ts"), vec!["legacy.ts".to_string()]);
    }

    #[test]
    fn cached_index_links_bindings_like_a_fresh_one_and_relinks_after_an_edit() {
        let dir = workspace(&[
            ("pkg/__init__.py", ""),
            ("app.py", "from pkg import mod\n\nmod.func()\n"),
        ]);
        let mut cache = IndexCache::default();
        let before = index_path_cached(dir.path(), &mut cache).unwrap().index;
        assert_eq!(call_forms_in(&before, "app.py")[0].2, CallForm::Method);
        // Adding the module changes what an unchanged `app.py` binds, so the
        // cache must not keep the link it had.
        fs::write(dir.path().join("pkg/mod.py"), "def func():\n    pass\n").unwrap();
        let cached = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((cached.parsed, cached.reused), (1, 2));
        let fresh = index_path(dir.path()).unwrap();
        assert_eq!(call_forms_in(&cached.index, "app.py"), call_forms_in(&fresh, "app.py"));
        assert_eq!(call_forms_in(&cached.index, "app.py")[0].2, path_form("mod"));
        assert_eq!(resolved_binding(&cached.index, "app.py", "mod"), Some("pkg/mod.py".into()));
        assert_eq!(cached.index.bindings, fresh.bindings);
        assert_eq!(cached.index.default_exports, fresh.default_exports);
    }

    #[test]
    fn python_from_import_follows_an_init_reexport_to_the_defining_file() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import f\nfrom .mod import g as h\n"),
            ("pkg/mod.py", "def f():\n    return 1\n\ndef g():\n    return 2\n"),
            ("pkg/other.py", "def f():\n    return 3\n\ndef g():\n    return 4\n"),
            (
                "test_app.py",
                "import pkg\nfrom pkg import f, h\n\ndef test_bare():\n    assert f() == 1\n\ndef test_alias():\n    assert h() == 2\n\ndef test_attribute():\n    assert pkg.f() == 1\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            callers_of(&index, "f"),
            vec![
                "test_app.py:5 f (imported from pkg/mod.py, re-exported by pkg/__init__.py)"
                    .to_string(),
                "test_app.py:11 f (path pkg.f, resolved to pkg/mod.py, re-exported by pkg/__init__.py)"
                    .to_string(),
            ]
        );
        // The call is `h()`; the name in the defining file is `g`.
        assert_eq!(
            callers_of(&index, "g"),
            vec!["test_app.py:8 g (imported as h from pkg/mod.py)".to_string()]
        );
        // A change to the defining file selects all three tests, and the call
        // rule names it. A change to a file with the same names selects none.
        let hits = selected_by_call(&dir, &["pkg/mod.py"]);
        assert_eq!(hits.len(), 3, "{hits:?}");
        assert!(hits.iter().all(|(_, rule, _)| *rule == AffectedRule::CallsChangedSymbol));
        assert!(hits[0].2.ends_with("defined in pkg/mod.py (re-exported by pkg/__init__.py)"));
        assert!(selected_by_call(&dir, &["pkg/other.py"]).is_empty());
        // A change to the package file itself still reaches the importers.
        let by_package = selected(&dir, &["pkg/__init__.py"]);
        assert_eq!(by_package.len(), 3, "{by_package:?}");
        assert!(by_package.iter().all(|(_, rule, _)| *rule == AffectedRule::ImportsChangedFile));
    }

    #[test]
    fn python_star_reexport_forwards_public_names_and_a_relative_dot_import_resolves() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import *\n"),
            ("pkg/mod.py", "def f():\n    return 1\n\ndef _hidden():\n    return 2\n"),
            ("pkg/decoy.py", "def f():\n    return 3\n\ndef _hidden():\n    return 4\n"),
            (
                "pkg/use.py",
                "from . import f\nfrom . import _hidden\n\ndef run():\n    f()\n    _hidden()\n",
            ),
            ("app.py", "from pkg import f\n\nf()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        // Files are listed in directory order, so the hits are sorted.
        let mut forwarded = callers_of(&index, "f");
        forwarded.sort();
        assert_eq!(
            forwarded,
            vec![
                "app.py:3 f (imported from pkg/mod.py, re-exported by pkg/__init__.py)".to_string(),
                "pkg/use.py:5 f (imported from pkg/mod.py, re-exported by pkg/__init__.py)"
                    .to_string(),
            ]
        );
        // A star import does not forward a name with a leading underscore.
        assert_eq!(callers_of(&index, "_hidden"), vec!["pkg/use.py:6 _hidden".to_string()]);
    }

    #[test]
    fn python_star_reexports_that_both_define_a_name_leave_it_unresolved() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .a import *\nfrom .b import *\n"),
            ("pkg/a.py", "def f():\n    return 1\n"),
            ("pkg/b.py", "def f():\n    return 2\n"),
            ("test_app.py", "from pkg import f\n\ndef test_it():\n    assert f()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        // Ambiguous: stays a plain name-based call, with no file named.
        assert_eq!(callers_of(&index, "f"), vec!["test_app.py:4 f".to_string()]);
        // So both defining files still select the test, as before re-exports.
        assert_eq!(selected_by_call(&dir, &["pkg/a.py"]).len(), 1);
        assert_eq!(selected_by_call(&dir, &["pkg/b.py"]).len(), 1);
    }

    #[test]
    fn python_reexport_chains_stop_at_four_hops_and_at_a_cycle() {
        let mut files: Vec<(String, String)> = Vec::new();
        for (number, target) in (1..6).zip(2..7) {
            files.push((format!("pkg/a{number}.py"), format!("from .a{target} import f\n")));
        }
        files.push(("pkg/a6.py".into(), "def f():\n    pass\n".into()));
        files.push(("pkg/a5d.py".into(), "def f():\n    pass\n".into()));
        files.push(("pkg/c1.py".into(), "from .c2 import f\n".into()));
        files.push(("pkg/c2.py".into(), "from .c1 import f\n".into()));
        files.push((
            "test_chain.py".into(),
            "from pkg.a1 import f\nfrom pkg.a2 import f as g\nfrom pkg.c1 import f as loop\n\nf()\ng()\nloop()\n"
                .into(),
        ));
        let refs: Vec<(&str, &str)> =
            files.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect();
        let dir = workspace(&refs);
        let index = index_path(dir.path()).unwrap();
        // `a1 -> a2 -> a3 -> a4 -> a5 -> a6` is five re-exports: too long. The
        // call stays a plain name, which matches any file that defines `f`.
        // (The second line is `g()`, which is `f` as `a2` exports it.)
        assert_eq!(
            callers_of(&index, "f"),
            vec![
                "test_chain.py:5 f".to_string(),
                "test_chain.py:6 f (imported as g from pkg/a6.py)".to_string()
            ]
        );
        // `a2 -> a3 -> a4 -> a5 -> a6` is four: resolved.
        assert_eq!(
            callers_of(&index, "g"),
            vec![
                "test_chain.py:6 g (imported from pkg/a6.py, re-exported by pkg/a2.py)".to_string()
            ]
        );
        // `c1` and `c2` re-export each other and nothing defines `f`: the loop
        // ends, and the call stays a plain name.
        assert_eq!(callers_of(&index, "loop"), vec!["test_chain.py:7 loop".to_string()]);
    }

    #[test]
    fn python_names_that_do_not_resolve_stay_plain_or_method_calls() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import f\nfrom external import e\nfrom .missing import m\n"),
            ("pkg/mod.py", "def f():\n    pass\n"),
            (
                "app.py",
                "from pkg import f, e, m, absent\nfrom elsewhere import f as outside\n\nf()\ne()\nm()\nabsent()\noutside()\nobj.f()\n\ndef local():\n    pass\n",
            ),
            ("shadow.py", "from pkg import f\n\ndef f():\n    pass\n\nf()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        // Files are listed in directory order, so the two bare calls are sorted.
        // `shadow.py` defines `f` itself: its call is not followed.
        let mut bare = callers_of(&index, "f");
        let method = bare.pop();
        bare.sort();
        assert_eq!(
            bare,
            vec![
                "app.py:4 f (imported from pkg/mod.py, re-exported by pkg/__init__.py)".to_string(),
                "shadow.py:6 f".to_string(),
            ]
        );
        assert_eq!(method, Some("app.py:9 f (method, receiver type unknown)".to_string()));
        // A name taken from a package that is not indexed, or that the package
        // file does not define or forward, is not resolved.
        assert_eq!(callers_of(&index, "e"), vec!["app.py:5 e".to_string()]);
        assert_eq!(callers_of(&index, "m"), vec!["app.py:6 m".to_string()]);
        assert_eq!(callers_of(&index, "absent"), vec!["app.py:7 absent".to_string()]);
        assert_eq!(callers_of(&index, "outside"), vec!["app.py:8 outside".to_string()]);
    }

    #[test]
    fn impact_follows_python_reexports_to_the_importers_of_the_package() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import f\n"),
            ("pkg/mod.py", "def f():\n    pass\n"),
            ("pkg/unrelated.py", "def z():\n    pass\n"),
            ("app.py", "from pkg import f\n\nf()\n"),
            ("plain.py", "import pkg\n"),
            ("test_pkg.py", "import pkg\n\ndef test_nothing():\n    assert True\n"),
            ("lone.py", "def alone():\n    pass\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut importers = impact(&index, "pkg/mod.py");
        importers.sort();
        assert_eq!(
            importers,
            vec![
                "app.py".to_string(),
                "pkg/__init__.py".to_string(),
                "plain.py".to_string(),
                "test_pkg.py".to_string()
            ]
        );
        // A module nothing forwards has only its direct importers.
        assert!(impact(&index, "pkg/unrelated.py").is_empty());
        // A test that imports the package without calling the changed function
        // is selected by the weaker import rule.
        let hits = selected(&dir, &["pkg/mod.py"]);
        assert_eq!(
            hits,
            vec![(
                "test_pkg.py::test_nothing".to_string(),
                AffectedRule::ImportsChangedFile,
                "file imports changed file pkg/mod.py (inferred)".to_string()
            )]
        );
    }

    #[test]
    fn typescript_reexports_resolve_named_imports_to_the_defining_file() {
        let dir = workspace(&[
            (
                "src/lib/index.ts",
                "export { x } from \"./y\";\nexport { z as w } from \"./z\";\nexport * from \"./star\";\nexport { default as Widget } from \"./widget\";\nexport * as ns from \"./ns\";\n",
            ),
            ("src/lib/y.ts", "export function x() {}\n"),
            ("src/lib/z.ts", "export function z() {}\n"),
            ("src/lib/star.ts", "export function s() {}\n"),
            ("src/lib/widget.ts", "export default function widget() {}\n"),
            ("src/lib/ns.ts", "export function n() {}\n"),
            ("src/decoy.ts", "export function x() {}\nexport function s() {}\nexport function z() {}\nexport function widget() {}\nexport function n() {}\n"),
            (
                "src/app.test.ts",
                "import { x, w as renamed, s, Widget, n } from \"./lib\";\nimport lib from \"./lib\";\n\ntest(\"all\", () => {\n  x();\n  renamed();\n  s();\n  Widget();\n  n();\n  lib.x();\n});\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(
            callers_of(&index, "x"),
            vec![
                "src/app.test.ts:5 x (imported from src/lib/y.ts, re-exported by src/lib/index.ts)"
                    .to_string(),
                "src/app.test.ts:10 x (path lib.x, resolved to src/lib/y.ts, re-exported by src/lib/index.ts)"
                    .to_string(),
            ]
        );
        assert_eq!(
            callers_of(&index, "z"),
            vec!["src/app.test.ts:6 z (imported as renamed from src/lib/z.ts)".to_string()]
        );
        assert_eq!(
            callers_of(&index, "s"),
            vec!["src/app.test.ts:7 s (imported from src/lib/star.ts, re-exported by src/lib/index.ts)".to_string()]
        );
        // `export * as ns` binds a namespace; it is not followed, so `n` stays plain.
        assert_eq!(callers_of(&index, "n"), vec!["src/app.test.ts:9 n".to_string()]);
        // The default export of `widget.ts` is called `widget` there.
        assert_eq!(
            callers_of(&index, "widget"),
            vec!["src/app.test.ts:8 widget (imported as Widget from src/lib/widget.ts)".to_string()]
        );
        // Only the file that defines the name is changed: the test reaches it,
        // and the decoy that defines the same names does not.
        for changed in ["src/lib/y.ts", "src/lib/z.ts", "src/lib/star.ts", "src/lib/widget.ts"] {
            let hits = selected_by_call(&dir, &[changed]);
            assert_eq!(hits.len(), 1, "{changed}: {hits:?}");
            assert!(hits[0].2.contains(changed), "{changed}: {hits:?}");
        }
        let decoy = selected_by_call(&dir, &["src/decoy.ts"]);
        // `n()` is unresolved, so it matches the decoy by name: nothing else does.
        assert_eq!(decoy.len(), 1, "{decoy:?}");
        assert_eq!(decoy[0].2, "calls n defined in src/decoy.ts");
        // A change to the index file reaches the importer by the import rule.
        let by_index = selected(&dir, &["src/lib/index.ts"]);
        assert_eq!(by_index.len(), 1);
        assert_eq!(by_index[0].1, AffectedRule::ImportsChangedFile);
    }

    #[test]
    fn typescript_reexport_cycles_ambiguous_stars_and_unresolved_names_stay_plain() {
        let dir = workspace(&[
            ("lib/a.ts", "export * from \"./b\";\n"),
            ("lib/b.ts", "export * from \"./a\";\nexport { gone } from \"./a\";\n"),
            ("lib/one.ts", "export function dup() {}\n"),
            ("lib/two.ts", "export function dup() {}\n"),
            ("lib/both.ts", "export * from \"./one\";\nexport * from \"./two\";\n"),
            ("lib/pkg.ts", "export { ext } from \"external-package\";\n"),
            (
                "main.test.ts",
                "import { gone } from \"./lib/a\";\nimport { dup } from \"./lib/both\";\nimport { ext } from \"./lib/pkg\";\nimport { other } from \"external\";\n\ntest(\"plain\", () => {\n  gone();\n  dup();\n  ext();\n  other();\n});\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        for name in ["gone", "dup", "ext", "other"] {
            let hits = callers_of(&index, name);
            assert_eq!(hits.len(), 1, "{name}: {hits:?}");
            assert!(!hits[0].contains("imported"), "{name}: {hits:?}");
        }
        // Both stars define `dup`: either file still selects the test by name.
        assert_eq!(selected_by_call(&dir, &["lib/one.ts"]).len(), 1);
        assert_eq!(selected_by_call(&dir, &["lib/two.ts"]).len(), 1);
    }

    #[test]
    fn impact_follows_typescript_reexports_to_the_importers_of_the_directory() {
        let dir = workspace(&[
            ("src/lib/index.ts", "export { x } from \"./y\";\n"),
            ("src/lib/y.ts", "export function x() {}\n"),
            ("src/lib/extra.ts", "export function extra() {}\n"),
            ("src/app.ts", "import { x } from \"./lib\";\n\nx();\n"),
            ("src/viaindex.ts", "import * as lib from \"./lib/index\";\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut importers = impact(&index, "src/lib/y.ts");
        importers.sort();
        assert_eq!(
            importers,
            vec![
                "src/app.ts".to_string(),
                "src/lib/index.ts".to_string(),
                "src/viaindex.ts".to_string()
            ]
        );
        assert!(impact(&index, "src/lib/extra.ts").is_empty());
    }

    #[test]
    fn cached_index_keeps_named_imports_and_modules_like_a_fresh_one() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import f\n"),
            ("pkg/mod.py", "def f():\n    pass\n"),
            ("app.py", "from pkg import f\n\nf()\n"),
            ("src/lib.rs", "mod inner {\n    pub fn add() {}\n}\n"),
        ]);
        let mut cache = IndexCache::default();
        let first = index_path_cached(dir.path(), &mut cache).unwrap();
        let second = index_path_cached(dir.path(), &mut cache).unwrap();
        assert_eq!((second.parsed, second.reused), (0, 4));
        let fresh = index_path(dir.path()).unwrap();
        assert_eq!(second.index.named_imports, fresh.named_imports);
        assert_eq!(second.index.rust_modules, fresh.rust_modules);
        assert_eq!(first.index.named_imports, fresh.named_imports);
        assert_eq!(fresh.rust_modules.len(), 1);
        assert_eq!(callers_of(&second.index, "f"), callers_of(&fresh, "f"));
        assert!(callers_of(&fresh, "f")[0].contains("imported from pkg/mod.py"));
    }

    const RUST_PATHS_LIB: &str = "mod math;\nmod other;\nmod net;\n\nmod inner {\n    pub fn add(a: i32, b: i32) -> i32 {\n        a + b\n    }\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn uses_math() {\n        assert_eq!(math::add(1, 2), 3);\n    }\n\n    #[test]\n    fn uses_other() {\n        assert_eq!(other::add(1, 2), 3);\n    }\n\n    #[test]\n    fn uses_net() {\n        assert_eq!(net::add(1, 2), 3);\n    }\n\n    #[test]\n    fn uses_inner() {\n        assert_eq!(inner::add(1, 2), 3);\n    }\n\n    #[test]\n    fn uses_crate_path() {\n        assert_eq!(crate::other::add(1, 2), 3);\n    }\n}\n";

    fn rust_paths_workspace() -> tempfile::TempDir {
        workspace(&[
            ("src/lib.rs", RUST_PATHS_LIB),
            ("src/math.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/other.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
            ("src/net/mod.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"),
        ])
    }

    fn rust_names(hits: &[(String, AffectedRule, String)]) -> Vec<&str> {
        hits.iter().filter_map(|(name, _, _)| name.rsplit("::").next()).collect()
    }

    #[test]
    fn rust_path_qualifier_naming_a_module_file_selects_only_a_change_to_that_file() {
        let dir = rust_paths_workspace();
        let index = index_path(dir.path()).unwrap();
        assert_eq!(index.rust_modules.len(), 2);
        let math = selected_by_call(&dir, &["src/math.rs"]);
        assert_eq!(rust_names(&math), vec!["uses_math"], "{math:?}");
        assert_eq!(math[0].2, "calls add (path math::add) defined in src/math.rs");
        let other = selected_by_call(&dir, &["src/other.rs"]);
        assert_eq!(rust_names(&other), vec!["uses_other", "uses_crate_path"], "{other:?}");
        let net = selected_by_call(&dir, &["src/net/mod.rs"]);
        assert_eq!(rust_names(&net), vec!["uses_net"], "{net:?}");
        // An inline `mod inner { ... }` is the file it is written in: its call is
        // resolved to `src/lib.rs`, so no change above selects `uses_inner`.
        assert_eq!(
            callers_of(&index, "add"),
            vec![
                "src/lib.rs:17 add (path math::add, resolved to src/math.rs)".to_string(),
                "src/lib.rs:22 add (path other::add, resolved to src/other.rs)".to_string(),
                "src/lib.rs:27 add (path net::add, resolved to src/net/mod.rs)".to_string(),
                "src/lib.rs:32 add (path inner::add, resolved to src/lib.rs)".to_string(),
                "src/lib.rs:37 add (path crate::other::add, resolved to src/other.rs)".to_string(),
            ]
        );
    }

    #[test]
    fn rust_path_qualifier_that_does_not_name_exactly_one_defining_file_is_unchanged() {
        let dir = workspace(&[
            (
                "src/lib.rs",
                "mod both;\nmod forwarded;\nmod util;\n\npub struct Counter;\n\nimpl Counter {\n    pub fn add(&self) {}\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn ambiguous_module() {\n        both::add();\n    }\n\n    #[test]\n    fn forwarded_name() {\n        forwarded::add();\n    }\n\n    #[test]\n    fn a_type_qualifier() {\n        Counter::add(&Counter);\n    }\n\n    #[test]\n    fn super_in_an_inline_module() {\n        super::util::add();\n    }\n\n    #[test]\n    fn unknown_crate() {\n        elsewhere::add();\n    }\n}\n",
            ),
            // Both `both.rs` and `both/mod.rs` exist: not exactly one file.
            ("src/both.rs", "pub fn add() {}\n"),
            ("src/both/mod.rs", "pub fn add() {}\n"),
            // `forwarded` defines no `add`: it re-exports one, so that call is
            // followed to `util.rs` and is no longer a name-based match.
            ("src/forwarded.rs", "pub use crate::util::add;\n"),
            ("src/util.rs", "pub fn add() {}\n"),
            ("src/elsewhere_file.rs", "pub fn add() {}\n"),
        ]);
        // Each qualifier but `forwarded` is left to the name-based rule, which
        // matches a change to any file that defines `add`.
        let util = selected_by_call(&dir, &["src/util.rs"]);
        assert_eq!(
            rust_names(&util),
            vec![
                "ambiguous_module",
                "forwarded_name",
                "a_type_qualifier",
                "super_in_an_inline_module",
                "unknown_crate"
            ],
            "{util:?}"
        );
        let both = selected_by_call(&dir, &["src/both.rs"]);
        assert_eq!(both.len(), 4, "{both:?}");
        assert!(!rust_names(&both).contains(&"forwarded_name"));
        let index = index_path(dir.path()).unwrap();
        let resolved: Vec<String> = callers_of(&index, "add")
            .into_iter()
            .filter(|line| line.contains("resolved to"))
            .collect();
        assert_eq!(
            resolved,
            vec!["src/lib.rs:22 add (path forwarded::add, resolved to src/util.rs, re-exported by src/forwarded.rs)"
                .to_string()]
        );
    }

    #[test]
    fn rust_path_qualifier_follows_a_use_of_a_crate_path_and_super_and_self() {
        let dir = workspace(&[
            ("src/lib.rs", "mod a;\nmod other;\nmod checks;\n"),
            ("src/other.rs", "pub fn add() {}\n"),
            ("src/decoy.rs", "pub fn add() {}\n"),
            (
                "src/checks.rs",
                "use crate::other;\n\n#[test]\nfn through_use() {\n    other::add();\n}\n",
            ),
            ("src/a/mod.rs", "mod inner;\nmod sibling;\n"),
            ("src/a/sibling.rs", "pub fn add() {}\n"),
            (
                "src/a/inner.rs",
                "#[test]\nfn through_super() {\n    super::sibling::add();\n}\n\n#[test]\nfn through_self() {\n    self::deeper::add();\n}\n",
            ),
            ("src/a/inner/deeper.rs", "pub fn add() {}\n"),
            // Integration tests are their own crate: `crate::` is not `src/lib.rs`.
            ("tests/own.rs", "#[test]\nfn own() {\n    crate::other::add();\n}\n"),
        ]);
        let other = selected_by_call(&dir, &["src/other.rs"]);
        // `tests/own.rs` is not resolved, so the name-based rule matches it.
        assert_eq!(rust_names(&other), vec!["through_use", "own"], "{other:?}");
        let decoy = selected_by_call(&dir, &["src/decoy.rs"]);
        assert_eq!(rust_names(&decoy), vec!["own"], "{decoy:?}");
        let sibling = selected_by_call(&dir, &["src/a/sibling.rs"]);
        assert_eq!(rust_names(&sibling), vec!["through_super", "own"], "{sibling:?}");
        let deeper = selected_by_call(&dir, &["src/a/inner/deeper.rs"]);
        assert_eq!(rust_names(&deeper), vec!["through_self", "own"], "{deeper:?}");
    }

    fn sorted_names(hits: &[(String, AffectedRule, String)]) -> Vec<String> {
        let mut names: Vec<String> = hits
            .iter()
            .map(|(name, _, _)| name.rsplit("::").next().unwrap_or_default().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn rust_pub_use_renames_globs_aliases_and_path_attributes_resolve_to_the_defining_file() {
        let dir = workspace(&[
            ("src/lib.rs", "mod a;\nmod b;\nmod c;\n#[path = \"extra/odd.rs\"]\nmod odd;\nmod facade;\nmod app;\n"),
            ("src/a.rs", "pub fn alpha() {}\n"),
            ("src/b.rs", "pub fn beta() {}\n"),
            ("src/c.rs", "pub fn delta() {}\n"),
            ("src/extra/odd.rs", "pub fn odd_one() {}\n"),
            (
                "src/facade.rs",
                "pub use crate::a::alpha;\npub use crate::b::beta as bee;\npub use crate::c::*;\npub use crate::odd::odd_one;\n",
            ),
            // Same names, never reached by a `use` below.
            (
                "src/decoy.rs",
                "pub fn alpha() {}\npub fn beta() {}\npub fn delta() {}\npub fn odd_one() {}\n",
            ),
            (
                "src/app.rs",
                "use crate::facade::alpha;\nuse crate::facade::bee as renamed;\nuse crate::facade::*;\nuse crate::a as aa;\nuse crate::facade;\n\n#[test]\nfn t_named() {\n    alpha();\n}\n#[test]\nfn t_rename() {\n    renamed();\n}\n#[test]\nfn t_glob() {\n    delta();\n}\n#[test]\nfn t_path_attr() {\n    odd_one();\n}\n#[test]\nfn t_module_alias() {\n    aa::alpha();\n}\n#[test]\nfn t_module_path() {\n    facade::alpha();\n}\n",
            ),
        ]);
        let by_call = |file: &str| sorted_names(&selected_by_call(&dir, &[file]));
        assert_eq!(by_call("src/a.rs"), ["t_module_alias", "t_module_path", "t_named"]);
        assert_eq!(by_call("src/b.rs"), ["t_rename"]);
        assert_eq!(by_call("src/c.rs"), ["t_glob"]);
        assert_eq!(by_call("src/extra/odd.rs"), ["t_path_attr"]);
        assert!(by_call("src/decoy.rs").is_empty());
        let index = index_path(dir.path()).unwrap();
        let mut alpha = callers_of(&index, "alpha");
        alpha.sort();
        assert_eq!(
            alpha,
            [
                "src/app.rs:25 alpha (path aa::alpha, resolved to src/a.rs)",
                "src/app.rs:29 alpha (path facade::alpha, resolved to src/a.rs, re-exported by src/facade.rs)",
                "src/app.rs:9 alpha (imported from src/a.rs, re-exported by src/facade.rs)",
            ]
        );
        // The call is `renamed()`; `src/b.rs` defines it as `beta`.
        assert_eq!(
            callers_of(&index, "beta"),
            ["src/app.rs:13 beta (imported as renamed from src/b.rs)"]
        );
    }

    #[test]
    fn rust_use_loops_and_ambiguous_globs_stay_name_based() {
        let dir = workspace(&[
            ("src/lib.rs", "mod x;\nmod y;\nmod p;\nmod q;\nmod glob;\nmod app;\nmod real;\n"),
            ("src/x.rs", "pub use crate::y::f;\n"),
            ("src/y.rs", "pub use crate::x::f;\n"),
            ("src/real.rs", "pub fn f() {}\n"),
            ("src/p.rs", "pub fn g() {}\n"),
            ("src/q.rs", "pub fn g() {}\n"),
            ("src/glob.rs", "pub use crate::p::*;\npub use crate::q::*;\n"),
            ("src/app.rs", "use crate::x::f;\nuse crate::glob::g;\n\n#[test]\nfn run() {\n    f();\n    g();\n}\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        // The two re-exports only forward each other: nothing defines `f` there.
        assert_eq!(callers_of(&index, "f"), ["src/app.rs:6 f"]);
        // Both globs define `g`: ambiguous, so no file is named.
        assert_eq!(callers_of(&index, "g"), ["src/app.rs:7 g"]);
        assert_eq!(sorted_names(&selected_by_call(&dir, &["src/p.rs"])), ["run"]);
        assert_eq!(sorted_names(&selected_by_call(&dir, &["src/q.rs"])), ["run"]);
    }

    #[test]
    fn python_all_decides_what_a_star_import_forwards() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .a import *\nfrom .b import *\n"),
            (
                "pkg/a.py",
                "__all__ = [\"fa\", \"_hid\"]\n__all__ += [\"nothing\"]\n\ndef fa():\n    pass\n\ndef fa2():\n    pass\n\ndef _hid():\n    pass\n",
            ),
            ("pkg/b.py", "__all__ = (\"fb\",)\n\ndef fb():\n    pass\n\ndef fa():\n    pass\n"),
            ("app.py", "from pkg import fa, fb, _hid, fa2\n\nfa()\nfb()\n_hid()\nfa2()\n"),
            ("app2.py", "from pkg import *\n\nfb()\n"),
            ("pkg2/__init__.py", "from .a2 import *\n"),
            (
                "pkg2/a2.py",
                "__all__ = base.__all__ + [\"fz\"]\n\ndef fz():\n    pass\n\ndef other():\n    pass\n",
            ),
            ("app3.py", "from pkg2 import fz, other\n\nfz()\nother()\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let all = |file: &str| index.python_all.iter().find(|all| all.file == file).unwrap();
        assert_eq!(all("pkg/a.py").names, ["_hid", "fa", "nothing"]);
        assert!(all("pkg/a.py").complete);
        assert!(!all("pkg2/a2.py").complete);
        // `pkg/b.py` also defines `fa`, but does not list it.
        assert_eq!(
            callers_of(&index, "fa"),
            ["app.py:3 fa (imported from pkg/a.py, re-exported by pkg/__init__.py)"]
        );
        assert_eq!(
            callers_of(&index, "_hid"),
            ["app.py:5 _hid (imported from pkg/a.py, re-exported by pkg/__init__.py)"]
        );
        // Defined in `pkg/a.py` but not listed in its `__all__`.
        assert_eq!(callers_of(&index, "fa2"), ["app.py:6 fa2"]);
        let mut fb = callers_of(&index, "fb");
        fb.sort();
        assert_eq!(
            fb,
            [
                "app.py:4 fb (imported from pkg/b.py, re-exported by pkg/__init__.py)",
                "app2.py:3 fb (imported from pkg/b.py, re-exported by pkg/__init__.py)",
            ]
        );
        // An `__all__` that is not all literals proves what it lists and
        // nothing else.
        assert_eq!(
            callers_of(&index, "fz"),
            ["app3.py:3 fz (imported from pkg2/a2.py, re-exported by pkg2/__init__.py)"]
        );
        assert_eq!(callers_of(&index, "other"), ["app3.py:4 other"]);
    }

    #[test]
    fn impact_follows_only_the_name_an_import_takes_and_an_unresolved_import_reaches_nothing() {
        let dir = workspace(&[
            ("pkg/__init__.py", "from .mod import f\nfrom .other import g\n"),
            ("pkg/mod.py", "def f():\n    pass\n"),
            ("pkg/other.py", "def g():\n    pass\n"),
            ("app_f.py", "from pkg import f\n"),
            ("app_g.py", "from pkg import g\n"),
            ("plain.py", "import pkg\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut importers = impact(&index, "pkg/mod.py");
        importers.sort();
        // `app_g.py` takes only `g`, which `pkg/other.py` defines; `plain.py`
        // imports the whole package, so no name narrows it.
        assert_eq!(importers, ["app_f.py", "pkg/__init__.py", "plain.py"]);

        let dir = workspace(&[
            ("src/lib.rs", "mod util;\nmod facade;\nmod other;\nmod app;\nmod near;\nmod ext;\n"),
            ("src/util.rs", "pub fn helper() {}\n"),
            ("src/facade.rs", "pub use crate::util::helper;\n"),
            ("src/other.rs", "pub fn util_helper() {}\n"),
            ("src/app.rs", "use crate::facade::helper;\n"),
            ("src/near.rs", "use crate::other::util_helper;\n"),
            ("src/ext.rs", "use external::util::Thing;\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut importers = impact(&index, "src/util.rs");
        importers.sort();
        // `near.rs` names `util` in its text but resolves to `other.rs`, and
        // `ext.rs` names a crate outside the workspace, so neither is selected.
        assert_eq!(importers, ["src/app.rs", "src/facade.rs"]);
        assert_eq!(impact(&index, "src/facade.rs"), ["src/app.rs"]);
        assert_eq!(impact(&index, "src/other.rs"), ["src/near.rs"]);
    }

    #[test]
    fn a_use_that_starts_with_a_workspace_crate_name_reaches_that_crates_files() {
        let dir = workspace(&[
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
            ("crates/my-lib/Cargo.toml", "[package]\nname = \"my-lib\"\n"),
            ("crates/my-lib/src/lib.rs", "pub mod shapes;\npub mod extra;\n"),
            ("crates/my-lib/src/shapes.rs", "pub fn area() {}\n"),
            ("crates/my-lib/src/extra.rs", "pub fn other() {}\n"),
            ("crates/app/Cargo.toml", "[package]\nname = \"app\"\n"),
            ("crates/app/src/main.rs", "use my_lib::shapes::area;\nfn main() { area(); }\n"),
            ("crates/app/src/own.rs", "use my_lib::extra;\n"),
            // Names the crate `serde`, which is not in the workspace.
            ("crates/app/src/ext.rs", "use serde::shapes::Thing;\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(impact(&index, "crates/my-lib/src/shapes.rs"), ["crates/app/src/main.rs"]);
        assert_eq!(impact(&index, "crates/my-lib/src/extra.rs"), ["crates/app/src/own.rs"]);
        // `use my_lib::...` names no module of `lib.rs` itself, only the crate.
        assert!(impact(&index, "crates/my-lib/src/lib.rs")
            .iter()
            .all(|from| from.ends_with(".rs")));
        // A `mod my_lib;` of the file shadows the crate, and a name two manifests
        // share is not a crate.
        let shadowed = workspace(&[
            ("Cargo.toml", "[package]\nname = \"one\"\n[lib]\nname = \"dup\"\n"),
            ("src/lib.rs", "mod dup;\nmod user;\n"),
            ("src/dup.rs", "pub fn f() {}\n"),
            ("src/user.rs", "use dup::f;\n"),
            ("two/Cargo.toml", "[package]\nname = \"dup\"\n"),
            ("two/src/lib.rs", "pub fn f() {}\n"),
        ]);
        let index = index_path(shadowed.path()).unwrap();
        assert!(impact(&index, "two/src/lib.rs").is_empty());
    }

    #[test]
    fn only_an_import_the_index_did_not_read_as_a_module_edge_falls_back_to_the_stem() {
        let dir = workspace(&[
            ("web/util.ts", "export const x = 1;\n"),
            ("web/libx.ts", "export const y = 1;\n"),
            ("web/lib.ts", "export const z = 1;\n"),
            // A side-effect import is read as an edge to the module it names.
            ("web/side.ts", "import \"./util\";\n"),
            // The module resolves to `web/libx.ts`, not `web/lib.ts`, and a
            // package that resolves to nothing is external.
            (
                "web/named.ts",
                "import { y } from \"./libx\";\nimport { q } from \"lib-external\";\n",
            ),
            // A side-effect import of a package: external, so it reaches no file
            // whose stem its text happens to contain.
            ("web/pkg.ts", "import \"lib-util-polyfill\";\nimport \"./missing-lib\";\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        assert_eq!(impact(&index, "web/util.ts"), ["web/side.ts"]);
        assert_eq!(impact(&index, "web/libx.ts"), ["web/named.ts"]);
        assert!(impact(&index, "web/lib.ts").is_empty());
        // The edges are named imports of kind SideEffect, with no local and no name.
        let mut side: Vec<_> = index
            .named_imports
            .iter()
            .filter(|import| import.kind == super::NamedKind::SideEffect)
            .map(|import| (import.file.as_str(), import.spec.as_str(), import.resolved.as_deref()))
            .collect();
        // The order files are walked in is not defined. A stable sort by file
        // keeps each file's imports in source order.
        side.sort_by_key(|(file, ..)| *file);
        assert_eq!(
            side,
            [
                ("web/pkg.ts", "lib-util-polyfill", None),
                ("web/pkg.ts", "./missing-lib", None),
                ("web/side.ts", "./util", Some("web/util.ts")),
            ]
        );
        assert!(index
            .named_imports
            .iter()
            .all(|import| import.kind != super::NamedKind::SideEffect
                || (import.local.is_none() && import.name.is_empty())));
    }

    #[test]
    fn a_dynamic_import_with_a_string_literal_is_a_module_edge_that_callers_and_impact_follow() {
        let dir = workspace(&[
            ("web/util.ts", "export function f() {}\nexport function g() {}\n"),
            ("web/other.ts", "export function f() {}\n"),
            (
                "web/ns.ts",
                "export async function run() {\n  const m = await import(\"./util\");\n  m.f();\n}\n",
            ),
            (
                "web/named.ts",
                "export async function run() {\n  const { f: h, g } = await import(\"./util\");\n  h();\n  g();\n}\n",
            ),
            ("web/lazy.ts", "export const load = () => import(\"./util\").then((m) => m.g());\n"),
            (
                "web/computed.ts",
                "export const a = (n: string) => import(n);\nexport const b = () => import(`./util`);\nexport const c = () => import(\"lodash\");\n",
            ),
            (
                "web/util.test.ts",
                "test(\"loads\", async () => {\n  await import(\"./util\");\n});\n",
            ),
        ]);
        let index = index_path(dir.path()).unwrap();
        // `m` binds the module like `import * as m`, so `m.f()` reaches util.ts and
        // not the other file that also defines `f`; so do the destructured names.
        assert_eq!(resolved_binding(&index, "web/ns.ts", "m"), Some("web/util.ts".into()));
        let callers = callers_of(&index, "f");
        assert!(
            callers
                .iter()
                .any(|hit| hit.starts_with("web/ns.ts:3 f") && hit.contains("web/util.ts")),
            "{callers:?}"
        );
        assert!(
            callers
                .iter()
                .any(|hit| hit.starts_with("web/named.ts:3 f") && hit.contains("web/util.ts")),
            "{callers:?}"
        );
        assert!(callers.iter().all(|hit| !hit.contains("web/other.ts")), "{callers:?}");
        let callers = callers_of(&index, "g");
        assert!(
            callers
                .iter()
                .any(|hit| hit.starts_with("web/named.ts:4 g") && hit.contains("web/util.ts")),
            "{callers:?}"
        );
        // Every file that imports util.ts dynamically is in its impact; other.ts has none.
        let mut reached = impact(&index, "web/util.ts");
        reached.sort();
        assert_eq!(reached, ["web/lazy.ts", "web/named.ts", "web/ns.ts", "web/util.test.ts"]);
        assert!(impact(&index, "web/other.ts").is_empty());
        let tests = selected(&dir, &["web/util.ts"]);
        assert!(tests.iter().any(|(name, ..)| name.starts_with("web/util.test.ts")), "{tests:?}");
        // The unbound uses are module edges; a computed or template specifier is not
        // read, and a package stays external.
        let mut edges: Vec<_> = index
            .named_imports
            .iter()
            .filter(|import| import.kind == super::NamedKind::SideEffect)
            .map(|import| (import.file.as_str(), import.spec.as_str(), import.resolved.as_deref()))
            .collect();
        edges.sort_by_key(|(file, ..)| *file);
        assert_eq!(
            edges,
            [
                ("web/computed.ts", "lodash", None),
                ("web/lazy.ts", "./util", Some("web/util.ts")),
                ("web/util.test.ts", "./util", Some("web/util.ts")),
            ]
        );
        assert!(index
            .imports
            .iter()
            .any(|edge| edge.from == "web/lazy.ts" && edge.target == "import(\"./util\")"));
    }

    #[test]
    fn a_side_effect_import_of_a_directory_reaches_the_files_it_forwards() {
        let dir = workspace(&[
            ("web/dir/index.ts", "export * from \"./a\";\nexport { b } from \"./b\";\n"),
            ("web/dir/a.ts", "export const a = 1;\n"),
            ("web/dir/b.ts", "export const b = 1;\n"),
            ("web/dir/c.ts", "export const c = 1;\n"),
            ("web/app.tsx", "import \"./dir\";\nexport const app = 1;\n"),
            ("web/call.ts", "import \"./dir\";\nfunction run() { a(); }\n"),
        ]);
        let index = index_path(dir.path()).unwrap();
        let mut a = impact(&index, "web/dir/a.ts");
        a.sort();
        assert_eq!(a, ["web/app.tsx", "web/call.ts", "web/dir/index.ts"]);
        let mut forwarded = impact(&index, "web/dir/index.ts");
        forwarded.sort();
        assert_eq!(forwarded, ["web/app.tsx", "web/call.ts"]);
        // A file the directory does not forward is not reached, and the side-effect
        // import binds nothing, so a bare `a()` in `call.ts` is not linked to `a.ts`.
        assert!(impact(&index, "web/dir/c.ts").is_empty());
        assert!(callers_of(&index, "a")
            .iter()
            .all(|hit| !hit.starts_with("web/call.ts") || !hit.contains("web/dir/a.ts")));
    }
}
