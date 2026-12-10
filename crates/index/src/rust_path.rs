//! Which indexed file a Rust path names.
//!
//! `other::add()` has the qualifier `other`. When that is a module of the
//! calling file's crate, written as `other.rs`, `other/mod.rs`, an inline
//! `mod other { ... }`, a `mod other;` with `#[path = "..."]`, or a name a `use`
//! brings in (`use a::b as other;`), the call reaches that one file, and a
//! change to another file that also defines `add` does not touch it. This is a
//! read of file names, `mod` declarations and `use` paths. It does not follow
//! `pub use` re-exports: the linker does that, from the file this returns.

use std::collections::{HashMap, HashSet};

use crate::rust_use::{RustModDecl, RustUse};
use crate::{directory_of, in_directory, CodeIndex, Symbol};

/// Directory names under which a file is a separate crate root (a binary, an
/// integration test, an example or a benchmark), so `crate::` is not the
/// nearest `lib.rs` or `main.rs`.
const OWN_CRATE_DIRECTORIES: [&str; 4] = ["bin", "tests", "examples", "benches"];

/// How many `use` aliases one path may pass through.
const MAX_ALIAS_DEPTH: usize = 3;

pub(crate) struct RustPaths<'a> {
    files: HashSet<&'a str>,
    /// Inline modules per file: name, first line, last line.
    inline: HashMap<&'a str, Vec<(&'a str, u32, u32)>>,
    /// The named (not glob) `use` leaves of each file.
    uses: HashMap<&'a str, Vec<&'a RustUse>>,
    /// `mod name;` declarations per file.
    decls: HashMap<&'a str, Vec<&'a RustModDecl>>,
    /// The library file of each crate named by exactly one `Cargo.toml`.
    crates: HashMap<&'a str, &'a str>,
}

impl<'a> RustPaths<'a> {
    pub(crate) fn new(index: &'a CodeIndex) -> Self {
        let mut inline: HashMap<&str, Vec<(&str, u32, u32)>> = HashMap::new();
        for module in &index.rust_modules {
            inline.entry(module.file.as_str()).or_default().push((
                module.name.as_str(),
                module.line,
                module.end_line,
            ));
        }
        let mut uses: HashMap<&str, Vec<&RustUse>> = HashMap::new();
        for item in index.rust_uses.iter().filter(|item| !item.glob) {
            uses.entry(item.file.as_str()).or_default().push(item);
        }
        let mut decls: HashMap<&str, Vec<&RustModDecl>> = HashMap::new();
        for decl in &index.rust_mod_decls {
            decls.entry(decl.file.as_str()).or_default().push(decl);
        }
        let mut crates: HashMap<&str, Option<&str>> = HashMap::new();
        for item in &index.rust_crates {
            crates
                .entry(item.name.as_str())
                .and_modify(|root| *root = None)
                .or_insert(Some(item.root.as_str()));
        }
        let crates = crates.into_iter().filter_map(|(name, root)| Some((name, root?))).collect();
        Self {
            files: index.files.iter().map(String::as_str).collect(),
            inline,
            uses,
            decls,
            crates,
        }
    }

    /// The one indexed file the qualifier of `call` names, or [`None`] when it
    /// does not name exactly one: the qualifier is a type, a crate, or more than
    /// one file matches.
    ///
    /// A plain first segment is read as a child module of the calling file, the
    /// way `use super::*` in an inline `mod tests` sees it, or as a name the file
    /// brings in with `use`. `crate::` is the nearest ancestor directory with a
    /// `lib.rs` or `main.rs`; `self::` and `super::` are not read inside an
    /// inline module, because which module they mean depends on the nesting.
    pub(crate) fn module_file(&self, call: &'a Symbol, qualifier: &str) -> Option<&'a str> {
        let segments: Vec<&str> = qualifier.split("::").collect();
        self.resolve(call.path.as_str(), self.nested(call.path.as_str(), call.line), &segments, 0)
    }

    /// The file of the module a `use` path names (the path without its leaf).
    pub(crate) fn path_file(
        &self,
        file: &'a str,
        nested: bool,
        segments: &[&str],
    ) -> Option<&'a str> {
        self.resolve(file, nested, segments, 0)
    }

    fn nested(&self, file: &str, line: u32) -> bool {
        self.inline.get(file).is_some_and(|modules| {
            modules.iter().any(|(_, start, end)| (*start..=*end).contains(&line))
        })
    }

    fn resolve(
        &self,
        file: &'a str,
        nested: bool,
        segments: &[&str],
        depth: usize,
    ) -> Option<&'a str> {
        if segments.is_empty() || segments.iter().any(|segment| segment.is_empty()) {
            return None;
        }
        let first = segments[0];
        // The directory the next child module is looked up in, and the file of
        // the module reached so far (none while only directories were walked).
        let (mut directory, mut current, rest): (String, Option<&'a str>, &[&str]) = match first {
            "crate" => {
                let (root, root_file) = self.crate_root(file)?;
                (root, root_file, &segments[1..])
            }
            "self" if !nested => (own_directory(file), Some(file), &segments[1..]),
            "super" if !nested => {
                let directory = super_directory(file)?;
                let parent = self.module_file_in(&directory);
                (directory, parent, &segments[1..])
            }
            "self" | "super" => return None,
            // A crate named in the path, when the file has no module or `use`
            // of that name (which would shadow it).
            _ if !self.names_local(file, first) => {
                let root = self.crates.get(first).and_then(|root| self.files.get(root).copied());
                match root {
                    Some(root) => (own_directory(root), Some(root), &segments[1..]),
                    None => (own_directory(file), Some(file), segments),
                }
            }
            _ => (own_directory(file), Some(file), segments),
        };
        if rest.is_empty() {
            return current;
        }
        if !matches!(first, "crate" | "super") {
            let modules = self.inline.get(file);
            let inline = |name: &str| {
                modules.is_some_and(|modules| modules.iter().any(|(known, _, _)| *known == name))
            };
            if inline(rest[0]) {
                return rest.iter().all(|name| inline(name)).then_some(file);
            }
        }
        for (position, name) in rest.iter().enumerate() {
            let last = position + 1 == rest.len();
            let declared = current.and_then(|owner| {
                let decl = self
                    .decls
                    .get(owner)?
                    .iter()
                    .find(|decl| decl.name == *name && decl.path_attr.is_some())?;
                let path = in_directory(directory_of(owner), decl.path_attr.as_deref()?);
                self.files.get(path.as_str()).copied()
            });
            let found: Vec<&'a str> = [format!("{name}.rs"), format!("{name}/mod.rs")]
                .iter()
                .filter_map(|candidate| {
                    self.files.get(in_directory(&directory, candidate).as_str()).copied()
                })
                .collect();
            match (declared, found.as_slice()) {
                (Some(next), _) | (None, &[next]) => {
                    directory = own_directory(next);
                    current = Some(next);
                }
                (None, []) => {
                    if let Some(aliased) = self.via_use(file, nested, first, rest, position, depth)
                    {
                        return Some(aliased);
                    }
                    if last {
                        return None;
                    }
                    directory = in_directory(&directory, name);
                    current = None;
                }
                _ => return None,
            }
        }
        current
    }

    /// Whether `file` has a child module, an inline module or a `use` called
    /// `name`, so a path that starts with it means that and not a crate.
    fn names_local(&self, file: &str, name: &str) -> bool {
        let directory = own_directory(file);
        self.inline
            .get(file)
            .is_some_and(|modules| modules.iter().any(|(known, _, _)| *known == name))
            || self
                .uses
                .get(file)
                .is_some_and(|uses| uses.iter().any(|item| item.local.as_deref() == Some(name)))
            || self.decls.get(file).is_some_and(|decls| decls.iter().any(|decl| decl.name == name))
            || [format!("{name}.rs"), format!("{name}/mod.rs")]
                .iter()
                .any(|candidate| self.files.contains(in_directory(&directory, candidate).as_str()))
    }

    /// `first::...` where `first` is brought in by exactly one `use` of `file`:
    /// the path of that `use` followed by the rest of the segments.
    fn via_use(
        &self,
        file: &'a str,
        nested: bool,
        first: &str,
        rest: &[&str],
        position: usize,
        depth: usize,
    ) -> Option<&'a str> {
        if position != 0 || depth >= MAX_ALIAS_DEPTH || matches!(first, "crate" | "self" | "super")
        {
            return None;
        }
        let mut targets: Vec<&Vec<String>> = self
            .uses
            .get(file)?
            .iter()
            .filter(|item| item.local.as_deref() == Some(first))
            .map(|item| &item.path)
            .collect();
        targets.sort_unstable();
        targets.dedup();
        let [target] = targets.as_slice() else {
            return None;
        };
        let qualified: Vec<&str> =
            target.iter().map(String::as_str).chain(rest[1..].iter().copied()).collect();
        self.resolve(file, nested, &qualified, depth + 1)
    }

    /// The one file in `directory` that can be the module whose children live
    /// there: `mod.rs`, `lib.rs` or `main.rs`.
    fn module_file_in(&self, directory: &str) -> Option<&'a str> {
        let found: Vec<&'a str> = ["mod.rs", "lib.rs", "main.rs"]
            .iter()
            .filter_map(|name| self.files.get(in_directory(directory, name).as_str()).copied())
            .collect();
        match found.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    }

    /// The directory of the nearest `lib.rs` or `main.rs` at or above `file`,
    /// and that root file when exactly one of the two exists there.
    fn crate_root(&self, file: &str) -> Option<(String, Option<&'a str>)> {
        let mut directory = directory_of(file);
        if directory.split('/').any(|part| OWN_CRATE_DIRECTORIES.contains(&part)) {
            return None;
        }
        loop {
            let roots: Vec<&'a str> = ["lib.rs", "main.rs"]
                .iter()
                .filter_map(|name| self.files.get(in_directory(directory, name).as_str()).copied())
                .collect();
            if !roots.is_empty() {
                let only = if let [only] = roots.as_slice() { Some(*only) } else { None };
                return Some((directory.to_string(), only));
            }
            if directory.is_empty() {
                return None;
            }
            directory = directory_of(directory);
        }
    }
}

fn file_name(file: &str) -> &str {
    file.rsplit_once('/').map_or(file, |(_, name)| name)
}

/// The directory a file's child modules are written in: `src/` for `lib.rs`,
/// `main.rs` and `mod.rs`, and `src/math/` for `src/math.rs`.
fn own_directory(file: &str) -> String {
    match file_name(file) {
        "lib.rs" | "main.rs" | "mod.rs" => directory_of(file).to_string(),
        _ => file.strip_suffix(".rs").unwrap_or(file).to_string(),
    }
}

/// The directory the parent module's children are written in. A crate root has
/// no parent.
fn super_directory(file: &str) -> Option<String> {
    match file_name(file) {
        "lib.rs" | "main.rs" => None,
        "mod.rs" => Some(directory_of(directory_of(file)).to_string()),
        _ => Some(directory_of(file).to_string()),
    }
}
