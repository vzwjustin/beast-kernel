//! Which indexed file a Rust path qualifier names.
//!
//! `other::add()` has the qualifier `other`. When that is a module of the
//! calling file's crate, written as `other.rs`, `other/mod.rs` or an inline
//! `mod other { ... }`, the call reaches that one file, and a change to another
//! file that also defines `add` does not touch it. This is a read of file names
//! and `mod` blocks, not name resolution: it follows no `use` rename, no
//! `#[path]` attribute and no `pub use` re-export.

use std::collections::{HashMap, HashSet};

use crate::{directory_of, in_directory, CodeIndex, Symbol};

/// Directory names under which a file is a separate crate root (a binary, an
/// integration test, an example or a benchmark), so `crate::` is not the
/// nearest `lib.rs` or `main.rs`.
const OWN_CRATE_DIRECTORIES: [&str; 4] = ["bin", "tests", "examples", "benches"];

pub(crate) struct RustPaths<'a> {
    files: HashSet<&'a str>,
    /// Inline modules per file: name, first line, last line.
    inline: HashMap<&'a str, Vec<(&'a str, u32, u32)>>,
    /// The `crate::` paths each file brings in with a plain `use`.
    uses: HashMap<&'a str, Vec<&'a str>>,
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
        let mut uses: HashMap<&str, Vec<&str>> = HashMap::new();
        for edge in &index.imports {
            let target = edge.target.as_str();
            let plain = target.starts_with("crate::")
                && target.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == ':');
            if edge.from.ends_with(".rs") && plain {
                uses.entry(edge.from.as_str()).or_default().push(target);
            }
        }
        Self { files: index.files.iter().map(String::as_str).collect(), inline, uses }
    }

    /// The one indexed file the qualifier of `call` names, or [`None`] when it
    /// does not name exactly one: the qualifier is a type, a crate, a module
    /// brought in under another name, or more than one file matches.
    ///
    /// A plain first segment is read as a child module of the calling file, the
    /// way `use super::*` in an inline `mod tests` sees it, or as the target of
    /// a `use crate::path::name;` of that file. `crate::` is the nearest
    /// ancestor directory with a `lib.rs` or `main.rs`; `self::` and `super::`
    /// are not read inside an inline module, because which module they mean
    /// depends on the nesting.
    pub(crate) fn module_file(&self, call: &'a Symbol, qualifier: &str) -> Option<&'a str> {
        self.resolve(call.path.as_str(), call.line, qualifier, true)
    }

    fn resolve(&self, file: &'a str, line: u32, qualifier: &str, via_use: bool) -> Option<&'a str> {
        let segments: Vec<&str> = qualifier.split("::").collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return None;
        }
        let nested = self.inline.get(file).is_some_and(|modules| {
            modules.iter().any(|(_, start, end)| (*start..=*end).contains(&line))
        });
        let first = segments[0];
        let (base, rest): (String, &[&str]) = match first {
            "crate" => (self.crate_root(file)?, &segments[1..]),
            "self" if !nested => (own_directory(file), &segments[1..]),
            "super" if !nested => (super_directory(file)?, &segments[1..]),
            "self" | "super" => return None,
            _ => (own_directory(file), &segments[..]),
        };
        let (last, parents) = rest.split_last()?;
        let in_this_file = !matches!(first, "crate" | "super");
        if in_this_file {
            let modules = self.inline.get(file);
            let inline = |name: &str| {
                modules.is_some_and(|modules| modules.iter().any(|(known, _, _)| *known == name))
            };
            if inline(rest[0]) {
                return rest.iter().all(|name| inline(name)).then_some(file);
            }
        }
        let directory = parents.iter().fold(base, |directory, name| join(&directory, name));
        let found: Vec<&'a str> = [format!("{last}.rs"), format!("{last}/mod.rs")]
            .iter()
            .filter_map(|name| self.files.get(join(&directory, name).as_str()).copied())
            .collect();
        match found.as_slice() {
            [only] => return Some(*only),
            [] => {}
            _ => return None,
        }
        if !(via_use && !matches!(first, "crate" | "self" | "super")) {
            return None;
        }
        let suffix = format!("::{first}");
        let mut targets: Vec<&str> = self
            .uses
            .get(file)?
            .iter()
            .copied()
            .filter(|target| target.ends_with(suffix.as_str()))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        let [target] = targets.as_slice() else {
            return None;
        };
        let qualified = std::iter::once(*target)
            .chain(segments[1..].iter().copied())
            .collect::<Vec<_>>()
            .join("::");
        self.resolve(file, line, &qualified, false)
    }

    /// The directory of the nearest `lib.rs` or `main.rs` at or above `file`.
    fn crate_root(&self, file: &str) -> Option<String> {
        let mut directory = directory_of(file);
        if directory.split('/').any(|part| OWN_CRATE_DIRECTORIES.contains(&part)) {
            return None;
        }
        loop {
            let has_root = ["lib.rs", "main.rs"]
                .iter()
                .any(|name| self.files.contains(in_directory(directory, name).as_str()));
            if has_root {
                return Some(directory.to_string());
            }
            if directory.is_empty() {
                return None;
            }
            directory = directory_of(directory);
        }
    }
}

fn join(directory: &str, name: &str) -> String {
    in_directory(directory, name)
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
