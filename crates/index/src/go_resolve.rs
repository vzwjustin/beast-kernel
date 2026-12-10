//! Go import resolution: which indexed `.go` files an import path names.
//!
//! The module path of each `go.mod` maps its import paths to directories. A
//! `replace` directive (in a `go.mod`, or in a `go.work`) redirects a module
//! path to a directory of the repository, or to another indexed module. A
//! `go.work` that lists a module in `use` puts it in a workspace: an importer in
//! the workspace resolves through the workspace's modules and replacements only.
//! A `//go:build` line leaves a file out of its package when the constraint is
//! off with no build tags set.
//!
//! Not read: vendoring, a replacement that is a version of an external module,
//! a `replace` that names a version (it is applied to every version), the
//! `// +build` form, `_GOOS` and `_GOARCH` file name suffixes, and `-tags`. A
//! constraint that depends on the target (`linux`, `amd64`, `cgo`, `unix`,
//! `go1.N`) is read as true.

use std::collections::HashSet;

use crate::rust_cfg::Tri;
use crate::{directory_of, normalized_path, CodeIndex};

/// A `replace old => new` directive: `old` is a module path, `new` a directory
/// (`./x`, `../x`) or another module path. `dir` is the directory of the file
/// that holds it, relative to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoReplace {
    pub dir: String,
    pub old: String,
    pub new: String,
}

/// A `go.mod` found while indexing: the directory it is in (relative to the
/// root, `""` for the root), the module path of its `module` line, and its
/// `replace` directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoModule {
    pub dir: String,
    pub path: String,
    pub replaces: Vec<GoReplace>,
}

/// A `go.work` found while indexing: its directory, the module directories its
/// `use` lines list (relative to the root), and its `replace` directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoWork {
    pub dir: String,
    pub uses: Vec<String>,
    pub replaces: Vec<GoReplace>,
}

/// The `//go:build` expression of a `.go` file that has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoBuild {
    pub file: String,
    pub constraint: String,
}

/// The directives of a `go.mod` or `go.work`: each verb with its words, a block
/// `verb ( ... )` giving one directive per line. Comments are dropped.
fn directives(text: &str) -> Vec<(String, Vec<String>)> {
    let words = |line: &str| -> Vec<String> {
        line.split_whitespace()
            .map(|word| word.trim_matches(|ch| ch == '"' || ch == '`').to_string())
            .collect()
    };
    let mut found = Vec::new();
    let mut block: Option<String> = None;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(verb) = &block {
            if line == ")" {
                block = None;
            } else {
                found.push((verb.clone(), words(line)));
            }
            continue;
        }
        let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if rest.trim() == "(" {
            block = Some(verb.to_string());
        } else {
            found.push((verb.to_string(), words(rest)));
        }
    }
    found
}

fn replaces(dir: &str, directives: &[(String, Vec<String>)]) -> Vec<GoReplace> {
    directives
        .iter()
        .filter(|(verb, _)| verb == "replace")
        .filter_map(|(_, words)| {
            let arrow = words.iter().position(|word| word == "=>")?;
            Some(GoReplace {
                dir: dir.to_string(),
                old: words.first().filter(|_| arrow > 0)?.clone(),
                new: words.get(arrow + 1)?.clone(),
            })
        })
        .collect()
}

/// The module of a `go.mod`'s `module` line, in the directory of `file`.
pub(crate) fn go_module(file: &str, text: &str) -> Option<GoModule> {
    let directives = directives(text);
    let path = directives
        .iter()
        .find(|(verb, words)| verb == "module" && !words.is_empty())
        .map(|(_, words)| words[0].clone())?;
    let dir = directory_of(file);
    Some(GoModule { dir: dir.to_string(), path, replaces: replaces(dir, &directives) })
}

/// A `go.work` in the directory of `file`.
pub(crate) fn go_work(file: &str, text: &str) -> GoWork {
    let directives = directives(text);
    let dir = directory_of(file);
    let uses = directives
        .iter()
        .filter(|(verb, _)| verb == "use")
        .filter_map(|(_, words)| normalized_path(dir.split('/').chain(words.first()?.split('/'))))
        .collect();
    GoWork { dir: dir.to_string(), uses, replaces: replaces(dir, &directives) }
}

// ---- build constraints ----------------------------------------------------------

/// The `//go:build` expression in the header of `text`: a line comment before
/// the `package` clause that is followed by a blank line.
pub(crate) fn go_build(file: &str, text: &str) -> Option<GoBuild> {
    let mut pending = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            if pending.is_some() {
                break;
            }
        } else if let Some(expression) = line.strip_prefix("//go:build") {
            pending = pending.or_else(|| {
                expression.starts_with(char::is_whitespace).then(|| expression.trim().to_string())
            });
        } else if !line.starts_with("//") {
            return None;
        }
    }
    Some(GoBuild { file: file.to_string(), constraint: pending? })
}

/// Tags that depend on the target or the toolchain; they are not decided.
fn target_tag(tag: &str) -> bool {
    const TARGETS: &[&str] = &[
        "aix",
        "android",
        "darwin",
        "dragonfly",
        "freebsd",
        "hurd",
        "illumos",
        "ios",
        "js",
        "linux",
        "nacl",
        "netbsd",
        "openbsd",
        "plan9",
        "solaris",
        "wasip1",
        "windows",
        "zos",
        "386",
        "amd64",
        "amd64p32",
        "arm",
        "armbe",
        "arm64",
        "arm64be",
        "loong64",
        "mips",
        "mipsle",
        "mips64",
        "mips64le",
        "mips64p32",
        "mips64p32le",
        "ppc",
        "ppc64",
        "ppc64le",
        "riscv",
        "riscv64",
        "s390",
        "s390x",
        "sparc",
        "sparc64",
        "wasm",
        "unix",
        "cgo",
        "gc",
        "gccgo",
        "race",
        "msan",
        "asan",
        "boringcrypto",
        "goexperiment",
        "purego",
        "netgo",
    ];
    TARGETS.contains(&tag) || tag.starts_with("go1.") || tag.starts_with("goexperiment.")
}

struct Constraint<'a> {
    words: Vec<&'a str>,
    at: usize,
}

impl<'a> Constraint<'a> {
    fn new(text: &'a str) -> Self {
        let mut words = Vec::new();
        let mut start = None;
        for (at, ch) in text.char_indices() {
            let part = ch.is_alphanumeric() || matches!(ch, '_' | '.');
            match (part, start) {
                (true, None) => start = Some(at),
                (false, Some(from)) => {
                    words.push(&text[from..at]);
                    start = None;
                }
                _ => {}
            }
            if !part && !ch.is_whitespace() {
                words.push(&text[at..at + ch.len_utf8()]);
            }
        }
        if let Some(from) = start {
            words.push(&text[from..]);
        }
        Self { words, at: 0 }
    }

    fn peek(&self) -> Option<&'a str> {
        self.words.get(self.at).copied()
    }

    /// `a || b || c`.
    fn or(&mut self, depth: usize) -> Option<Tri> {
        let mut value = self.and(depth)?;
        // `|` `|` are two words.
        while self.peek() == Some("|") && self.words.get(self.at + 1) == Some(&"|") {
            self.at += 2;
            value = match (value, self.and(depth)?) {
                (Tri::Yes, _) | (_, Tri::Yes) => Tri::Yes,
                (Tri::No, Tri::No) => Tri::No,
                _ => Tri::Unknown,
            };
        }
        Some(value)
    }

    fn and(&mut self, depth: usize) -> Option<Tri> {
        let mut value = self.not(depth)?;
        while self.peek() == Some("&") && self.words.get(self.at + 1) == Some(&"&") {
            self.at += 2;
            value = match (value, self.not(depth)?) {
                (Tri::No, _) | (_, Tri::No) => Tri::No,
                (Tri::Yes, Tri::Yes) => Tri::Yes,
                _ => Tri::Unknown,
            };
        }
        Some(value)
    }

    fn not(&mut self, depth: usize) -> Option<Tri> {
        // Constraints come from whatever repository is indexed: bound the nesting.
        if depth > 64 {
            return None;
        }
        let word = self.peek()?;
        self.at += 1;
        match word {
            "!" => Some(self.not(depth + 1)?.not()),
            "(" => {
                let value = self.or(depth + 1)?;
                (self.peek()? == ")").then(|| self.at += 1)?;
                Some(value)
            }
            tag if tag.chars().all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '.')) => {
                Some(if target_tag(tag) { Tri::Unknown } else { Tri::No })
            }
            _ => None,
        }
    }
}

/// Whether a `//go:build` expression is on with no build tags set: [`Tri::No`]
/// only when it is certainly off. An expression that does not parse is unknown.
pub(crate) fn evaluate_constraint(expression: &str) -> Tri {
    let mut constraint = Constraint::new(expression);
    match constraint.or(0) {
        Some(value) if constraint.at == constraint.words.len() => value,
        _ => Tri::Unknown,
    }
}

// ---- resolution -----------------------------------------------------------------

/// The directory an import path names, as seen from `file`.
fn package_dir(modules: &[GoModule], works: &[GoWork], file: &str, import: &str) -> Option<String> {
    let owns = |dir: &str| {
        dir.is_empty() || file.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
    };
    let main = modules.iter().filter(|module| owns(&module.dir)).max_by_key(|m| m.dir.len());
    let work = main.and_then(|main| {
        works.iter().filter(|work| work.uses.contains(&main.dir)).max_by_key(|w| w.dir.len())
    });
    // Inside a workspace only its modules count, and its `go.work` replacements
    // come before the modules' own.
    let scope: Vec<&GoModule> = match work {
        Some(work) => modules.iter().filter(|module| work.uses.contains(&module.dir)).collect(),
        None => modules.iter().collect(),
    };
    let own: Vec<&GoModule> =
        if work.is_some() { scope.clone() } else { main.into_iter().collect() };
    let mut targets: Vec<(&str, Option<String>)> =
        scope.iter().map(|module| (module.path.as_str(), Some(module.dir.clone()))).collect();
    let mut seen = HashSet::new();
    let directed = work
        .into_iter()
        .flat_map(|work| work.replaces.iter())
        .chain(own.iter().flat_map(|module| module.replaces.iter()));
    // A replacement wins a tie with a module of the same path: it comes later.
    for replace in directed.filter(|replace| seen.insert(replace.old.as_str())) {
        let local = replace.new.starts_with("./") || replace.new.starts_with("../");
        let dir = if local || replace.new == "." || replace.new == ".." {
            normalized_path(replace.dir.split('/').chain(replace.new.split('/')))
        } else {
            modules.iter().find(|module| module.path == replace.new).map(|m| m.dir.clone())
        };
        targets.push((replace.old.as_str(), dir));
    }
    let (path, dir) = targets
        .into_iter()
        .filter(|(path, _)| {
            import == *path || import.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|(path, _)| path.len())?;
    let rest = import[path.len()..].trim_start_matches('/');
    normalized_path(dir?.split('/').chain(rest.split('/')))
}

/// Maps each Go import path to the non-test `.go` files of its package
/// directory, leaving out a file whose `//go:build` is off.
pub(crate) fn resolve_go_imports(index: &mut CodeIndex) {
    if index.go_modules.is_empty() && index.go_works.is_empty() {
        return;
    }
    let mut excluded = HashSet::new();
    for build in &index.go_builds {
        if evaluate_constraint(&build.constraint) == Tri::No {
            excluded.insert(build.file.clone());
            index.notes.push(format!(
                "{}: left out of its Go package: //go:build {} is off with no build tags set",
                build.file, build.constraint
            ));
        }
    }
    let dirs: Vec<Option<String>> = index
        .go_imports
        .iter()
        .map(|import| package_dir(&index.go_modules, &index.go_works, &import.file, &import.path))
        .collect();
    for (import, directory) in index.go_imports.iter_mut().zip(dirs) {
        let Some(directory) = directory else {
            continue;
        };
        import.files = index
            .files
            .iter()
            .filter(|file| {
                file.ends_with(".go")
                    && !file.ends_with("_test.go")
                    && !excluded.contains(*file)
                    && directory_of(file) == directory
            })
            .cloned()
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constraint(expression: &str) -> Tri {
        evaluate_constraint(expression)
    }

    #[test]
    fn a_constraint_is_off_only_when_no_default_build_sets_its_tags() {
        assert_eq!(constraint("ignore"), Tri::No);
        assert_eq!(constraint("integration && linux"), Tri::No);
        assert_eq!(constraint("!ignore"), Tri::Yes);
        assert_eq!(constraint("linux || windows"), Tri::Unknown);
        assert_eq!(constraint("ignore || (cgo && !ignore)"), Tri::Unknown);
        assert_eq!(constraint("go1.21"), Tri::Unknown);
        assert_eq!(constraint("tag1 && (tag2 || tag3)"), Tri::No);
        assert_eq!(constraint("(ignore"), Tri::Unknown);
        assert_eq!(constraint("a &"), Tri::Unknown);
        let deep = format!("{}ignore{}", "(".repeat(5000), ")".repeat(5000));
        assert_eq!(constraint(&deep), Tri::Unknown);
    }

    #[test]
    fn the_header_constraint_needs_a_blank_line_before_the_package_clause() {
        let expression = |text| go_build("a.go", text).map(|build| build.constraint);
        assert_eq!(expression("//go:build ignore\n\npackage a\n"), Some("ignore".into()));
        assert_eq!(
            expression("// doc\n//go:build x || y\n\n// more\npackage a\n"),
            Some("x || y".into())
        );
        assert_eq!(expression("//go:build ignore\npackage a\n"), None);
        assert_eq!(expression("package a\n\n//go:build ignore\n"), None);
        assert_eq!(expression("//go:buildx\n\npackage a\n"), None);
    }

    #[test]
    fn directives_read_blocks_and_replace_forms() {
        let module = go_module(
            "svc/go.mod",
            "module example.com/svc // c\n\nreplace example.com/lib => ../lib\nreplace (\n\texample.com/a v1.0.0 => ./third_party/a\n\texample.com/b => example.com/fork v1.2.3\n)\n",
        )
        .unwrap();
        assert_eq!((module.dir.as_str(), module.path.as_str()), ("svc", "example.com/svc"));
        let pairs: Vec<_> =
            module.replaces.iter().map(|r| (r.old.as_str(), r.new.as_str())).collect();
        assert_eq!(
            pairs,
            [
                ("example.com/lib", "../lib"),
                ("example.com/a", "./third_party/a"),
                ("example.com/b", "example.com/fork")
            ]
        );
        let work = go_work("go.work", "go 1.22\nuse (\n\t./a\n\t./b/c\n)\nuse .\n");
        assert_eq!(work.uses, ["a", "b/c", ""]);
    }

    fn workspace(files: &[(&str, &str)]) -> (tempfile::TempDir, CodeIndex) {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let full = dir.path().join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        let index = crate::index_path(dir.path()).unwrap();
        (dir, index)
    }

    /// The files the import of `path` in `from` resolved to.
    fn resolved(index: &CodeIndex, from: &str, path: &str) -> Vec<String> {
        let import =
            index.go_imports.iter().find(|import| import.file == from && import.path == path);
        let mut files = import.unwrap().files.clone();
        files.sort();
        files
    }

    const MAIN: &str =
        "package main\n\nimport \"example.com/lib/util\"\n\nfunc main() { util.F() }\n";
    const UTIL: &str = "package util\n\nfunc F() {}\n";

    #[test]
    fn a_replace_to_a_directory_resolves_a_module_that_is_not_indexed_by_path() {
        let (_dir, index) = workspace(&[
            ("app/go.mod", "module example.com/app\n\nrequire example.com/lib v1.0.0\nreplace example.com/lib => ../vendored/lib\n"),
            ("app/main.go", MAIN),
            ("vendored/lib/util/util.go", UTIL),
        ]);
        assert_eq!(
            resolved(&index, "app/main.go", "example.com/lib/util"),
            ["vendored/lib/util/util.go"]
        );
        // Without the replace nothing maps the path.
        let (_dir, index) = workspace(&[
            ("app/go.mod", "module example.com/app\n"),
            ("app/main.go", MAIN),
            ("vendored/lib/util/util.go", UTIL),
        ]);
        assert!(resolved(&index, "app/main.go", "example.com/lib/util").is_empty());
    }

    #[test]
    fn a_replace_applies_to_its_own_module_only_and_a_module_replacement_follows_the_target() {
        let (_dir, index) = workspace(&[
            (
                "a/go.mod",
                "module example.com/a\n\nreplace example.com/lib => example.com/fork v1.2.3\n",
            ),
            ("a/main.go", MAIN),
            ("b/go.mod", "module example.com/b\n"),
            ("b/main.go", MAIN),
            ("fork/go.mod", "module example.com/fork\n"),
            ("fork/util/util.go", UTIL),
            ("lib/go.mod", "module example.com/lib\n"),
            ("lib/util/util.go", UTIL),
        ]);
        // `a` replaces lib with the fork; `b` has no replace and gets the real lib.
        assert_eq!(resolved(&index, "a/main.go", "example.com/lib/util"), ["fork/util/util.go"]);
        assert_eq!(resolved(&index, "b/main.go", "example.com/lib/util"), ["lib/util/util.go"]);
    }

    #[test]
    fn go_work_limits_an_importer_to_the_workspace_and_its_replacements() {
        let files = [
            ("go.work", "go 1.22\n\nuse (\n\t./app\n\t./lib\n)\n\nreplace example.com/ext => ./third/ext\n"),
            ("app/go.mod", "module example.com/app\n"),
            ("app/main.go", "package main\n\nimport (\n\t\"example.com/lib/util\"\n\t\"example.com/other/util\"\n\t\"example.com/ext/util\"\n)\n"),
            ("lib/go.mod", "module example.com/lib\n"),
            ("lib/util/util.go", UTIL),
            ("other/go.mod", "module example.com/other\n"),
            ("other/util/util.go", UTIL),
            ("third/ext/util/util.go", UTIL),
        ];
        let (_dir, index) = workspace(&files);
        assert_eq!(index.go_works[0].uses, ["app", "lib"]);
        assert_eq!(resolved(&index, "app/main.go", "example.com/lib/util"), ["lib/util/util.go"]);
        assert_eq!(
            resolved(&index, "app/main.go", "example.com/ext/util"),
            ["third/ext/util/util.go"]
        );
        // `other` is a module of the repository that the workspace does not use.
        assert!(resolved(&index, "app/main.go", "example.com/other/util").is_empty());
        // Without the go.work every indexed module resolves, as before.
        let (_dir, index) = workspace(&files[1..]);
        assert_eq!(
            resolved(&index, "app/main.go", "example.com/other/util"),
            ["other/util/util.go"]
        );
    }

    #[test]
    fn a_file_whose_build_constraint_is_off_does_not_resolve() {
        let (_dir, index) = workspace(&[
            ("go.mod", "module example.com/app\n"),
            ("util/util.go", UTIL),
            ("util/gen.go", "//go:build ignore\n\npackage util\n\nfunc Gen() {}\n"),
            ("util/slow.go", "//go:build integration && !short\n\npackage util\n"),
            ("util/unix.go", "//go:build linux || darwin\n\npackage util\n"),
            ("util/not.go", "//go:build !ignore\n\npackage util\n"),
            ("main.go", "package main\n\nimport \"example.com/app/util\"\n"),
        ]);
        assert_eq!(
            resolved(&index, "main.go", "example.com/app/util"),
            ["util/not.go", "util/unix.go", "util/util.go"]
        );
        assert!(index
            .notes
            .iter()
            .any(|note| note.starts_with("util/gen.go: left out of its Go package")));
        assert_eq!(index.notes.len(), 2, "{:?}", index.notes);
    }
}
