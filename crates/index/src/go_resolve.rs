//! Go import resolution: which indexed `.go` files an import path names.
//!
//! The module path of each `go.mod` maps its import paths to directories. A
//! `replace` directive (in a `go.mod`, or in a `go.work`) redirects a module
//! path to a directory of the repository, or to another indexed module. A
//! `go.work` that lists a module in `use` puts it in a workspace: an importer in
//! the workspace resolves through the workspace's modules and replacements only.
//! A `//go:build` line, or the older `// +build` lines (used only when there is
//! no `//go:build`), leaves a file out of its package when the constraint is off.
//! The tags a build sets are [`CodeIndex::go_tags`] (`go build -tags`; none by
//! default): a constraint that names one of them is on.
//!
//! A module with a `vendor/modules.txt` (and a `go` line of 1.14 or later, or
//! none) that is not in a `go.work` workspace resolves an import outside the
//! module through `vendor/` and only to a package that `modules.txt` lists;
//! `replace` is not consulted then, because `go mod vendor` already applied it.
//! A `go.work` with a `go 1.22` or later line and a `vendor/modules.txt` that
//! `go work vendor` wrote (it has a `## workspace` line) does the same for the
//! whole workspace: an import of a module the `go.work` uses resolves to that
//! module's directory, any other import through `vendor/` to a listed package.
//!
//! Not read: a replacement that is a version of an external module, a `replace`
//! that names a version (it is applied to every version), and `-mod` flags
//! (`-mod=mod` is not honoured). A workspace root that is also a module and holds a `vendor/` without the
//! `## workspace` line is read as that module's. A constraint that depends on the
//! target (`linux`, `amd64`, `cgo`, `unix`, `go1.N`) is unknown, so the file is
//! kept. A `_GOOS` or `_GOARCH` file name suffix is such a constraint too, so
//! `util_windows.go` and `util_linux.go` both stay in the package: reading the
//! suffix could never leave a file out, and it is not read.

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
    /// The minor version of the `go 1.N` line, when there is one.
    pub go_minor: Option<u32>,
}

/// A `vendor/modules.txt`: the module directory it belongs to (the parent of
/// `vendor`, relative to the root) and the packages it lists, by import path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoVendor {
    pub dir: String,
    pub packages: Vec<String>,
    /// True when `modules.txt` starts a `## workspace` line: it was written by
    /// `go work vendor` for a `go.work` in `dir`, not by `go mod vendor` for a module.
    pub workspace: bool,
}

/// A `go.work` found while indexing: its directory, the module directories its
/// `use` lines list (relative to the root), its `replace` directives, and the
/// minor version of its `go 1.N` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoWork {
    pub dir: String,
    pub uses: Vec<String>,
    pub replaces: Vec<GoReplace>,
    pub go_minor: Option<u32>,
}

/// The build constraint of a `.go` file that has one, as a `//go:build`
/// expression. `legacy` is true when it was written as `// +build` lines and
/// converted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoBuild {
    pub file: String,
    pub constraint: String,
    pub legacy: bool,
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
    let go_minor = go_minor(&directives);
    Some(GoModule { dir: dir.to_string(), path, replaces: replaces(dir, &directives), go_minor })
}

/// The minor version of a `go 1.21` or `go 1.21.3` line; a major version other
/// than 1 is not a Go we know.
fn go_minor(directives: &[(String, Vec<String>)]) -> Option<u32> {
    let (_, words) = directives.iter().find(|(verb, words)| verb == "go" && !words.is_empty())?;
    let mut parts = words[0].split('.');
    (parts.next()? == "1").then_some(())?;
    parts.next()?.parse().ok()
}

/// A `vendor/modules.txt` at `file`: package lines are the ones that do not start
/// with `#` (those are module lines and `## explicit` marks). A `## workspace`
/// line says `go work vendor` wrote it.
pub(crate) fn go_vendor(file: &str, text: &str) -> Option<GoVendor> {
    let vendor = directory_of(file);
    let dir =
        vendor.strip_suffix("vendor").filter(|rest| rest.is_empty() || rest.ends_with('/'))?;
    let lines = || text.lines().map(str::trim);
    let packages = lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    let workspace = lines().any(|line| line == "## workspace");
    Some(GoVendor { dir: dir.trim_end_matches('/').to_string(), packages, workspace })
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
    GoWork {
        dir: dir.to_string(),
        uses,
        replaces: replaces(dir, &directives),
        go_minor: go_minor(&directives),
    }
}

// ---- build constraints ----------------------------------------------------------

/// The build constraint in the header of `text`: a `//go:build` line, or else
/// `// +build` lines, as line comments before the `package` clause that are
/// followed by a blank line.
pub(crate) fn go_build(file: &str, text: &str) -> Option<GoBuild> {
    let mut pending = None;
    let mut legacy: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            if pending.is_some() || !legacy.is_empty() {
                break;
            }
        } else if let Some(expression) = line.strip_prefix("//go:build") {
            pending = pending.or_else(|| {
                expression.starts_with(char::is_whitespace).then(|| expression.trim().to_string())
            });
        } else if let Some(options) = line.strip_prefix("//").and_then(plus_build) {
            legacy.push(options.to_string());
        } else if !line.starts_with("//") {
            return None;
        }
    }
    // `//go:build` wins when both are there, as the Go tool reads it.
    match pending {
        Some(constraint) => Some(GoBuild { file: file.to_string(), constraint, legacy: false }),
        None => {
            let constraint = plus_build_expression(&legacy)?;
            Some(GoBuild { file: file.to_string(), constraint, legacy: true })
        }
    }
}

/// The options of a `// +build` comment body (the text after `//`).
fn plus_build(comment: &str) -> Option<&str> {
    let rest = comment.trim_start().strip_prefix("+build")?;
    rest.starts_with(char::is_whitespace).then(|| rest.trim())
}

/// `// +build a,b !c` lines as a `//go:build` expression: a space is OR, a comma
/// is AND, `!` is NOT, and separate lines are ANDed. [`None`] for no lines or a
/// line with no options (which the Go tool ignores).
fn plus_build_expression(lines: &[String]) -> Option<String> {
    let mut clauses = Vec::new();
    for line in lines {
        let alternatives: Vec<String> = line
            .split_whitespace()
            .map(|option| {
                let terms: Vec<&str> = option.split(',').collect();
                format!("({})", terms.join(" && "))
            })
            .collect();
        if alternatives.is_empty() {
            continue;
        }
        clauses.push(format!("({})", alternatives.join(" || ")));
    }
    (!clauses.is_empty()).then(|| clauses.join(" && "))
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
    /// The `-tags` the user set: each is on, whatever it is called.
    tags: &'a [String],
}

impl<'a> Constraint<'a> {
    fn new(text: &'a str, tags: &'a [String]) -> Self {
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
        Self { words, at: 0, tags }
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
                Some(if self.tags.iter().any(|set| set == tag) {
                    Tri::Yes
                } else if target_tag(tag) {
                    Tri::Unknown
                } else {
                    Tri::No
                })
            }
            _ => None,
        }
    }
}

/// Whether a `//go:build` expression is on when `tags` are the build tags set
/// (`go build -tags`): [`Tri::No`] only when it is certainly off. An expression
/// that does not parse is unknown.
pub(crate) fn evaluate_constraint(expression: &str, tags: &[String]) -> Tri {
    let mut constraint = Constraint::new(expression, tags);
    match constraint.or(0) {
        Some(value) if constraint.at == constraint.words.len() => value,
        _ => Tri::Unknown,
    }
}

// ---- resolution -----------------------------------------------------------------

/// Whether `import` is the module path `module` or a package below it.
fn path_within(import: &str, module: &str) -> bool {
    import == module || import.strip_prefix(module).is_some_and(|rest| rest.starts_with('/'))
}

/// The directory an import path names, as seen from `file`.
fn package_dir(
    modules: &[GoModule],
    works: &[GoWork],
    vendors: &[GoVendor],
    file: &str,
    import: &str,
) -> Option<String> {
    let owns = |dir: &str| {
        dir.is_empty() || file.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
    };
    let main = modules.iter().filter(|module| owns(&module.dir)).max_by_key(|m| m.dir.len());
    let work = main.and_then(|main| {
        works.iter().filter(|work| work.uses.contains(&main.dir)).max_by_key(|w| w.dir.len())
    });
    // A workspace with a `go work vendor` directory (a `go 1.22` or later
    // `go.work`) resolves its own modules in place and every other import through
    // `vendor/`, only to a package its `modules.txt` lists; `replace` was applied
    // when it was vendored.
    if let Some(work) = work {
        let vendor = vendors.iter().find(|vendor| vendor.workspace && vendor.dir == work.dir);
        if let Some(vendor) = vendor.filter(|_| work.go_minor.is_some_and(|minor| minor >= 22)) {
            let member = modules
                .iter()
                .filter(|module| work.uses.contains(&module.dir))
                .filter(|module| path_within(import, &module.path))
                .max_by_key(|module| module.path.len());
            if let Some(module) = member {
                let rest = import[module.path.len()..].trim_start_matches('/');
                return normalized_path(module.dir.split('/').chain(rest.split('/')));
            }
            return vendor
                .packages
                .iter()
                .any(|package| package == import)
                .then(|| {
                    normalized_path(work.dir.split('/').chain(["vendor"]).chain(import.split('/')))
                })
                .flatten();
        }
    }
    // A module with a vendor directory (outside a workspace) resolves outside
    // imports through it, and only to a package its `modules.txt` lists.
    if let (None, Some(main)) = (work, main) {
        let vendored = main.go_minor.is_none_or(|minor| minor >= 14);
        if let Some(vendor) = vendors
            .iter()
            .find(|vendor| !vendor.workspace && vendor.dir == main.dir)
            .filter(|_| vendored)
        {
            if path_within(import, &main.path) {
                let rest = import[main.path.len()..].trim_start_matches('/');
                return normalized_path(main.dir.split('/').chain(rest.split('/')));
            }
            return vendor
                .packages
                .iter()
                .any(|package| package == import)
                .then(|| {
                    normalized_path(main.dir.split('/').chain(["vendor"]).chain(import.split('/')))
                })
                .flatten();
        }
    }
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
        .filter(|(path, _)| path_within(import, path))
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
    let tags = if index.go_tags.is_empty() {
        "no build tags set".to_string()
    } else {
        format!("build tags {} set", index.go_tags.join(","))
    };
    for build in &index.go_builds {
        if evaluate_constraint(&build.constraint, &index.go_tags) == Tri::No {
            excluded.insert(build.file.clone());
            let form = if build.legacy { "// +build lines" } else { "//go:build" };
            index.notes.push(format!(
                "{}: left out of its Go package: {form} {} is off with {tags}",
                build.file, build.constraint
            ));
        }
    }
    let dirs: Vec<Option<String>> = index
        .go_imports
        .iter()
        .map(|import| {
            package_dir(
                &index.go_modules,
                &index.go_works,
                &index.go_vendors,
                &import.file,
                &import.path,
            )
        })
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
        evaluate_constraint(expression, &[])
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

    #[test]
    fn plus_build_lines_convert_to_an_expression_and_go_build_wins() {
        let found = |text| go_build("a.go", text).map(|build| (build.constraint, build.legacy));
        assert_eq!(
            found("// +build ignore\n\npackage a\n"),
            Some(("((ignore))".to_string(), true))
        );
        // Space is OR, comma is AND, separate lines are ANDed.
        assert_eq!(
            found("// Copyright\n\n// +build linux,386 darwin,!cgo\n// +build integration\n\npackage a\n"),
            Some(("((linux && 386) || (darwin && !cgo)) && ((integration))".to_string(), true))
        );
        assert_eq!(
            found("//go:build !ignore\n// +build ignore\n\npackage a\n"),
            Some(("!ignore".to_string(), false))
        );
        // Not a constraint: no blank line before the package clause, a line with
        // no options, text after the package clause, or `+build` glued to a word.
        assert_eq!(found("// +build ignore\npackage a\n"), None);
        assert_eq!(found("// +build\n\npackage a\n"), None);
        assert_eq!(found("package a\n\n// +build ignore\n"), None);
        assert_eq!(found("// +buildx ignore\n\npackage a\n"), None);
        let value =
            |text: &str| evaluate_constraint(&go_build("a.go", text).unwrap().constraint, &[]);
        assert_eq!(value("// +build ignore\n\npackage a\n"), Tri::No);
        assert_eq!(value("// +build !ignore\n\npackage a\n"), Tri::Yes);
        assert_eq!(value("// +build linux windows\n\npackage a\n"), Tri::Unknown);
        assert_eq!(value("// +build linux,tag2\n\npackage a\n"), Tri::No);
        assert_eq!(value("// +build linux\n// +build tag2\n\npackage a\n"), Tri::No);
    }

    #[test]
    fn a_plus_build_file_is_left_out_and_a_file_name_suffix_is_kept() {
        let (_dir, index) = workspace(&[
            ("go.mod", "module example.com/app\n"),
            ("util/util.go", UTIL),
            ("util/old.go", "// +build ignore\n\npackage util\n"),
            ("util/both.go", "// +build ignore\n//go:build !ignore\n\npackage util\n"),
            ("util/linux_only.go", "// +build linux,cgo\n\npackage util\n"),
            ("util/util_windows.go", UTIL),
            ("util/util_linux_amd64.go", UTIL),
            ("util/util_other.go", UTIL),
            ("main.go", "package main\n\nimport \"example.com/app/util\"\n"),
        ]);
        assert_eq!(
            resolved(&index, "main.go", "example.com/app/util"),
            [
                "util/both.go",
                "util/linux_only.go",
                "util/util.go",
                "util/util_linux_amd64.go",
                "util/util_other.go",
                "util/util_windows.go"
            ]
        );
        assert_eq!(index.notes.len(), 1, "{:?}", index.notes);
        assert!(
            index.notes[0].starts_with("util/old.go: left out of its Go package: // +build lines")
        );
    }

    const VENDORED_MAIN: &str = "package main\n\nimport (\n\t\"example.com/app/util\"\n\t\"example.com/lib/pkg\"\n\t\"example.com/lib/unlisted\"\n\t\"example.com/other/pkg\"\n)\n";
    const MODULES_TXT: &str =
        "# example.com/lib v1.2.0\n## explicit; go 1.20\nexample.com/lib/pkg\n";

    fn vendored(go_line: &str, extra: &[(&str, &str)]) -> (tempfile::TempDir, CodeIndex) {
        let go_mod = format!(
            "module example.com/app\n\n{go_line}\nrequire example.com/lib v1.2.0\nreplace example.com/other => ./other\n"
        );
        let mut files = vec![
            ("go.mod", go_mod.as_str()),
            ("main.go", VENDORED_MAIN),
            ("util/util.go", UTIL),
            ("vendor/modules.txt", MODULES_TXT),
            ("vendor/example.com/lib/pkg/pkg.go", "package pkg\n\nfunc P() {}\n"),
            ("vendor/example.com/lib/unlisted/u.go", "package unlisted\n"),
            ("other/pkg/pkg.go", "package pkg\n"),
        ];
        files.extend_from_slice(extra);
        workspace(&files)
    }

    #[test]
    fn a_vendored_module_resolves_outside_imports_through_vendor_and_listed_packages_only() {
        let (_dir, index) = vendored("go 1.21\n", &[]);
        assert_eq!(index.go_vendors.len(), 1);
        assert_eq!(index.go_vendors[0].packages, ["example.com/lib/pkg"]);
        // The module's own package resolves as before; a listed package goes to vendor/.
        assert_eq!(resolved(&index, "main.go", "example.com/app/util"), ["util/util.go"]);
        assert_eq!(
            resolved(&index, "main.go", "example.com/lib/pkg"),
            ["vendor/example.com/lib/pkg/pkg.go"]
        );
        // A package modules.txt does not list is not followed, and the replace
        // is not consulted in vendor mode.
        assert!(resolved(&index, "main.go", "example.com/lib/unlisted").is_empty());
        assert!(resolved(&index, "main.go", "example.com/other/pkg").is_empty());
    }

    #[test]
    fn vendoring_is_off_before_go_1_14_and_inside_a_go_work_workspace() {
        // `go 1.13` does not use vendor/ by default, so the replace applies again.
        let (_dir, index) = vendored("go 1.13\n", &[]);
        assert_eq!(resolved(&index, "main.go", "example.com/other/pkg"), ["other/pkg/pkg.go"]);
        // No module of the repository has that path, and vendor/ is not consulted.
        assert!(resolved(&index, "main.go", "example.com/lib/pkg").is_empty());
        // No `go` line counts as a vendoring version.
        let (_dir, index) = vendored("", &[]);
        assert_eq!(
            resolved(&index, "main.go", "example.com/lib/pkg"),
            ["vendor/example.com/lib/pkg/pkg.go"]
        );
        // A go.work that uses the module turns workspace mode on, which ignores vendor/.
        let (_dir, index) = vendored("go 1.21\n", &[("go.work", "go 1.21\nuse .\n")]);
        assert!(resolved(&index, "main.go", "example.com/lib/pkg").is_empty());
        assert_eq!(resolved(&index, "main.go", "example.com/other/pkg"), ["other/pkg/pkg.go"]);
    }

    const WORK_MAIN: &str = "package main\n\nimport (\n\t\"example.com/lib/util\"\n\t\"example.com/ext/pkg\"\n\t\"example.com/ext/unlisted\"\n\t\"example.com/fork/pkg\"\n)\n";

    /// A workspace with `app` and `lib`, a `replace`, and a `vendor/` at the root.
    fn work_vendored(go_line: &str, modules_txt: &str) -> (tempfile::TempDir, CodeIndex) {
        let go_work =
            format!("{go_line}\nuse (\n\t./app\n\t./lib\n)\nreplace example.com/fork => ./fork\n");
        workspace(&[
            ("go.work", go_work.as_str()),
            ("app/go.mod", "module example.com/app\n\ngo 1.22\n"),
            ("app/main.go", WORK_MAIN),
            ("lib/go.mod", "module example.com/lib\n"),
            ("lib/util/util.go", UTIL),
            ("vendor/modules.txt", modules_txt),
            ("vendor/example.com/ext/pkg/pkg.go", "package pkg\n"),
            ("vendor/example.com/ext/unlisted/u.go", "package unlisted\n"),
            ("fork/pkg/pkg.go", "package pkg\n"),
        ])
    }

    const WORK_MODULES_TXT: &str =
        "## workspace\n# example.com/ext v1.0.0\n## explicit; go 1.21\nexample.com/ext/pkg\n";

    #[test]
    fn a_go_work_vendor_directory_resolves_outside_imports_and_workspace_modules_stay_in_place() {
        let (_dir, index) = work_vendored("go 1.22", WORK_MODULES_TXT);
        assert!(index.go_vendors[0].workspace);
        assert_eq!(index.go_works[0].go_minor, Some(22));
        // A module the go.work uses resolves to its directory, not to vendor/.
        assert_eq!(resolved(&index, "app/main.go", "example.com/lib/util"), ["lib/util/util.go"]);
        // A listed package goes to vendor/; an unlisted one is not followed.
        assert_eq!(
            resolved(&index, "app/main.go", "example.com/ext/pkg"),
            ["vendor/example.com/ext/pkg/pkg.go"]
        );
        assert!(resolved(&index, "app/main.go", "example.com/ext/unlisted").is_empty());
        // `go work vendor` already applied the replace, so it is not consulted.
        assert!(resolved(&index, "app/main.go", "example.com/fork/pkg").is_empty());
    }

    #[test]
    fn a_go_work_vendor_directory_is_used_only_for_go_1_22_and_with_the_workspace_marker() {
        // `go 1.21` in go.work does not default to vendor mode: the replace applies
        // and an external package that only vendor/ holds is not followed.
        let (_dir, index) = work_vendored("go 1.21", WORK_MODULES_TXT);
        assert_eq!(resolved(&index, "app/main.go", "example.com/fork/pkg"), ["fork/pkg/pkg.go"]);
        assert!(resolved(&index, "app/main.go", "example.com/ext/pkg").is_empty());
        // No `go` line at all is not 1.22 either.
        let (_dir, index) = work_vendored("", WORK_MODULES_TXT);
        assert_eq!(resolved(&index, "app/main.go", "example.com/fork/pkg"), ["fork/pkg/pkg.go"]);
        // Without `## workspace` the modules.txt is a module's, which a workspace ignores.
        let module_txt = "# example.com/ext v1.0.0\n## explicit; go 1.21\nexample.com/ext/pkg\n";
        let (_dir, index) = work_vendored("go 1.22", module_txt);
        assert!(!index.go_vendors[0].workspace);
        assert_eq!(resolved(&index, "app/main.go", "example.com/fork/pkg"), ["fork/pkg/pkg.go"]);
        assert!(resolved(&index, "app/main.go", "example.com/ext/pkg").is_empty());
    }

    fn tagged(tags: &[&str]) -> (tempfile::TempDir, CodeIndex) {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in [
            ("go.mod", "module example.com/app\n"),
            ("util/util.go", UTIL),
            ("util/slow.go", "//go:build integration && !short\n\npackage util\n"),
            ("util/old.go", "// +build integration\n\npackage util\n"),
            ("util/gen.go", "//go:build ignore\n\npackage util\n"),
            ("util/unix.go", "//go:build linux && !integration\n\npackage util\n"),
            ("main.go", "package main\n\nimport \"example.com/app/util\"\n"),
        ] {
            let full = dir.path().join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        let options = crate::IndexOptions::with_go_tags(tags.iter().copied()).unwrap();
        let index = crate::index_path_with(dir.path(), &options).unwrap();
        (dir, index)
    }

    #[test]
    fn build_tags_turn_a_constraint_on_and_the_notes_name_them() {
        // No tags: the integration files and `ignore` are out.
        let (_dir, index) = tagged(&[]);
        assert_eq!(
            resolved(&index, "main.go", "example.com/app/util"),
            ["util/unix.go", "util/util.go"]
        );
        assert!(index.notes.iter().all(|note| note.ends_with("is off with no build tags set")));
        // `-tags integration` (a comma or space list works too): the two files
        // that need it come in, and the one that needs it off goes out.
        for tags in [&["integration"][..], &["short,integration"][..], &["integration other"][..]] {
            let (_dir, index) = tagged(tags);
            let expected: &[&str] = if tags[0].contains("short") {
                // `!short` is off when `short` is set.
                &["util/old.go", "util/util.go"]
            } else {
                &["util/old.go", "util/slow.go", "util/util.go"]
            };
            assert_eq!(resolved(&index, "main.go", "example.com/app/util"), expected, "{tags:?}");
        }
        let (_dir, index) = tagged(&["integration"]);
        assert!(index
            .notes
            .iter()
            .any(|note| note.starts_with("util/gen.go")
                && note.ends_with("build tags integration set")));
        // Any named tag is on, a target tag included, and `ignore` brings in `gen.go`.
        let (_dir, index) = tagged(&["ignore"]);
        assert!(resolved(&index, "main.go", "example.com/app/util").contains(&"util/gen.go".into()));
        // A name that is not a Go tag is refused rather than read as a tag that never matches.
        assert!(crate::IndexOptions::with_go_tags(["a;b"]).is_err());
        assert!(crate::IndexOptions::with_go_tags(["!x"]).is_err());
        assert_eq!(
            crate::IndexOptions::with_go_tags(["b, a", "a", ""]).unwrap().go_tags,
            ["a", "b"]
        );
    }

    #[test]
    fn a_tag_that_is_a_target_name_is_on_when_set() {
        let on = |expression: &str, tags: &[&str]| {
            let tags: Vec<String> = tags.iter().map(ToString::to_string).collect();
            evaluate_constraint(expression, &tags)
        };
        assert_eq!(on("linux && integration", &[]), Tri::No);
        assert_eq!(on("linux && integration", &["integration"]), Tri::Unknown);
        assert_eq!(on("windows", &["windows"]), Tri::Yes);
        assert_eq!(on("!windows", &["windows"]), Tri::No);
    }
}
