//! The dependency graph between the packages of an npm-style workspace: a root
//! `package.json` whose `workspaces` field lists the directories (or globs) that
//! hold the member packages.
//!
//! `workspaces` is an array of patterns, or an object with a `packages` array
//! (the Yarn form). A pattern selects directories that hold a `package.json`;
//! one that starts with `!` removes the directories it matches. Patterns follow
//! the npm dialect of the `workspace_glob` module.
//!
//! Negation follows `@npmcli/map-workspaces`, which `npm` uses, so its order
//! matters: a positive pattern that matches an earlier negated one (compared as
//! text, so `packages/b` re-admits `!packages/b` and `!packages/b/**`) cancels
//! it, and a positive pattern that matches a later negated one is dropped. An
//! odd run of `!` negates, an even one does not. Its loop skips the entry after
//! each cancellation; that is mirrored, so the directories match what `npm`
//! installs.
//!
//! A `pnpm-workspace.yaml` next to the root takes over, as pnpm ignores
//! `workspaces` in `package.json`. Its `packages:` list (a block or one-line
//! flow list of strings) is read; every `!` entry excludes whatever its position,
//! and the root package is a member when it has a `name`, as pnpm's documentation
//! says. A pnpm member without a `name` is skipped, as it cannot be depended on;
//! an npm member without one is named after its folder, as npm does. Other
//! keys, a multi-line flow list and anchors are not read. No lock file is read.
//! Nothing is run.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::workspace_glob::{expand, expand_braces, path_matches, Dialect};

/// The `package.json` section a dependency was declared in. The variants are
/// ordered `dependencies`, `devDependencies`, `peerDependencies`,
/// `optionalDependencies`, and serialize as `dependencies`, `dev`, `peer` and
/// `optional`. An edge in two sections is two edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NpmDependencyKind {
    Dependencies,
    Dev,
    Peer,
    Optional,
}

impl NpmDependencyKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::Dev => "dev",
            Self::Peer => "peer",
            Self::Optional => "optional",
        }
    }
}

/// One workspace package depending on another workspace package.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NpmEdge {
    pub from: String,
    pub to: String,
    pub kind: NpmDependencyKind,
}

/// The workspace packages and the dependency edges between them, sorted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmGraph {
    pub packages: BTreeSet<String>,
    pub edges: BTreeSet<NpmEdge>,
}

const SECTIONS: [(&str, NpmDependencyKind); 4] = [
    ("dependencies", NpmDependencyKind::Dependencies),
    ("devDependencies", NpmDependencyKind::Dev),
    ("peerDependencies", NpmDependencyKind::Peer),
    ("optionalDependencies", NpmDependencyKind::Optional),
];

fn read_json(path: &Path) -> Result<serde_json::Value, String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|error| format!("{} is not valid JSON: {error}", path.display()))
}

/// The patterns of a `workspaces` value, or none when it declares none.
fn workspace_patterns(root: &serde_json::Value, path: &Path) -> Result<Vec<String>, String> {
    let Some(workspaces) = root.get("workspaces") else {
        return Ok(Vec::new());
    };
    let list = match workspaces {
        serde_json::Value::Array(list) => list,
        serde_json::Value::Object(object) => match object.get("packages") {
            None => return Ok(Vec::new()),
            Some(serde_json::Value::Array(list)) => list,
            Some(_) => {
                return Err(format!("{}: `workspaces.packages` must be an array", path.display()))
            }
        },
        _ => {
            return Err(format!(
                "{}: `workspaces` must be an array, or an object with a `packages` array",
                path.display()
            ))
        }
    };
    list.iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                format!("{}: every `workspaces` entry must be a string", path.display())
            })
        })
        .collect()
}

/// Patterns that select member directories, and patterns that remove them.
#[derive(Debug, Default, PartialEq, Eq)]
struct Patterns {
    include: Vec<String>,
    exclude: Vec<String>,
}

/// A pattern without a leading `./` or `/`, as npm reads it.
fn strip_leading(pattern: &str) -> &str {
    let after_dot = pattern.strip_prefix('.').filter(|rest| rest.starts_with('/'));
    after_dot.unwrap_or(pattern).trim_start_matches('/')
}

/// Split `workspaces` entries the way `@npmcli/map-workspaces` does.
fn npm_patterns(entries: &[String]) -> Result<Patterns, String> {
    let mut found = Patterns::default();
    for entry in entries {
        let pattern = entry.trim_start_matches('!');
        let negated = (entry.len() - pattern.len()) % 2 == 1;
        let pattern = strip_leading(pattern).trim_end_matches('/');
        if negated {
            found.exclude.push(pattern.to_string());
            continue;
        }
        // A later positive pattern cancels the earlier negations it matches. The
        // index is not stepped back after a removal, as in npm.
        let mut at = 0;
        while at < found.exclude.len() {
            if path_matches(&found.exclude[at], pattern, Dialect::Npm)? {
                found.exclude.remove(at);
            }
            at += 1;
        }
        found.include.push(pattern.to_string());
    }
    // A positive pattern that a negation matches is never expanded.
    let mut kept = Vec::new();
    for pattern in found.include {
        let mut dropped = false;
        for negated in &found.exclude {
            dropped |= path_matches(negated, &pattern, Dialect::Npm)?;
        }
        if !dropped {
            kept.push(pattern);
        }
    }
    found.include = kept;
    Ok(found)
}

/// Split `pnpm-workspace.yaml` entries: a `!` excludes, whatever its position.
fn pnpm_patterns(entries: &[String]) -> Patterns {
    let mut found = Patterns::default();
    for entry in entries {
        match entry.strip_prefix('!') {
            Some(excluded) => {
                found.exclude.push(strip_leading(excluded).trim_end_matches('/').into())
            }
            None => found.include.push(strip_leading(entry).trim_end_matches('/').into()),
        }
    }
    found
}

/// The value of a YAML scalar in a list: plain, `'single'` or `"double"` quoted.
fn yaml_scalar(text: &str, path: &Path) -> Result<String, String> {
    let text = text.trim();
    let unsupported = |why: &str| format!("{}: {why}: {text:?}", path.display());
    if let Some(open) = text.chars().next().filter(|c| *c == '\'' || *c == '"') {
        let mut value = String::new();
        let mut chars = text[1..].chars().peekable();
        loop {
            match chars.next() {
                None => return Err(unsupported("unterminated quote")),
                Some('\\') if open == '"' => {
                    return Err(unsupported("escapes in a double-quoted entry are not read"))
                }
                Some(c) if c == open => {
                    if open == '\'' && chars.peek() == Some(&'\'') {
                        chars.next();
                        value.push('\'');
                    } else {
                        break;
                    }
                }
                Some(c) => value.push(c),
            }
        }
        let after: String = chars.collect();
        let after = after.trim_start();
        if !after.is_empty() && !after.starts_with('#') {
            return Err(unsupported("text after a quoted entry"));
        }
        return Ok(value);
    }
    let plain = text.split(" #").next().unwrap_or(text).trim();
    let structured = plain.is_empty()
        || plain.starts_with(['[', '{', '&', '*', '|', '>', '!', '%', '@', '`'])
        || plain.contains(": ")
        || plain.ends_with(':');
    if structured {
        return Err(unsupported("only plain and quoted strings are read in `packages`"));
    }
    Ok(plain.to_string())
}

/// The `packages` list of a `pnpm-workspace.yaml`, or none when it has no such
/// key.
fn pnpm_workspace_entries(text: &str, path: &Path) -> Result<Vec<String>, String> {
    let mut lines = text.lines().map(|line| line.trim_end());
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("packages:") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(flow) = rest.strip_prefix('[') {
            let flow = flow.split(" #").next().unwrap_or(flow).trim_end();
            let inner = flow.strip_suffix(']').ok_or_else(|| {
                format!("{}: a `packages` flow list must end on its line", path.display())
            })?;
            let mut items = Vec::new();
            let (mut current, mut quote) = (String::new(), None::<char>);
            for c in inner.chars() {
                match (c, quote) {
                    (',', None) => items.push(std::mem::take(&mut current)),
                    ('\'' | '"', None) => {
                        quote = Some(c);
                        current.push(c);
                    }
                    (c, Some(open)) if c == open => {
                        quote = None;
                        current.push(c);
                    }
                    _ => current.push(c),
                }
            }
            items.push(current);
            return items
                .iter()
                .filter(|item| !item.trim().is_empty())
                .map(|item| yaml_scalar(item, path))
                .collect();
        }
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err(format!("{}: `packages` must be a list", path.display()));
        }
        let mut entries = Vec::new();
        for line in lines {
            let content = line.trim();
            if content.is_empty() || content.starts_with('#') {
                continue;
            }
            match content.strip_prefix('-') {
                Some(item) if item.is_empty() || item.starts_with(' ') => {
                    entries.push(yaml_scalar(item, path)?);
                }
                _ if line.starts_with(' ') => {
                    return Err(format!(
                        "{}: unsupported line in `packages`: {content:?}",
                        path.display()
                    ))
                }
                _ => break,
            }
        }
        return Ok(entries);
    }
    Ok(Vec::new())
}

/// The directories a pattern selects, under `workspace`.
fn pattern_directories(workspace: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let unsafe_path =
        Path::new(pattern).is_absolute() || pattern.split('/').any(|part| part == "..");
    if unsafe_path {
        return Err(format!(
            "workspace pattern {pattern:?} is not supported: use a path inside the workspace, without `..`"
        ));
    }
    let mut found = Vec::new();
    for alternative in expand_braces(pattern)? {
        found.extend(expand(workspace, &alternative, Dialect::Npm)?);
    }
    Ok(found)
}

/// The member directories: those the include patterns select that hold a
/// `package.json` and no exclude pattern removes.
fn member_directories(workspace: &Path, patterns: &Patterns) -> Result<Vec<PathBuf>, String> {
    let mut selected = BTreeSet::<PathBuf>::new();
    for pattern in &patterns.include {
        selected.extend(
            pattern_directories(workspace, pattern)?
                .into_iter()
                .filter(|directory| directory.join("package.json").is_file()),
        );
    }
    for pattern in &patterns.exclude {
        for directory in pattern_directories(workspace, pattern)? {
            selected.remove(&directory);
        }
    }
    Ok(selected.into_iter().collect())
}

/// The package an entry names: its own key, or the package behind an
/// `npm:name@range` alias.
fn dependency_target<'a>(key: &'a str, spec: &'a serde_json::Value) -> &'a str {
    let Some(aliased) = spec.as_str().and_then(|text| text.strip_prefix("npm:")) else {
        return key;
    };
    match aliased.rfind('@') {
        Some(at) if at > 0 => &aliased[..at],
        _ => aliased,
    }
}

/// The dependency graph between the packages of an npm-style workspace, or
/// `None` when it declares no workspace members: no `package.json` `workspaces`
/// (or a `pnpm-workspace.yaml` with no `packages`).
///
/// A `pnpm-workspace.yaml` in `workspace` decides, otherwise the root
/// `package.json`; see the module notes for how each is read. A dependency
/// becomes an edge only when the package it names is a workspace package; its
/// version range is not checked, so an entry whose range the local package would
/// not satisfy still counts. `dependencies`, `devDependencies`,
/// `peerDependencies` and `optionalDependencies` stay apart as
/// [`NpmDependencyKind`]. The root package is a member under pnpm (when it has a
/// `name`) and not under npm.
///
/// # Errors
/// When `package.json`, `pnpm-workspace.yaml` or a member's `package.json`
/// cannot be read or is not valid, `workspaces` has the wrong shape, a pattern
/// is malformed or leaves the workspace, or two members share one name (an npm
/// member with no `name` is named after its folder).
pub fn npm_workspace_graph(workspace: &Path) -> Result<Option<NpmGraph>, String> {
    let manifest = workspace.join("package.json");
    let pnpm_file = workspace.join("pnpm-workspace.yaml");
    let pnpm = pnpm_file.is_file();
    let patterns = if pnpm {
        let text = fs::read_to_string(&pnpm_file)
            .map_err(|error| format!("could not read {}: {error}", pnpm_file.display()))?;
        pnpm_patterns(&pnpm_workspace_entries(&text, &pnpm_file)?)
    } else if manifest.exists() {
        let root = read_json(&manifest)?;
        npm_patterns(&workspace_patterns(&root, &manifest)?)?
    } else {
        return Ok(None);
    };
    if patterns == Patterns::default() {
        return Ok(None);
    }
    let mut directories = member_directories(workspace, &patterns)?;
    if pnpm && manifest.is_file() && !directories.iter().any(|path| path == workspace) {
        directories.insert(0, workspace.to_path_buf());
    }
    let mut members = Vec::<(String, serde_json::Value)>::new();
    for directory in directories {
        let path = directory.join("package.json");
        let value = read_json(&path)?;
        let name = value.get("name").and_then(|name| name.as_str()).map(str::to_string);
        let name = match (name, pnpm) {
            (Some(name), _) => name,
            // pnpm accepts a package without a name; nothing can depend on it.
            (None, true) => continue,
            // npm names a member with no `name` after its folder (see `folder_name`).
            (None, false) => folder_name(&directory).ok_or_else(|| {
                format!("{} has no \"name\" and its folder has no usable name", path.display())
            })?,
        };
        if members.iter().any(|(known, _)| *known == name) {
            return Err(format!("two workspace packages are named {name:?}"));
        }
        members.push((name, value));
    }
    let packages: BTreeSet<String> = members.iter().map(|(name, _)| name.clone()).collect();
    let mut edges = BTreeSet::new();
    for (name, value) in &members {
        for (section, kind) in SECTIONS {
            let Some(entries) = value.get(section) else {
                continue;
            };
            let Some(entries) = entries.as_object() else {
                return Err(format!("package {name:?}: \"{section}\" must be an object"));
            };
            for (key, spec) in entries {
                let target = dependency_target(key, spec);
                if target != name && packages.contains(target) {
                    edges.insert(NpmEdge { from: name.clone(), to: target.to_string(), kind });
                }
            }
        }
    }
    Ok(Some(NpmGraph { packages, edges }))
}

/// The name npm gives a workspace package whose `package.json` has none, as
/// `@npmcli/name-from-folder` does: the folder's name, or `@scope/folder` when the
/// parent folder's name starts with `@`.
fn folder_name(directory: &Path) -> Option<String> {
    let base = directory.file_name()?.to_str()?;
    let parent = directory.parent().and_then(|parent| parent.file_name()?.to_str());
    Some(match parent {
        Some(parent) if parent.starts_with('@') => format!("{parent}/{base}"),
        _ => base.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(root: &Path, dir: &str, json: &str) {
        let path = root.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("package.json"), json).unwrap();
    }

    fn root(json: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), json).unwrap();
        dir
    }

    fn edge(from: &str, to: &str, kind: NpmDependencyKind) -> NpmEdge {
        NpmEdge { from: from.into(), to: to.into(), kind }
    }

    #[test]
    fn packages_and_their_edges_keep_the_four_sections_apart() {
        use NpmDependencyKind::{Dependencies, Dev, Optional, Peer};
        let dir = root(r#"{"name":"root","workspaces":["packages/*"]}"#);
        package(dir.path(), "packages/core", r#"{"name":"@acme/core"}"#);
        package(dir.path(), "packages/util", r#"{"name":"util"}"#);
        package(
            dir.path(),
            "packages/app",
            r#"{"name":"app",
                "dependencies":{"@acme/core":"^1","left-pad":"1","util":"workspace:*"},
                "devDependencies":{"util":"1","@acme/core":"1"},
                "peerDependencies":{"util":"*"},
                "optionalDependencies":{"@acme/core":"1"}}"#,
        );
        // A directory without a package.json is not a package.
        fs::create_dir_all(dir.path().join("packages/docs")).unwrap();
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        assert_eq!(
            graph.packages.iter().map(String::as_str).collect::<Vec<_>>(),
            ["@acme/core", "app", "util"]
        );
        let expected: BTreeSet<NpmEdge> = [
            edge("app", "@acme/core", Dependencies),
            edge("app", "@acme/core", Dev),
            edge("app", "@acme/core", Optional),
            edge("app", "util", Dependencies),
            edge("app", "util", Dev),
            edge("app", "util", Peer),
        ]
        .into_iter()
        .collect();
        assert_eq!(graph.edges, expected);
    }

    #[test]
    fn the_yarn_object_form_globs_negation_braces_and_aliases_are_read() {
        use NpmDependencyKind::Dependencies;
        let dir = root(
            r#"{"workspaces":{"packages":["libs/**", "apps/{web,cli}", "!libs/skip", "!**/fixtures"],"nohoist":[]}}"#,
        );
        package(dir.path(), "libs/a", r#"{"name":"a"}"#);
        package(dir.path(), "libs/group/b", r#"{"name":"b","dependencies":{"alias":"npm:a@1"}}"#);
        package(dir.path(), "libs/skip", r#"{"name":"skipped"}"#);
        package(dir.path(), "libs/a/fixtures", r#"{"name":"fixture"}"#);
        package(dir.path(), "libs/a/node_modules/dep", r#"{"name":"dep"}"#);
        package(dir.path(), "apps/web", r#"{"name":"web","dependencies":{"b":"1"}}"#);
        package(dir.path(), "apps/cli", r#"{"name":"cli"}"#);
        package(dir.path(), "apps/other", r#"{"name":"other"}"#);
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        assert_eq!(
            graph.packages.iter().map(String::as_str).collect::<Vec<_>>(),
            ["a", "b", "cli", "web"]
        );
        let expected: BTreeSet<NpmEdge> =
            [edge("b", "a", Dependencies), edge("web", "b", Dependencies)].into_iter().collect();
        assert_eq!(graph.edges, expected);
    }

    #[test]
    fn no_workspaces_means_no_npm_graph_and_bad_input_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(npm_workspace_graph(dir.path()), Ok(None));
        for plain in [r#"{"name":"x"}"#, r#"{"workspaces":[]}"#, r#"{"workspaces":{"nohoist":[]}}"#]
        {
            fs::write(dir.path().join("package.json"), plain).unwrap();
            assert_eq!(npm_workspace_graph(dir.path()), Ok(None), "{plain}");
        }
        for (json, wanted) in [
            ("{", "not valid JSON"),
            (r#"{"workspaces":"packages/*"}"#, "must be an array"),
            (r#"{"workspaces":[1]}"#, "must be a string"),
            (r#"{"workspaces":["../out"]}"#, "not supported"),
            (r#"{"workspaces":["pk**g"]}"#, "invalid workspace pattern"),
            (r#"{"workspaces":["p/+(a|b)"]}"#, "extended globs"),
        ] {
            fs::write(dir.path().join("package.json"), json).unwrap();
            let error = npm_workspace_graph(dir.path()).unwrap_err();
            assert!(error.contains(wanted), "{json}: {error}");
        }
        fs::write(dir.path().join("package.json"), r#"{"workspaces":["p/*"]}"#).unwrap();
        // A member with no `name` is named after its folder, so it collides with a
        // member that takes the same name.
        package(dir.path(), "p/a", r#"{"version":"1"}"#);
        package(dir.path(), "p/c", r#"{"name":"a"}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("\"a\""));
        fs::remove_dir_all(dir.path().join("p/c")).unwrap();
        package(dir.path(), "p/a", r#"{"name":"same"}"#);
        package(dir.path(), "p/b", r#"{"name":"same"}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("same"));
        package(dir.path(), "p/b", r#"{"name":"b","dependencies":[]}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("must be an object"));
    }

    #[test]
    fn an_npm_member_without_a_name_is_named_after_its_folder_and_pnpm_skips_it() {
        let dir = root(r#"{"name":"root","workspaces":["packages/*","@acme/*"]}"#);
        package(dir.path(), "packages/plain", r#"{"version":"1.0.0"}"#);
        package(dir.path(), "@acme/scoped", r#"{"version":"1.0.0"}"#);
        package(
            dir.path(),
            "packages/app",
            r#"{"name":"app","dependencies":{"plain":"*","@acme/scoped":"*"}}"#,
        );
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        let names: Vec<&str> = graph.packages.iter().map(String::as_str).collect();
        assert_eq!(names, ["@acme/scoped", "app", "plain"]);
        let edges: Vec<(&str, &str)> =
            graph.edges.iter().map(|edge| (edge.from.as_str(), edge.to.as_str())).collect();
        assert_eq!(edges, [("app", "@acme/scoped"), ("app", "plain")]);
        // pnpm leaves a member with no name out, so nothing depends on it there.
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n  - '@acme/*'\n",
        )
        .unwrap();
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        assert!(!graph.packages.contains("plain") && graph.edges.is_empty());
    }

    /// The names of the members `patterns` select from a tree of packages named
    /// after their directory, `packages/b/a` being `packages_b_a`.
    fn selected_by(manifest: &str, files: &[(&str, &str)]) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            fs::create_dir_all(dir.path().join(path).parent().unwrap()).unwrap();
            fs::write(dir.path().join(path), text).unwrap();
        }
        for member in ["packages/a", "packages/b", "packages/b/a", "packages/b/c", "packages/d"] {
            let name = member.replace('/', "_");
            package(dir.path(), member, &format!(r#"{{"name":"{name}"}}"#));
        }
        fs::write(dir.path().join("package.json"), manifest).unwrap();
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        graph.packages.into_iter().collect()
    }

    fn npm_selected(patterns: &[&str]) -> Vec<String> {
        let list: Vec<String> = patterns.iter().map(|text| format!("{text:?}")).collect();
        selected_by(&format!(r#"{{"name":"root","workspaces":[{}]}}"#, list.join(",")), &[])
    }

    /// Each expected list was printed by `@npmcli/map-workspaces` from npm 10 for
    /// the same entries over the same five directories.
    #[test]
    fn negation_order_matches_what_npm_does() {
        let all = ["packages_a", "packages_b", "packages_b_a", "packages_b_c", "packages_d"];
        // A later pattern that the negation matches cancels it.
        assert_eq!(npm_selected(&["packages/**", "!packages/b/**", "packages/b/a"]), all);
        assert_eq!(
            npm_selected(&["packages/*", "!packages/b", "packages/b"]),
            all[..2].iter().chain(&all[4..]).cloned().collect::<Vec<_>>()
        );
        // A negation after the patterns, or before one it does not match, holds.
        let kept = ["packages_a", "packages_d"];
        assert_eq!(npm_selected(&["packages/**", "!packages/b/**"]), kept);
        assert_eq!(npm_selected(&["!packages/b/**", "packages/**"]), kept);
        assert_eq!(npm_selected(&["packages/b/a", "!packages/b/**", "packages/**"]), kept);
        assert_eq!(npm_selected(&["!packages/b", "packages/*"]), kept);
        // `!packages/b` removes that directory only, not what is below it.
        assert_eq!(
            npm_selected(&["packages/**", "!packages/b", "packages/*"]),
            ["packages_a", "packages_b_a", "packages_b_c", "packages_d"]
        );
        // An even run of `!` is not a negation; braces work in a negation.
        assert_eq!(
            npm_selected(&["packages/*", "!!packages/d"]),
            ["packages_a", "packages_b", "packages_d"]
        );
        assert_eq!(npm_selected(&["packages/*", "!packages/{a,d}"]), ["packages_b"]);
        // A leading `/` or `./` is dropped.
        assert_eq!(npm_selected(&["/packages/*"]), ["packages_a", "packages_b", "packages_d"]);
        // npm's loop skips the negation after one it cancels, so the second stays.
        assert_eq!(
            npm_selected(&["!packages/b/**", "!packages/b/*", "packages/**", "packages/b/a"]),
            ["packages_a", "packages_b", "packages_d"]
        );
    }

    #[test]
    fn pnpm_workspace_yaml_takes_over_and_its_exclusions_ignore_order() {
        let yaml = |list: &str| {
            selected_by(
                r#"{"name":"root","workspaces":["nothing/*"]}"#,
                &[("pnpm-workspace.yaml", &format!("packages:\n{list}"))],
            )
        };
        // The root is a member; a `!` entry removes whatever its position.
        assert_eq!(
            yaml("  - 'packages/**'\n  - '!packages/b/**'\n  - packages/b/a\n"),
            ["packages_a", "packages_d", "root"]
        );
        assert_eq!(
            yaml("  - \"packages/b/a\"\n  - '!packages/b/**'  # comment\n\n  - packages/**\n"),
            ["packages_a", "packages_d", "root"]
        );
        assert_eq!(
            yaml("  - '!packages/b'\n  - 'packages/*'\n"),
            ["packages_a", "packages_d", "root"]
        );
        assert_eq!(
            yaml("  - 'packages/*'\n  - '!packages/b'\n  - 'packages/b'\n"),
            ["packages_a", "packages_d", "root"]
        );
        // Flow list, a list at the key's own indent, and other keys around it.
        let flow = selected_by(
            "{}",
            &[(
                "pnpm-workspace.yaml",
                "catalog:\n  x: 1\npackages: ['packages/a', \"packages/d\"] # c\n",
            )],
        );
        assert_eq!(flow, ["packages_a", "packages_d"]);
        let flat = selected_by(
            "{}",
            &[("pnpm-workspace.yaml", "packages:\n- packages/a\nonlyBuiltDependencies:\n  - x\n")],
        );
        assert_eq!(flat, ["packages_a"]);
    }

    #[test]
    fn pnpm_edges_include_the_root_and_skip_unnamed_members_and_odd_yaml_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("pnpm-workspace.yaml"), "packages:\n  - 'p/*'\n").unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"root","devDependencies":{"lib":"workspace:*"}}"#,
        )
        .unwrap();
        package(dir.path(), "p/lib", r#"{"name":"lib"}"#);
        package(dir.path(), "p/unnamed", r#"{"version":"1"}"#);
        let graph = npm_workspace_graph(dir.path()).unwrap().unwrap();
        assert_eq!(graph.packages.iter().map(String::as_str).collect::<Vec<_>>(), ["lib", "root"]);
        assert_eq!(
            graph.edges.into_iter().collect::<Vec<_>>(),
            [edge("root", "lib", NpmDependencyKind::Dev)]
        );
        // No `packages` key: only the root, which is no workspace here.
        fs::write(dir.path().join("pnpm-workspace.yaml"), "# nothing\ncatalog:\n  a: 1\n").unwrap();
        assert_eq!(npm_workspace_graph(dir.path()), Ok(None));
        for (yaml, wanted) in [
            ("packages: 'p/*'\n", "must be a list"),
            ("packages:\n  - name: x\n", "only plain and quoted"),
            ("packages:\n  - \"a\\\\b\"\n", "escapes"),
            ("packages:\n  - 'a\n", "unterminated"),
            ("packages:\n  - 'a' b\n", "text after"),
            ("packages: [a,\n  b]\n", "must end on its line"),
            ("packages:\n  - !tagged\n", "only plain and quoted"),
            ("packages:\n    foo: bar\n", "unsupported line"),
        ] {
            fs::write(dir.path().join("pnpm-workspace.yaml"), yaml).unwrap();
            let error = npm_workspace_graph(dir.path()).unwrap_err();
            assert!(error.contains(wanted), "{yaml:?}: {error}");
        }
        fs::write(dir.path().join("pnpm-workspace.yaml"), "packages:\n  - 'it''s'\n").unwrap();
        assert!(npm_workspace_graph(dir.path()).unwrap().is_some());
    }
}
