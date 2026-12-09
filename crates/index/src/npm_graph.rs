//! The dependency graph between the packages of an npm-style workspace: a root
//! `package.json` whose `workspaces` field lists the directories (or globs) that
//! hold the member packages.
//!
//! `workspaces` is an array of patterns, or an object with a `packages` array
//! (the Yarn form). A pattern selects directories that hold a `package.json`;
//! one that starts with `!` removes the directories it matches from the result,
//! whatever its position. Patterns follow the npm dialect of the
//! `workspace_glob` module. Only `package.json` is read: a `pnpm-workspace.yaml`
//! is not, and no lock file is. Nothing is run.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::workspace_glob::{expand, expand_braces, Dialect};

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

/// The directories a pattern selects, under `workspace`.
fn pattern_directories(workspace: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let pattern = pattern.strip_prefix("./").unwrap_or(pattern).trim_end_matches('/');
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
/// `None` when the workspace has no root `package.json` or it declares no
/// `workspaces`.
///
/// A dependency becomes an edge only when the package it names is a workspace
/// package; its version range is not checked, so an entry whose range the local
/// package would not satisfy still counts. `dependencies`, `devDependencies`,
/// `peerDependencies` and `optionalDependencies` stay apart as
/// [`NpmDependencyKind`]. The root package is not a workspace package.
///
/// # Errors
/// When `package.json` or a member's `package.json` cannot be read or is not
/// valid JSON, `workspaces` has the wrong shape, a pattern is malformed or
/// leaves the workspace, a member has no `name`, or two members share one.
pub fn npm_workspace_graph(workspace: &Path) -> Result<Option<NpmGraph>, String> {
    let manifest = workspace.join("package.json");
    if !manifest.exists() {
        return Ok(None);
    }
    let root = read_json(&manifest)?;
    let patterns = workspace_patterns(&root, &manifest)?;
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut selected = BTreeSet::<PathBuf>::new();
    let mut removed = BTreeSet::<PathBuf>::new();
    for pattern in &patterns {
        match pattern.strip_prefix('!') {
            Some(negated) => removed.extend(pattern_directories(workspace, negated)?),
            None => selected.extend(
                pattern_directories(workspace, pattern)?
                    .into_iter()
                    .filter(|directory| directory.join("package.json").is_file()),
            ),
        }
    }
    let mut members = Vec::<(String, serde_json::Value)>::new();
    for directory in selected.difference(&removed) {
        let path = directory.join("package.json");
        let value = read_json(&path)?;
        let Some(name) = value.get("name").and_then(|name| name.as_str()).map(str::to_string)
        else {
            return Err(format!("{} has no \"name\"", path.display()));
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
        package(dir.path(), "p/a", r#"{"version":"1"}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("has no \"name\""));
        package(dir.path(), "p/a", r#"{"name":"same"}"#);
        package(dir.path(), "p/b", r#"{"name":"same"}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("same"));
        package(dir.path(), "p/b", r#"{"name":"b","dependencies":[]}"#);
        assert!(npm_workspace_graph(dir.path()).unwrap_err().contains("must be an object"));
    }
}
