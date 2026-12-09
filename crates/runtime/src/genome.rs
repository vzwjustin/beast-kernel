//! Architecture genome: a baseline of the workspace's crate dependency graph,
//! and a report of what changed since.
//!
//! The graph is read by [`beast_index::workspace_dependency_graph`] from each
//! member's `Cargo.toml`. The baseline is `.beast/genome.json`: sorted, with no
//! timestamp, so the same graph always gives the same bytes. A person approves
//! that file, so [`genome_snapshot`] will not replace it unless told to.
//!
//! Drift is any difference between the file and the graph now: a crate added or
//! removed, or an edge added or removed, with dev and build edges kept apart
//! from normal ones. For each added edge the declared boundary rules answer
//! whether it is forbidden, through [`beast_index::boundary_forbids`], the same
//! predicate [`beast_index::check_workspace_boundaries`] uses. Cargo workspaces
//! only; nothing here runs `cargo`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use beast_index::{
    boundary_forbids, workspace_dependency_graph, Boundary, DependencyEdge, DependencyGraph,
    DependencyKind,
};
use beast_kernel::{BeastError, Result};
use serde::{Deserialize, Serialize};

/// The baseline file, relative to the workspace.
const GENOME_FILE: &str = ".beast/genome.json";

const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenomeFile {
    version: u32,
    crates: BTreeSet<String>,
    edges: BTreeSet<DependencyEdge>,
}

/// What [`genome_snapshot`] wrote.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct GenomeSnapshotInfo {
    pub path: String,
    pub crates: usize,
    pub edges: usize,
    /// True when an existing baseline was replaced.
    pub replaced: bool,
}

/// An edge present now and absent from the baseline.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct AddedEdge {
    pub from: String,
    pub to: String,
    pub kind: DependencyKind,
    /// A declared boundary rule forbids this dependency.
    pub forbidden: bool,
}

/// The difference between a baseline graph and the graph now. Every list is sorted.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct GenomeDrift {
    pub crates_added: Vec<String>,
    pub crates_removed: Vec<String>,
    pub edges_added: Vec<AddedEdge>,
    pub edges_removed: Vec<DependencyEdge>,
}

impl GenomeDrift {
    /// No difference at all.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.crates_added.is_empty()
            && self.crates_removed.is_empty()
            && self.edges_added.is_empty()
            && self.edges_removed.is_empty()
    }

    /// Added edges that a declared boundary forbids.
    #[must_use]
    pub fn forbidden_edges(&self) -> usize {
        self.edges_added.iter().filter(|edge| edge.forbidden).count()
    }

    /// One line for each change, or one line saying there is none.
    #[must_use]
    pub fn render(&self) -> String {
        if self.is_clean() {
            return "genome: no drift".to_string();
        }
        let mut lines = vec![format!(
            "genome: drift, {} added edge(s) ({} forbidden), {} removed edge(s), {} crate(s) added, {} removed",
            self.edges_added.len(),
            self.forbidden_edges(),
            self.edges_removed.len(),
            self.crates_added.len(),
            self.crates_removed.len(),
        )];
        lines.extend(self.crates_added.iter().map(|name| format!("crate added: {name}")));
        lines.extend(self.crates_removed.iter().map(|name| format!("crate removed: {name}")));
        for edge in &self.edges_added {
            let note = if edge.forbidden { " FORBIDDEN by a declared boundary" } else { "" };
            lines.push(format!(
                "edge added: {} -> {} ({}){note}",
                edge.from,
                edge.to,
                edge.kind.as_str()
            ));
        }
        for edge in &self.edges_removed {
            lines.push(format!(
                "edge removed: {} -> {} ({})",
                edge.from,
                edge.to,
                edge.kind.as_str()
            ));
        }
        lines.join("\n")
    }
}

/// Where the baseline lives for `workspace`.
#[must_use]
fn genome_snapshot_path(workspace: &Path) -> PathBuf {
    workspace.join(GENOME_FILE)
}

/// The bytes of the baseline file for `graph`: pretty JSON, sorted, one trailing newline.
fn snapshot_text(graph: &DependencyGraph) -> Result<String> {
    let file = GenomeFile {
        version: FORMAT_VERSION,
        crates: graph.crates.clone(),
        edges: graph.edges.clone(),
    };
    let mut text = serde_json::to_string_pretty(&file)
        .map_err(|error| BeastError::Other(format!("could not encode the genome: {error}")))?;
    text.push('\n');
    Ok(text)
}

fn current_graph(workspace: &Path) -> Result<DependencyGraph> {
    workspace_dependency_graph(workspace).map_err(BeastError::Invalid)
}

/// Record the workspace's crate dependency graph as the baseline.
///
/// An existing baseline is a person's approval, so it is kept unless `overwrite`
/// is true. The graph is read before anything is written, so a failure leaves
/// no file behind.
///
/// # Errors
/// [`BeastError::Conflict`] when a baseline exists and `overwrite` is false;
/// [`BeastError::Invalid`] when the workspace's manifests cannot be read.
pub fn genome_snapshot(workspace: &Path, overwrite: bool) -> Result<GenomeSnapshotInfo> {
    let graph = current_graph(workspace)?;
    let text = snapshot_text(&graph)?;
    let path = genome_snapshot_path(workspace);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let replaced = path.exists();
    if overwrite {
        fs::write(&path, &text)?;
    } else {
        let created = fs::OpenOptions::new().write(true).create_new(true).open(&path);
        match created {
            Ok(mut file) => file.write_all(text.as_bytes())?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(BeastError::Conflict(format!(
                    "{GENOME_FILE} already holds a baseline; keep it, or pass --overwrite to replace it"
                )));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(GenomeSnapshotInfo {
        path: GENOME_FILE.to_string(),
        crates: graph.crates.len(),
        edges: graph.edges.len(),
        replaced: replaced && overwrite,
    })
}

fn read_baseline(workspace: &Path) -> Result<DependencyGraph> {
    let path = genome_snapshot_path(workspace);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(BeastError::Invalid(format!(
                "no genome baseline at {GENOME_FILE}; run `beast genome snapshot` first"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let file: GenomeFile = serde_json::from_str(&text)
        .map_err(|error| BeastError::Invalid(format!("{GENOME_FILE} does not parse: {error}")))?;
    if file.version != FORMAT_VERSION {
        return Err(BeastError::Invalid(format!(
            "{GENOME_FILE} has format version {}, this build reads version {FORMAT_VERSION}",
            file.version
        )));
    }
    Ok(DependencyGraph { crates: file.crates, edges: file.edges })
}

/// Compare two graphs. An added edge is forbidden when `rules` forbid it.
#[must_use]
fn diff_genome(
    baseline: &DependencyGraph,
    current: &DependencyGraph,
    rules: &[Boundary],
) -> GenomeDrift {
    GenomeDrift {
        crates_added: current.crates.difference(&baseline.crates).cloned().collect(),
        crates_removed: baseline.crates.difference(&current.crates).cloned().collect(),
        edges_added: current
            .edges
            .difference(&baseline.edges)
            .map(|edge| AddedEdge {
                from: edge.from.clone(),
                to: edge.to.clone(),
                kind: edge.kind,
                forbidden: boundary_forbids(rules, &edge.from, &edge.to),
            })
            .collect(),
        edges_removed: baseline.edges.difference(&current.edges).cloned().collect(),
    }
}

/// What changed in the workspace's crate dependency graph since the baseline.
///
/// The declared boundary rules are read from the same files `beast contracts`
/// reads.
///
/// # Errors
/// [`BeastError::Invalid`] when there is no baseline, it does not parse, or the
/// workspace's manifests cannot be read.
pub fn genome_drift(workspace: &Path) -> Result<GenomeDrift> {
    let baseline = read_baseline(workspace)?;
    let current = current_graph(workspace)?;
    let rules = crate::architecture_rules(workspace)?;
    Ok(diff_genome(&baseline, &current, &rules))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(crates: &[&str], edges: &[(&str, &str, DependencyKind)]) -> DependencyGraph {
        DependencyGraph {
            crates: crates.iter().map(|name| (*name).to_string()).collect(),
            edges: edges
                .iter()
                .map(|(from, to, kind)| DependencyEdge {
                    from: (*from).into(),
                    to: (*to).into(),
                    kind: *kind,
                })
                .collect(),
        }
    }

    fn write_member(root: &Path, dir: &str, manifest: &str) {
        let path = root.join("crates").join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("Cargo.toml"), manifest).unwrap();
    }

    #[test]
    fn diff_reports_added_and_removed_edges_and_crates_and_flags_forbidden_ones() {
        use DependencyKind::{Dev, Normal};
        let baseline = graph(&["a", "b", "old"], &[("a", "b", Normal), ("old", "a", Normal)]);
        let current = graph(
            &["a", "b", "new"],
            &[("a", "b", Normal), ("b", "a", Normal), ("new", "a", Dev), ("a", "b", Dev)],
        );
        let rules = [Boundary { crate_name: "b".into(), forbidden_dependencies: vec!["a".into()] }];
        let drift = diff_genome(&baseline, &current, &rules);
        assert_eq!(drift.crates_added, ["new"]);
        assert_eq!(drift.crates_removed, ["old"]);
        let added: Vec<_> = drift
            .edges_added
            .iter()
            .map(|edge| (edge.from.as_str(), edge.to.as_str(), edge.kind, edge.forbidden))
            .collect();
        assert_eq!(
            added,
            [("a", "b", Dev, false), ("b", "a", Normal, true), ("new", "a", Dev, false)]
        );
        assert_eq!(drift.edges_removed.len(), 1);
        assert_eq!(drift.edges_removed[0].from, "old");
        assert_eq!(drift.forbidden_edges(), 1);
        assert!(!drift.is_clean());
        let text = drift.render();
        assert!(text.contains("edge added: b -> a (normal) FORBIDDEN"), "{text}");
        assert!(text.contains("edge added: a -> b (dev)\n"), "{text}");
        assert!(text.contains("edge removed: old -> a (normal)"), "{text}");
        assert!(text.contains("crate added: new") && text.contains("crate removed: old"));
    }

    #[test]
    fn dev_and_normal_edges_between_the_same_crates_are_different_edges() {
        use DependencyKind::{Dev, Normal};
        let baseline = graph(&["a", "b"], &[("a", "b", Dev)]);
        let moved = graph(&["a", "b"], &[("a", "b", Normal)]);
        let drift = diff_genome(&baseline, &moved, &[]);
        assert_eq!(drift.edges_added.len(), 1);
        assert_eq!(drift.edges_removed.len(), 1);
        assert!(diff_genome(&baseline, &baseline, &[]).is_clean());
        assert_eq!(diff_genome(&baseline, &baseline, &[]).render(), "genome: no drift");
    }

    #[test]
    fn the_same_graph_gives_the_same_bytes_whatever_order_it_was_built_in() {
        use DependencyKind::{Dev, Normal};
        let first =
            graph(&["z", "a", "m"], &[("z", "a", Dev), ("a", "m", Normal), ("a", "m", Dev)]);
        let second =
            graph(&["m", "z", "a"], &[("a", "m", Dev), ("a", "m", Normal), ("z", "a", Dev)]);
        let text = snapshot_text(&first).unwrap();
        assert_eq!(text, snapshot_text(&second).unwrap());
        assert!(text.ends_with("}\n") && text.contains("\"version\": 1"));
        let crates = text.find("\"a\"").unwrap();
        assert!(crates < text.find("\"m\"").unwrap() && crates < text.find("\"z\"").unwrap());
        let normal = text.find("\"normal\"").unwrap();
        assert!(normal < text.find("\"dev\"").unwrap(), "{text}");
    }

    #[test]
    fn snapshot_then_drift_round_trips_on_disk_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        write_member(dir.path(), "a", "[package]\nname = \"a\"\n");
        write_member(dir.path(), "b", "[package]\nname = \"b\"\n");
        let first = genome_snapshot(dir.path(), false).unwrap();
        assert_eq!(
            first,
            GenomeSnapshotInfo { path: GENOME_FILE.into(), crates: 2, edges: 0, replaced: false }
        );
        let bytes = fs::read(genome_snapshot_path(dir.path())).unwrap();
        assert!(genome_drift(dir.path()).unwrap().is_clean());

        write_member(
            dir.path(),
            "b",
            "[package]\nname = \"b\"\n\n[dev-dependencies]\na = { path = \"../a\" }\n",
        );
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.edges_added.len(), 1);
        assert_eq!(drift.edges_added[0].kind, DependencyKind::Dev);

        let refused = genome_snapshot(dir.path(), false).unwrap_err();
        assert!(matches!(refused, BeastError::Conflict(_)), "{refused}");
        assert_eq!(fs::read(genome_snapshot_path(dir.path())).unwrap(), bytes, "kept as it was");
        let replaced = genome_snapshot(dir.path(), true).unwrap();
        assert!(replaced.replaced && replaced.edges == 1);
        assert!(genome_drift(dir.path()).unwrap().is_clean());
    }

    #[test]
    fn drift_without_a_baseline_or_with_a_broken_one_is_an_error_not_a_pass() {
        let dir = tempfile::tempdir().unwrap();
        write_member(dir.path(), "a", "[package]\nname = \"a\"\n");
        let missing = genome_drift(dir.path()).unwrap_err().to_string();
        assert!(missing.contains("beast genome snapshot"), "{missing}");
        fs::create_dir_all(dir.path().join(".beast")).unwrap();
        fs::write(genome_snapshot_path(dir.path()), "not json").unwrap();
        assert!(genome_drift(dir.path()).unwrap_err().to_string().contains("does not parse"));
        fs::write(
            genome_snapshot_path(dir.path()),
            "{\"version\": 9, \"crates\": [], \"edges\": []}",
        )
        .unwrap();
        assert!(genome_drift(dir.path()).unwrap_err().to_string().contains("version 9"));
    }

    #[test]
    fn a_failed_snapshot_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        write_member(dir.path(), "a", "[package\n");
        assert!(genome_snapshot(dir.path(), false).is_err());
        assert!(!dir.path().join(".beast").exists());
    }

    #[test]
    fn drift_asks_the_declared_boundary_rules() {
        let dir = tempfile::tempdir().unwrap();
        write_member(dir.path(), "a", "[package]\nname = \"a\"\n");
        write_member(dir.path(), "b", "[package]\nname = \"b\"\n");
        genome_snapshot(dir.path(), false).unwrap();
        fs::write(
            dir.path().join(".beast/architecture.toml"),
            "[[boundary]]\ncrate_name = \"a\"\nforbidden_dependencies = [\"b\"]\n",
        )
        .unwrap();
        write_member(
            dir.path(),
            "a",
            "[package]\nname = \"a\"\n\n[dependencies]\nb = { path = \"../b\" }\n",
        );
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.forbidden_edges(), 1);
        // The boundary check itself reports the same dependency.
        assert_eq!(crate::check_architecture(dir.path()).unwrap().len(), 1);
    }
}
