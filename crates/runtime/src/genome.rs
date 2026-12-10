//! Architecture genome: a baseline of the workspace's dependency graphs, and a
//! report of what changed since.
//!
//! Two ecosystems are read, each from its manifests only (nothing runs `cargo`
//! or `npm`, and no lock file is read):
//!
//! - Cargo: [`beast_index::workspace_dependency_graph`] reads each member's
//!   `Cargo.toml`: the crates, the edges between them (normal, dev and build
//!   kept apart), each crate's declared feature names, and, for each edge,
//!   whether it is optional and which features of the dependency it enables,
//!   including those a `[features]` entry `"dep/feat"` turns on.
//! - npm: [`beast_index::npm_workspace_graph`] reads a root `package.json` with
//!   `workspaces`, or a `pnpm-workspace.yaml` when there is one: the packages and
//!   the edges between them (`dependencies`,
//!   `devDependencies`, `peerDependencies` and `optionalDependencies` kept
//!   apart). It is part of the genome when the root declares workspaces. A
//!   repository with both snapshots both; one with only npm workspaces has an
//!   empty Cargo graph.
//!
//! The baseline is `.beast/genome.json`: sorted, with no timestamp, so the same
//! graphs always give the same bytes. A person approves that file, so
//! [`genome_snapshot`] will not replace it unless told to. A file written before
//! features and npm were recorded has no `features` field. That means unknown,
//! not empty: such a baseline reports crate and edge drift as before and says
//! nothing about features or npm until it is replaced with `--overwrite`.
//!
//! Drift is any difference between the file and the graphs now: a crate, feature
//! or edge added or removed, an edge whose optional flag or enabled features
//! changed, and the same for npm packages and edges. For each added Cargo edge
//! the declared boundary rules answer whether it is forbidden, through
//! [`beast_index::boundary_forbids`], the same predicate
//! [`beast_index::check_workspace_boundaries`] uses. Boundary rules name crates,
//! so they are not applied to npm edges.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use beast_index::{
    boundary_forbids, has_cargo_workspace, npm_workspace_graph, workspace_dependency_graph,
    Boundary, DependencyEdge, DependencyGraph, DependencyKind, EdgeFeatures, NpmEdge, NpmGraph,
};
use beast_kernel::{BeastError, Result};
use serde::{Deserialize, Serialize};

/// The baseline file, relative to the workspace.
const GENOME_FILE: &str = ".beast/genome.json";

const FORMAT_VERSION: u32 = 1;

/// What one Cargo edge declares about optionality and features, in the file.
#[derive(Debug, Serialize, Deserialize)]
struct EdgeDetailEntry {
    from: String,
    to: String,
    kind: DependencyKind,
    #[serde(flatten)]
    details: EdgeFeatures,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NpmGenome {
    packages: BTreeSet<String>,
    edges: BTreeSet<NpmEdge>,
}

/// `crates` and `edges` are the Cargo graph, as in the first format. The other
/// fields were added later; a file without them still reads. `features` is
/// written whenever the file is, even when empty, so its presence marks a file
/// that records features and npm.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenomeFile {
    version: u32,
    crates: BTreeSet<String>,
    edges: BTreeSet<DependencyEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    features: Option<BTreeMap<String, BTreeSet<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edge_features: Option<Vec<EdgeDetailEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    npm: Option<NpmGenome>,
}

/// The graphs of every ecosystem found in the workspace.
#[derive(Debug, Default)]
struct Genome {
    /// Empty when the workspace has npm workspaces and no Cargo workspace.
    cargo: DependencyGraph,
    npm: Option<NpmGraph>,
}

/// A baseline read from disk.
#[derive(Debug)]
struct Baseline {
    genome: Genome,
    /// The file records features and npm. When false, a missing field means
    /// "not recorded", and drift in features and npm cannot be told.
    records_features: bool,
}

/// What [`genome_snapshot`] wrote.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct GenomeSnapshotInfo {
    pub path: String,
    /// Cargo crates.
    pub crates: usize,
    /// Cargo edges.
    pub edges: usize,
    /// Declared Cargo feature names, over all crates.
    pub features: usize,
    /// npm workspace packages and the edges between them.
    pub npm_packages: usize,
    pub npm_edges: usize,
    /// The ecosystems recorded: `cargo`, `npm`, or both.
    pub ecosystems: Vec<String>,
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

/// A Cargo feature a crate declares now and did not (or the reverse).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct FeatureChange {
    #[serde(rename = "crate")]
    pub crate_name: String,
    pub feature: String,
}

/// A Cargo edge present in both graphs whose optional flag, default-features
/// flag or enabled features differ.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct EdgeFeatureChange {
    pub from: String,
    pub to: String,
    pub kind: DependencyKind,
    pub before: EdgeFeatures,
    pub after: EdgeFeatures,
}

/// Drift in the npm workspace graph. Every list is sorted.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct NpmDrift {
    pub packages_added: Vec<String>,
    pub packages_removed: Vec<String>,
    pub edges_added: Vec<NpmEdge>,
    pub edges_removed: Vec<NpmEdge>,
}

impl NpmDrift {
    fn is_clean(&self) -> bool {
        self.packages_added.is_empty()
            && self.packages_removed.is_empty()
            && self.edges_added.is_empty()
            && self.edges_removed.is_empty()
    }

    fn changes(&self) -> usize {
        self.packages_added.len()
            + self.packages_removed.len()
            + self.edges_added.len()
            + self.edges_removed.len()
    }
}

/// The difference between a baseline and the graphs now. Every list is sorted.
///
/// The Cargo fields come first and keep their first-format names; the feature
/// lists and `npm` are empty when the baseline did not record them.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct GenomeDrift {
    pub crates_added: Vec<String>,
    pub crates_removed: Vec<String>,
    pub edges_added: Vec<AddedEdge>,
    pub edges_removed: Vec<DependencyEdge>,
    /// Features declared now, in crates present in both graphs.
    pub features_added: Vec<FeatureChange>,
    pub features_removed: Vec<FeatureChange>,
    pub edge_features_changed: Vec<EdgeFeatureChange>,
    pub npm: NpmDrift,
}

impl GenomeDrift {
    /// No difference at all.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.crates_added.is_empty()
            && self.crates_removed.is_empty()
            && self.edges_added.is_empty()
            && self.edges_removed.is_empty()
            && self.feature_changes() == 0
            && self.npm.is_clean()
    }

    fn feature_changes(&self) -> usize {
        self.features_added.len() + self.features_removed.len() + self.edge_features_changed.len()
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
        let mut summary = format!(
            "genome: drift, {} added edge(s) ({} forbidden), {} removed edge(s), {} crate(s) added, {} removed",
            self.edges_added.len(),
            self.forbidden_edges(),
            self.edges_removed.len(),
            self.crates_added.len(),
            self.crates_removed.len(),
        );
        if self.feature_changes() > 0 {
            summary.push_str(&format!(", {} feature change(s)", self.feature_changes()));
        }
        if self.npm.changes() > 0 {
            summary.push_str(&format!(", {} npm change(s)", self.npm.changes()));
        }
        let mut lines = vec![summary];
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
        for change in &self.features_added {
            lines.push(format!("feature added: {}/{}", change.crate_name, change.feature));
        }
        for change in &self.features_removed {
            lines.push(format!("feature removed: {}/{}", change.crate_name, change.feature));
        }
        for change in &self.edge_features_changed {
            lines.push(format!(
                "edge features changed: {} -> {} ({}): {}",
                change.from,
                change.to,
                change.kind.as_str(),
                describe_edge_features(&change.before, &change.after)
            ));
        }
        lines.extend(
            self.npm.packages_added.iter().map(|name| format!("npm package added: {name}")),
        );
        lines.extend(
            self.npm.packages_removed.iter().map(|name| format!("npm package removed: {name}")),
        );
        for (label, edges) in
            [("added", &self.npm.edges_added), ("removed", &self.npm.edges_removed)]
        {
            for edge in edges {
                lines.push(format!(
                    "npm edge {label}: {} -> {} ({})",
                    edge.from,
                    edge.to,
                    edge.kind.as_str()
                ));
            }
        }
        lines.join("\n")
    }
}

/// What differs between two edge feature sets, for one report line.
fn describe_edge_features(before: &EdgeFeatures, after: &EdgeFeatures) -> String {
    let mut parts = Vec::new();
    if before.optional != after.optional {
        parts.push(format!("optional {} -> {}", before.optional, after.optional));
    }
    if before.default_features != after.default_features {
        parts.push(format!(
            "default-features {} -> {}",
            before.default_features, after.default_features
        ));
    }
    let added: Vec<&str> =
        after.features.difference(&before.features).map(String::as_str).collect();
    let removed: Vec<&str> =
        before.features.difference(&after.features).map(String::as_str).collect();
    if !added.is_empty() || !removed.is_empty() {
        let signed = added
            .iter()
            .map(|name| format!("+{name}"))
            .chain(removed.iter().map(|name| format!("-{name}")))
            .collect::<Vec<_>>();
        parts.push(format!("features {}", signed.join(" ")));
    }
    parts.join("; ")
}

/// Where the baseline lives for `workspace`.
#[must_use]
fn genome_snapshot_path(workspace: &Path) -> PathBuf {
    workspace.join(GENOME_FILE)
}

/// The bytes of the baseline file for `genome`: pretty JSON, sorted, one
/// trailing newline.
fn snapshot_text(genome: &Genome) -> Result<String> {
    let cargo = &genome.cargo;
    let mut features: BTreeMap<String, BTreeSet<String>> =
        cargo.crates.iter().map(|name| (name.clone(), BTreeSet::new())).collect();
    for (name, declared) in &cargo.features {
        features.entry(name.clone()).or_default().extend(declared.iter().cloned());
    }
    let file = GenomeFile {
        version: FORMAT_VERSION,
        crates: cargo.crates.clone(),
        edges: cargo.edges.clone(),
        features: Some(features),
        edge_features: Some(
            cargo
                .edge_details
                .iter()
                .map(|(edge, details)| EdgeDetailEntry {
                    from: edge.from.clone(),
                    to: edge.to.clone(),
                    kind: edge.kind,
                    details: details.clone(),
                })
                .collect(),
        ),
        npm: genome
            .npm
            .as_ref()
            .map(|npm| NpmGenome { packages: npm.packages.clone(), edges: npm.edges.clone() }),
    };
    let mut text = serde_json::to_string_pretty(&file)
        .map_err(|error| BeastError::Other(format!("could not encode the genome: {error}")))?;
    text.push('\n');
    Ok(text)
}

/// Read every ecosystem the workspace declares. The Cargo graph is read when
/// there is a Cargo workspace, and also when there is nothing else, so a
/// directory with neither fails with the Cargo reader's error.
fn current_genome(workspace: &Path) -> Result<Genome> {
    let npm = npm_workspace_graph(workspace).map_err(BeastError::Invalid)?;
    let cargo = if npm.is_none() || has_cargo_workspace(workspace) {
        workspace_dependency_graph(workspace).map_err(BeastError::Invalid)?
    } else {
        DependencyGraph::default()
    };
    Ok(Genome { cargo, npm })
}

/// Record the workspace's dependency graphs (Cargo and, when declared, npm
/// workspaces) as the baseline.
///
/// An existing baseline is a person's approval, so it is kept unless `overwrite`
/// is true. The graphs are read before anything is written, so a failure leaves
/// no file behind.
///
/// # Errors
/// [`BeastError::Conflict`] when a baseline exists and `overwrite` is false;
/// [`BeastError::Invalid`] when the workspace's manifests cannot be read.
pub fn genome_snapshot(workspace: &Path, overwrite: bool) -> Result<GenomeSnapshotInfo> {
    let genome = current_genome(workspace)?;
    let text = snapshot_text(&genome)?;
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
    let mut ecosystems = Vec::new();
    if !genome.cargo.crates.is_empty() {
        ecosystems.push("cargo".to_string());
    }
    if genome.npm.is_some() {
        ecosystems.push("npm".to_string());
    }
    Ok(GenomeSnapshotInfo {
        path: GENOME_FILE.to_string(),
        crates: genome.cargo.crates.len(),
        edges: genome.cargo.edges.len(),
        features: genome.cargo.features.values().map(BTreeSet::len).sum(),
        npm_packages: genome.npm.as_ref().map_or(0, |npm| npm.packages.len()),
        npm_edges: genome.npm.as_ref().map_or(0, |npm| npm.edges.len()),
        ecosystems,
        replaced: replaced && overwrite,
    })
}

fn read_baseline(workspace: &Path) -> Result<Baseline> {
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
    let records_features = file.features.is_some();
    let cargo = DependencyGraph {
        crates: file.crates,
        edges: file.edges,
        features: file.features.unwrap_or_default(),
        edge_details: file
            .edge_features
            .unwrap_or_default()
            .into_iter()
            .map(|entry| {
                (DependencyEdge { from: entry.from, to: entry.to, kind: entry.kind }, entry.details)
            })
            .collect(),
    };
    let npm = file.npm.map(|npm| NpmGraph { packages: npm.packages, edges: npm.edges });
    Ok(Baseline { genome: Genome { cargo, npm }, records_features })
}

/// Compare two Cargo graphs' crates and edges. An added edge is forbidden when
/// `rules` forbid it.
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
        ..GenomeDrift::default()
    }
}

/// Fill in the feature differences between two Cargo graphs that both record
/// features. A crate present in only one graph is a crate change, not a feature
/// change. A crate or edge the baseline has no entry for is skipped: unknown is
/// not drift.
fn diff_features(drift: &mut GenomeDrift, baseline: &DependencyGraph, current: &DependencyGraph) {
    for (name, now) in &current.features {
        let Some(before) = baseline.features.get(name) else {
            continue;
        };
        let change =
            |feature: &String| FeatureChange { crate_name: name.clone(), feature: feature.clone() };
        drift.features_added.extend(now.difference(before).map(change));
        drift.features_removed.extend(before.difference(now).map(change));
    }
    for (edge, now) in &current.edge_details {
        let Some(before) = baseline.edge_details.get(edge) else {
            continue;
        };
        if before != now && baseline.edges.contains(edge) {
            drift.edge_features_changed.push(EdgeFeatureChange {
                from: edge.from.clone(),
                to: edge.to.clone(),
                kind: edge.kind,
                before: before.clone(),
                after: now.clone(),
            });
        }
    }
}

/// Compare two npm graphs; a missing graph is an empty one.
fn diff_npm(baseline: Option<&NpmGraph>, current: Option<&NpmGraph>) -> NpmDrift {
    let empty = NpmGraph::default();
    let (baseline, current) = (baseline.unwrap_or(&empty), current.unwrap_or(&empty));
    NpmDrift {
        packages_added: current.packages.difference(&baseline.packages).cloned().collect(),
        packages_removed: baseline.packages.difference(&current.packages).cloned().collect(),
        edges_added: current.edges.difference(&baseline.edges).cloned().collect(),
        edges_removed: baseline.edges.difference(&current.edges).cloned().collect(),
    }
}

/// Compare a baseline with the graphs now. Features and npm are compared only
/// when the baseline records them.
fn diff_all(baseline: &Baseline, current: &Genome, rules: &[Boundary]) -> GenomeDrift {
    let mut drift = diff_genome(&baseline.genome.cargo, &current.cargo, rules);
    if baseline.records_features {
        diff_features(&mut drift, &baseline.genome.cargo, &current.cargo);
        drift.npm = diff_npm(baseline.genome.npm.as_ref(), current.npm.as_ref());
    }
    drift
}

/// What changed in the workspace's dependency graphs since the baseline.
///
/// The declared boundary rules are read from the same files `beast contracts`
/// reads.
///
/// # Errors
/// [`BeastError::Invalid`] when there is no baseline, it does not parse, or the
/// workspace's manifests cannot be read.
pub fn genome_drift(workspace: &Path) -> Result<GenomeDrift> {
    let baseline = read_baseline(workspace)?;
    let current = current_genome(workspace)?;
    let rules = crate::architecture_rules(workspace)?;
    Ok(diff_all(&baseline, &current, &rules))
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
            ..DependencyGraph::default()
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
        let text = snapshot_text(&Genome { cargo: first, npm: None }).unwrap();
        assert_eq!(text, snapshot_text(&Genome { cargo: second, npm: None }).unwrap());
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
            GenomeSnapshotInfo {
                path: GENOME_FILE.into(),
                crates: 2,
                edges: 0,
                features: 0,
                npm_packages: 0,
                npm_edges: 0,
                ecosystems: vec!["cargo".into()],
                replaced: false,
            }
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

    fn write_package(root: &Path, dir: &str, json: &str) {
        let path = root.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("package.json"), json).unwrap();
    }

    fn features_workspace(dir: &Path) {
        write_member(dir, "lib", "[package]\nname = \"lib\"\n[features]\nfast = []\nslow = []\n");
        write_member(
            dir,
            "app",
            "[package]\nname = \"app\"\n[features]\ndefault = []\n[dependencies]\n\
             lib = { path = \"../lib\", features = [\"fast\"] }\n",
        );
    }

    #[test]
    fn feature_drift_names_added_and_removed_features_and_changed_edges() {
        let dir = tempfile::tempdir().unwrap();
        features_workspace(dir.path());
        let info = genome_snapshot(dir.path(), false).unwrap();
        assert_eq!((info.features, info.edges), (3, 1));
        let text = fs::read_to_string(genome_snapshot_path(dir.path())).unwrap();
        assert!(text.contains("\"features\"") && text.contains("\"edge_features\""), "{text}");
        assert!(genome_drift(dir.path()).unwrap().is_clean());

        // lib loses `slow` and gains `extra`; app's edge turns on `slow`, drops
        // default features and becomes optional.
        write_member(
            dir.path(),
            "lib",
            "[package]\nname = \"lib\"\n[features]\nfast = []\nextra = []\n",
        );
        write_member(
            dir.path(),
            "app",
            "[package]\nname = \"app\"\n[features]\ndefault = []\n[dependencies]\n\
             lib = { path = \"../lib\", features = [\"slow\"], default-features = false, optional = true }\n",
        );
        let drift = genome_drift(dir.path()).unwrap();
        let named = |list: &[FeatureChange]| -> Vec<String> {
            list.iter().map(|change| format!("{}/{}", change.crate_name, change.feature)).collect()
        };
        // `app` also gains the implicit feature `lib`, because `lib` became optional.
        assert_eq!(named(&drift.features_added), ["app/lib", "lib/extra"]);
        assert_eq!(named(&drift.features_removed), ["lib/slow"]);
        assert_eq!(drift.edge_features_changed.len(), 1);
        let change = &drift.edge_features_changed[0];
        assert_eq!((change.from.as_str(), change.to.as_str()), ("app", "lib"));
        assert!(!change.before.optional && change.after.optional);
        assert!(change.before.default_features && !change.after.default_features);
        assert!(drift.edges_added.is_empty() && drift.edges_removed.is_empty());
        assert!(drift.crates_added.is_empty() && !drift.is_clean());
        let text = drift.render();
        assert!(text.contains(", 4 feature change(s)"), "{text}");
        assert!(text.contains("feature added: lib/extra"), "{text}");
        assert!(text.contains("feature removed: lib/slow"), "{text}");
        assert!(
            text.contains(
                "edge features changed: app -> lib (normal): optional false -> true; default-features true -> false; features +slow -fast"
            ),
            "{text}"
        );
        // Approving the new graph clears it.
        genome_snapshot(dir.path(), true).unwrap();
        assert!(genome_drift(dir.path()).unwrap().is_clean());
    }

    #[test]
    fn a_new_crate_does_not_report_all_its_features() {
        let dir = tempfile::tempdir().unwrap();
        features_workspace(dir.path());
        genome_snapshot(dir.path(), false).unwrap();
        write_member(dir.path(), "extra", "[package]\nname = \"extra\"\n[features]\nf = []\n");
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.crates_added, ["extra"]);
        assert!(drift.features_added.is_empty(), "a new crate is a crate change");
    }

    #[test]
    fn a_baseline_from_before_features_reads_and_reports_unknown_not_drift() {
        let dir = tempfile::tempdir().unwrap();
        features_workspace(dir.path());
        // What the first format wrote: crates and edges only.
        fs::create_dir_all(dir.path().join(".beast")).unwrap();
        fs::write(
            genome_snapshot_path(dir.path()),
            "{\n  \"version\": 1,\n  \"crates\": [\"app\", \"lib\"],\n  \"edges\": [\n    {\"from\": \"app\", \"to\": \"lib\", \"kind\": \"normal\"}\n  ]\n}\n",
        )
        .unwrap();
        // The workspace now has features everywhere and an npm workspace; none of it is drift.
        fs::write(dir.path().join("package.json"), "{\"workspaces\":[\"packages/*\"]}").unwrap();
        write_package(dir.path(), "packages/a", "{\"name\":\"a\"}");
        let clean = genome_drift(dir.path()).unwrap();
        assert!(clean.is_clean(), "{}", clean.render());
        assert_eq!(clean.render(), "genome: no drift");
        // Crate and edge drift is still reported against it.
        write_member(
            dir.path(),
            "lib",
            "[package]\nname = \"lib\"\n[dependencies]\napp = { path = \"../app\" }\n",
        );
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.edges_added.len(), 1);
        assert!(drift.features_added.is_empty() && drift.features_removed.is_empty());
        assert!(drift.edge_features_changed.is_empty() && drift.npm == NpmDrift::default());
        // Replacing it records features and npm, and then they count.
        genome_snapshot(dir.path(), true).unwrap();
        assert!(genome_drift(dir.path()).unwrap().is_clean());
        write_package(dir.path(), "packages/b", "{\"name\":\"b\"}");
        assert_eq!(genome_drift(dir.path()).unwrap().npm.packages_added, ["b"]);
    }

    #[test]
    fn a_new_format_baseline_that_recorded_no_npm_reports_a_new_npm_workspace() {
        let dir = tempfile::tempdir().unwrap();
        features_workspace(dir.path());
        genome_snapshot(dir.path(), false).unwrap();
        assert!(!fs::read_to_string(genome_snapshot_path(dir.path())).unwrap().contains("npm"));
        fs::write(dir.path().join("package.json"), "{\"workspaces\":[\"packages/*\"]}").unwrap();
        write_package(dir.path(), "packages/a", "{\"name\":\"a\"}");
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.npm.packages_added, ["a"]);
        assert!(drift.render().contains("npm package added: a"), "{}", drift.render());
    }

    #[test]
    fn npm_only_workspace_round_trips_and_reports_package_and_edge_drift_by_section() {
        use beast_index::NpmDependencyKind::{Dependencies, Dev, Peer};
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            "{\"name\":\"root\",\"workspaces\":{\"packages\":[\"packages/*\"]}}",
        )
        .unwrap();
        write_package(dir.path(), "packages/core", "{\"name\":\"core\"}");
        write_package(
            dir.path(),
            "packages/app",
            "{\"name\":\"app\",\"dependencies\":{\"core\":\"1\"}}",
        );
        let info = genome_snapshot(dir.path(), false).unwrap();
        assert_eq!(
            (info.crates, info.npm_packages, info.npm_edges, info.ecosystems.as_slice()),
            (0, 2, 1, ["npm".to_string()].as_slice())
        );
        assert!(genome_drift(dir.path()).unwrap().is_clean());

        write_package(
            dir.path(),
            "packages/app",
            "{\"name\":\"app\",\"devDependencies\":{\"core\":\"1\"},\"peerDependencies\":{\"core\":\"1\"}}",
        );
        write_package(
            dir.path(),
            "packages/ui",
            "{\"name\":\"ui\",\"dependencies\":{\"app\":\"1\"}}",
        );
        let drift = genome_drift(dir.path()).unwrap();
        assert!(drift.edges_added.is_empty() && drift.crates_added.is_empty());
        assert_eq!(drift.npm.packages_added, ["ui"]);
        let edge = |from: &str, to: &str, kind| NpmEdge { from: from.into(), to: to.into(), kind };
        assert_eq!(
            drift.npm.edges_added,
            [edge("app", "core", Dev), edge("app", "core", Peer), edge("ui", "app", Dependencies)]
        );
        assert_eq!(drift.npm.edges_removed, [edge("app", "core", Dependencies)]);
        let text = drift.render();
        assert!(text.contains(", 5 npm change(s)"), "{text}");
        assert!(text.contains("npm edge added: app -> core (dev)"), "{text}");
        assert!(text.contains("npm edge removed: app -> core (dependencies)"), "{text}");
        assert!(text.contains("npm package added: ui"), "{text}");
        fs::remove_dir_all(dir.path().join("packages/core")).unwrap();
        let removed = genome_drift(dir.path()).unwrap();
        assert_eq!(removed.npm.packages_removed, ["core"]);
        assert!(removed.render().contains("npm package removed: core"));
    }

    #[test]
    fn a_mixed_repository_records_both_ecosystems_and_reports_each_by_label() {
        let dir = tempfile::tempdir().unwrap();
        features_workspace(dir.path());
        fs::write(dir.path().join("package.json"), "{\"workspaces\":[\"web/*\"]}").unwrap();
        write_package(dir.path(), "web/a", "{\"name\":\"a\"}");
        write_package(dir.path(), "web/b", "{\"name\":\"b\"}");
        let info = genome_snapshot(dir.path(), false).unwrap();
        assert_eq!(info.ecosystems, ["cargo", "npm"]);
        assert_eq!((info.crates, info.npm_packages), (2, 2));
        assert!(genome_drift(dir.path()).unwrap().is_clean());
        write_package(dir.path(), "web/b", "{\"name\":\"b\",\"dependencies\":{\"a\":\"1\"}}");
        write_member(dir.path(), "extra", "[package]\nname = \"extra\"\n");
        let drift = genome_drift(dir.path()).unwrap();
        assert_eq!(drift.crates_added, ["extra"]);
        assert_eq!(drift.npm.edges_added.len(), 1);
        let text = drift.render();
        assert!(
            text.contains("crate added: extra") && text.contains("npm edge added: b -> a"),
            "{text}"
        );
    }

    #[test]
    fn the_same_workspace_gives_the_same_bytes_whatever_order_it_was_written_in() {
        let build = |order: &[&str]| {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("package.json"), "{\"workspaces\":[\"p/*\"]}").unwrap();
            for name in order {
                write_package(
                    dir.path(),
                    &format!("p/{name}"),
                    &format!(
                        "{{\"name\":\"{name}\",\"devDependencies\":{{\"c\":\"1\",\"a\":\"1\"}}}}"
                    ),
                );
                write_member(
                    dir.path(),
                    name,
                    &format!("[package]\nname = \"{name}\"\n[features]\nz = []\na = []\n"),
                );
            }
            genome_snapshot(dir.path(), false).unwrap();
            fs::read_to_string(genome_snapshot_path(dir.path())).unwrap()
        };
        assert_eq!(build(&["a", "b", "c"]), build(&["c", "a", "b"]));
    }

    #[test]
    fn glob_member_patterns_reach_the_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"deep/**\", \"libs/lib-*\"]\nexclude = [\"deep/one/skip\"]\n",
        )
        .unwrap();
        for (path, name) in [
            ("deep/one/a", "a"),
            ("deep/one/skip", "skip"),
            ("libs/lib-x", "x"),
            ("libs/other", "o"),
        ] {
            let full = dir.path().join(path);
            fs::create_dir_all(&full).unwrap();
            fs::write(full.join("Cargo.toml"), format!("[package]\nname = \"{name}\"\n")).unwrap();
        }
        let info = genome_snapshot(dir.path(), false).unwrap();
        assert_eq!(info.crates, 2);
        let text = fs::read_to_string(genome_snapshot_path(dir.path())).unwrap();
        assert!(text.contains("\"a\"") && text.contains("\"x\"") && !text.contains("\"skip\""));
    }
}
