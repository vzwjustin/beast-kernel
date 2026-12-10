//! `#[cfg(...)]` on Rust `use` and `mod x;`: is the item off in the default
//! configuration? Only a `feature = "x"` test is decided, from the features
//! enabled for the nearest `Cargo.toml` with a `[package]`: its default features
//! plus the features that crates of the repository depending on it turn on. A
//! `#[cfg]` on an enclosing inline `mod` applies to what is inside it. A
//! package's default features count as on when it is a member of a workspace, or
//! nothing in the repository depends on it, or some dependency on it that is
//! active leaves `default-features` on; a package that is not a member and is
//! only ever depended on with `default-features = false` does not get them.
//! Everything else
//! (`test`, `unix`, `target_os = ..`, `debug_assertions`, ..) depends on the
//! target or the build flags and is unknown, so that item stays read as active.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::CodeIndex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub(crate) fn not(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Unknown => Self::Unknown,
        }
    }
}

/// Nesting of `any`, `all` and `not` past which a predicate is read as unknown.
const MAX_DEPTH: usize = 64;

fn skip_space(text: &[u8], at: &mut usize) {
    while text.get(*at).is_some_and(u8::is_ascii_whitespace) {
        *at += 1;
    }
}

/// Evaluates one predicate (`feature = "x"`, `any(..)`, `all(..)`, `not(..)`,
/// or any other atom, which is unknown). A predicate that does not parse is
/// unknown.
fn evaluate_predicate(
    text: &[u8],
    at: &mut usize,
    feature: &dyn Fn(&str) -> Tri,
    depth: usize,
) -> Tri {
    // A source file can nest predicates without limit, and this runs over whatever
    // repository is indexed, so past a depth no real code reaches it is unknown.
    if depth > MAX_DEPTH {
        return Tri::Unknown;
    }
    skip_space(text, at);
    let start = *at;
    while text.get(*at).is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_') {
        *at += 1;
    }
    let name = String::from_utf8_lossy(&text[start..*at]).into_owned();
    skip_space(text, at);
    match text.get(*at) {
        Some(b'(') => {
            *at += 1;
            let mut values = Vec::new();
            loop {
                skip_space(text, at);
                match text.get(*at) {
                    Some(b')') => {
                        *at += 1;
                        break;
                    }
                    Some(b',') => *at += 1,
                    Some(_) => {
                        let before = *at;
                        values.push(evaluate_predicate(text, at, feature, depth + 1));
                        if *at == before {
                            return Tri::Unknown;
                        }
                    }
                    None => return Tri::Unknown,
                }
            }
            match name.as_str() {
                "any" if values.contains(&Tri::Yes) => Tri::Yes,
                "any" if values.iter().all(|value| *value == Tri::No) => Tri::No,
                "all" if values.contains(&Tri::No) => Tri::No,
                "all" if values.iter().all(|value| *value == Tri::Yes) => Tri::Yes,
                "not" if values.len() == 1 => values[0].not(),
                _ => Tri::Unknown,
            }
        }
        Some(b'=') => {
            *at += 1;
            skip_space(text, at);
            if text.get(*at) != Some(&b'"') {
                return Tri::Unknown;
            }
            *at += 1;
            let value_start = *at;
            while text.get(*at).is_some_and(|byte| *byte != b'"') {
                *at += 1;
            }
            let value = String::from_utf8_lossy(&text[value_start..*at]).into_owned();
            *at += 1;
            if name == "feature" {
                feature(&value)
            } else {
                Tri::Unknown
            }
        }
        _ => Tri::Unknown,
    }
}

/// Turns on `names` in `enabled` and everything they list in the manifest's
/// `[features]`, transitively. True when something was added.
fn enable(manifest: &toml::Value, enabled: &mut BTreeSet<String>, names: Vec<String>) -> bool {
    let table = manifest.get("features").and_then(|value| value.as_table());
    let before = enabled.len();
    let mut pending = names;
    while let Some(name) = pending.pop() {
        if !enabled.insert(name.clone()) {
            continue;
        }
        let listed = table.and_then(|table| table.get(&name)).and_then(|value| value.as_array());
        for entry in listed.into_iter().flatten().filter_map(|entry| entry.as_str()) {
            if entry.starts_with("dep:") || entry.contains("?/") {
                continue;
            }
            pending.push(entry.split('/').next().unwrap_or(entry).to_string());
        }
    }
    enabled.len() != before
}

/// A dependency of one package on another package of the repository.
struct Edge {
    from: PathBuf,
    to: PathBuf,
    /// The key of the dependency in `from`'s manifest.
    name: String,
    optional: bool,
    features: Vec<String>,
    /// `default-features` is not `false` (the workspace entry's, when inherited).
    default_features: bool,
}

/// Every `Cargo.toml` under `root`, by directory, parsed. A directory that has
/// one that does not parse is left out.
fn read_manifests(root: &Path) -> HashMap<PathBuf, toml::Value> {
    let mut found = HashMap::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false).into_iter().flatten() {
        let path = entry.path();
        if !entry.file_type().is_file()
            || path.file_name().is_none_or(|name| name != "Cargo.toml")
            || crate::skipped(root, path)
        {
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(path);
        let parsed = fs::read_to_string(path).ok().and_then(|text| toml::from_str(&text).ok());
        if let Some(parsed) = parsed {
            found.insert(relative.parent().unwrap_or(Path::new("")).to_path_buf(), parsed);
        }
    }
    found
}

/// The dependency tables of a manifest: `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, and the same under `[target.<cfg>]`.
fn dependency_tables(manifest: &toml::Value) -> Vec<&toml::value::Table> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables = Vec::new();
    let targets = manifest
        .get("target")
        .and_then(|value| value.as_table())
        .into_iter()
        .flat_map(|t| t.values());
    for holder in std::iter::once(manifest).chain(targets) {
        for kind in KINDS {
            tables.extend(holder.get(kind).and_then(|value| value.as_table()));
        }
    }
    tables
}

fn feature_list(spec: &toml::Value) -> impl Iterator<Item = String> + '_ {
    spec.get("features")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|feature| feature.as_str().map(str::to_string))
}

/// The package-to-package dependencies of the repository: a `path` dependency,
/// or a `workspace = true` one that the workspace root gives a `path`.
fn dependency_edges(manifests: &HashMap<PathBuf, toml::Value>) -> Vec<Edge> {
    let join = |dir: &Path, relative: &str| {
        crate::normalized_path(dir.to_string_lossy().split('/').chain(relative.split('/')))
            .map(PathBuf::from)
    };
    let mut edges = Vec::new();
    for (dir, manifest) in
        manifests.iter().filter(|(_, manifest)| manifest.get("package").is_some())
    {
        // The nearest enclosing `[workspace]`, which names the shared dependencies.
        let root = dir.ancestors().find(|ancestor| {
            manifests.get(*ancestor).is_some_and(|m| m.get("workspace").is_some())
        });
        let shared =
            root.and_then(|root| manifests[root].get("workspace")?.get("dependencies")?.as_table());
        for (name, spec) in dependency_tables(manifest).into_iter().flatten() {
            let mut features: Vec<String> = feature_list(spec).collect();
            let mut optional = spec.get("optional").and_then(|v| v.as_bool()) == Some(true);
            let defaults = |value: &toml::Value| {
                ["default-features", "default_features"]
                    .iter()
                    .find_map(|key| value.get(key).and_then(|flag| flag.as_bool()))
                    .unwrap_or(true)
            };
            let mut default_features = defaults(spec);
            let mut target =
                spec.get("path").and_then(|path| path.as_str()).map(|p| (dir.as_path(), p));
            if spec.get("workspace").and_then(|value| value.as_bool()) == Some(true) {
                let entry = shared.and_then(|shared| shared.get(name));
                features.extend(entry.into_iter().flat_map(feature_list));
                default_features = entry.is_none_or(defaults);
                optional |= entry.and_then(|e| e.get("optional")?.as_bool()) == Some(true);
                let path = entry.and_then(|entry| entry.get("path")?.as_str());
                target = root.zip(path);
            }
            let Some(to) = target.and_then(|(base, path)| join(base, path)) else {
                continue;
            };
            if manifests.get(&to).is_some_and(|manifest| manifest.get("package").is_some()) {
                edges.push(Edge {
                    from: dir.clone(),
                    to,
                    name: name.clone(),
                    optional,
                    features,
                    default_features,
                });
            }
        }
    }
    edges
}

/// The packages built directly: members of a workspace (its root package, its
/// `members`, and the path dependencies Cargo adds), as `cargo build --workspace`
/// builds them. A workspace whose members cannot be read counts all its packages.
fn workspace_members(root: &Path, manifests: &HashMap<PathBuf, toml::Value>) -> HashSet<PathBuf> {
    let mut members = HashSet::new();
    let mut roots: Vec<&PathBuf> = manifests
        .iter()
        .filter(|(_, manifest)| manifest.get("workspace").is_some())
        .map(|(dir, _)| dir)
        .collect();
    roots.sort();
    for workspace in roots {
        match crate::member_directories(&root.join(workspace)) {
            Ok((_, directories)) => members.extend(
                directories
                    .iter()
                    .filter_map(|dir| dir.strip_prefix(root).ok())
                    .map(Path::to_path_buf),
            ),
            Err(_) => {
                members.extend(manifests.keys().filter(|dir| dir.starts_with(workspace)).cloned())
            }
        }
    }
    members
}

/// The features on in each package of the repository: its default features, and
/// what the packages that depend on it turn on (`features = [..]` on the
/// dependency, and `dep/feature` in a feature of the dependent that is on).
/// A member of a workspace, and a package nothing in the repository depends on,
/// has its default features. Any other package has them only when an active
/// dependency on it leaves `default-features` on, so a dependent's
/// `default-features = false` is honoured for the packages it alone builds. A
/// dependent's own feature requests count either way. A directory with a
/// `Cargo.toml` that has no `[package]` is [`None`].
fn enabled_features(root: &Path) -> HashMap<PathBuf, Option<BTreeSet<String>>> {
    let manifests = read_manifests(root);
    let edges = dependency_edges(&manifests);
    let members = workspace_members(root, &manifests);
    let mut enabled: HashMap<PathBuf, Option<BTreeSet<String>>> = manifests
        .iter()
        .map(|(dir, manifest)| {
            let mut on = BTreeSet::new();
            let package = manifest.get("package").is_some();
            let depended_on = edges.iter().any(|edge| &edge.to == dir);
            if package && (members.contains(dir) || !depended_on) {
                enable(manifest, &mut on, vec!["default".to_string()]);
            }
            (dir.clone(), package.then_some(on))
        })
        .collect();
    loop {
        let mut changed = false;
        for edge in &edges {
            let Some(from) = enabled.get(&edge.from).cloned().flatten() else {
                continue;
            };
            let listed: Vec<&str> = from
                .iter()
                .filter_map(|feature| {
                    manifests[&edge.from].get("features")?.get(feature)?.as_array()
                })
                .flatten()
                .filter_map(|entry| entry.as_str())
                .collect();
            let wanted = format!("dep:{}", edge.name);
            let active =
                !edge.optional || from.contains(&edge.name) || listed.contains(&wanted.as_str());
            let mut requested = Vec::new();
            if active {
                requested.extend(edge.features.iter().cloned());
                if edge.default_features {
                    requested.push("default".to_string());
                }
            }
            for entry in listed {
                if let Some((dependency, feature)) = entry.split_once('/') {
                    let conditional = dependency.strip_suffix('?');
                    if conditional.unwrap_or(dependency) == edge.name
                        && (conditional.is_none() || active)
                    {
                        requested.push(feature.to_string());
                    }
                }
            }
            if let Some(Some(to)) = enabled.get_mut(&edge.to) {
                changed |= enable(&manifests[&edge.to], to, requested);
            }
        }
        if !changed {
            return enabled;
        }
    }
}

struct Judge<'a> {
    root: &'a Path,
    enabled: Option<HashMap<PathBuf, Option<BTreeSet<String>>>>,
    notes: Vec<String>,
}

impl Judge<'_> {
    /// The features on in the crate that `file` is in, with the manifest's
    /// directory. The nearest `Cargo.toml` decides: one without `[package]` (a
    /// workspace root) ends the search as unknown.
    fn features(&mut self, file: &str) -> Option<(PathBuf, BTreeSet<String>)> {
        let enabled = self.enabled.get_or_insert_with(|| enabled_features(self.root));
        Path::new(file).parent()?.ancestors().find_map(|dir| {
            enabled.get(dir).map(|features| features.clone().map(|on| (dir.to_path_buf(), on)))
        })?
    }

    /// Whether the item stays: false only when a `cfg` predicate is certainly
    /// false by the features on in the crate. A kept item with an unknown
    /// predicate, and a skipped one, each leave a note.
    fn keep(&mut self, file: &str, line: u32, what: &str, cfgs: &[String]) -> bool {
        let mut keep = true;
        for predicate in cfgs {
            let features = self.features(file);
            let lookup = |name: &str| match &features {
                Some((_, on)) if on.contains(name) => Tri::Yes,
                Some(_) => Tri::No,
                None => Tri::Unknown,
            };
            match evaluate_predicate(predicate.as_bytes(), &mut 0, &lookup, 0) {
                Tri::No => {
                    keep = false;
                    let manifest =
                        features.map_or_else(String::new, |(dir, _)| dir.join("Cargo.toml").display().to_string());
                    self.notes.push(format!(
                        "{file}:{line}: skipped {what} under #[cfg({predicate})]: off in the features enabled for {manifest} (its defaults and what dependent crates turn on)"
                    ));
                }
                Tri::Unknown if predicate != "test" => self.notes.push(format!(
                    "{file}:{line}: kept {what} under #[cfg({predicate})]: depends on the target or build flags, read as active"
                )),
                _ => {}
            }
        }
        keep
    }
}

/// Drops the Rust `use` leaves and `mod x;` declarations whose `#[cfg]` is off
/// in the default features, and records a note for each decision.
pub(crate) fn apply(root: &Path, index: &mut CodeIndex) {
    let mut judge = Judge { root, enabled: None, notes: Vec::new() };
    index.rust_uses.retain(|item| judge.keep(&item.file, item.line, "use", &item.cfg));
    index.rust_mod_decls.retain(|item| judge.keep(&item.file, item.line, "mod", &item.cfg));
    index.notes.extend(judge.notes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(predicate: &str, on: &[&str]) -> Tri {
        let on: BTreeSet<String> = on.iter().map(|name| (*name).to_string()).collect();
        evaluate_predicate(
            predicate.as_bytes(),
            &mut 0,
            &|name| {
                if on.contains(name) {
                    Tri::Yes
                } else {
                    Tri::No
                }
            },
            0,
        )
    }

    #[test]
    fn a_predicate_nested_past_the_depth_cap_is_unknown_and_does_not_overflow_the_stack() {
        let depth = 200_000;
        let nested = format!("{}feature = \"x\"{}", "all(".repeat(depth), ")".repeat(depth));
        assert_eq!(decide(&nested, &["x"]), Tri::Unknown);
        // Ordinary nesting is still decided.
        assert_eq!(decide("all(any(feature = \"x\"), not(feature = \"y\"))", &["x"]), Tri::Yes);
    }

    #[test]
    fn only_features_are_decided_and_logic_is_three_valued() {
        assert_eq!(decide("feature = \"a\"", &[]), Tri::No);
        assert_eq!(decide("feature = \"a\"", &["a"]), Tri::Yes);
        assert_eq!(decide("not(feature = \"a\")", &[]), Tri::Yes);
        assert_eq!(decide("all(feature = \"a\", unix)", &[]), Tri::No);
        assert_eq!(decide("all(feature = \"a\", unix)", &["a"]), Tri::Unknown);
        assert_eq!(decide("any(feature = \"a\", unix)", &["a"]), Tri::Yes);
        assert_eq!(decide("test", &[]), Tri::Unknown);
        assert_eq!(decide("target_os = \"linux\"", &[]), Tri::Unknown);
        assert_eq!(decide("all(", &[]), Tri::Unknown);
    }

    #[test]
    fn default_features_follow_the_default_list() {
        let manifest: toml::Value = toml::from_str("[package]\nname = \"x\"\n[features]\ndefault = [\"a\"]\na = [\"b\", \"dep:c\"]\nb = []\nextra = []\n").unwrap();
        let mut on = BTreeSet::new();
        assert!(enable(&manifest, &mut on, vec!["default".to_string()]));
        assert!(on.contains("a") && on.contains("b") && !on.contains("extra"));
        assert!(!enable(&manifest, &mut on, vec!["a".to_string()]));
    }

    fn keep_flags(files: &[(&str, &str)], path: &str, cfg: &str) -> (bool, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let full = dir.path().join(name);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        let mut judge = Judge { root: dir.path(), enabled: None, notes: Vec::new() };
        let kept = judge.keep(path, 1, "use", &[cfg.to_string()]);
        (kept, judge.notes)
    }

    #[test]
    fn a_dependent_crate_turns_on_a_feature_of_the_crate_it_uses() {
        let files = [
            ("Cargo.toml", "[workspace]\nmembers = [\"core\", \"app\", \"tool\"]\n[workspace.dependencies]\ncore = { path = \"core\", features = [\"shared\"] }\n"),
            ("core/Cargo.toml", "[package]\nname = \"core\"\n[features]\ndefault = []\nfast = []\nshared = []\nchained = []\nlate = []\nnever = []\n"),
            ("app/Cargo.toml", "[package]\nname = \"app\"\n[features]\ndefault = [\"turbo\"]\nturbo = [\"core/chained\"]\n[dependencies]\ncore = { path = \"../core\", features = [\"fast\"] }\n"),
            ("tool/Cargo.toml", "[package]\nname = \"tool\"\n[dependencies]\ncore.workspace = true\n[dev-dependencies]\nother = { path = \"../core\", features = [\"late\"], optional = true }\n"),
        ];
        let off = |feature: &str| {
            !keep_flags(&files, "core/src/lib.rs", &format!("feature = \"{feature}\"")).0
        };
        // Asked for on the dependency, through the workspace table, through a
        // feature of the dependent that is on by default.
        assert!(!off("fast") && !off("shared") && !off("chained"));
        // An optional dependency that nothing enables does not count; nor does a feature nobody asks for.
        assert!(off("late") && off("never"));
        let (kept, notes) = keep_flags(&files, "core/src/lib.rs", "feature = \"never\"");
        assert!(
            !kept && notes[0].contains("core/Cargo.toml") && notes[0].contains("dependent crates"),
            "{notes:?}"
        );
    }

    #[test]
    fn default_features_false_on_every_dependency_leaves_a_non_member_without_its_defaults() {
        let core =
            "[package]\nname = \"core\"\n[features]\ndefault = [\"std\"]\nstd = []\nextra = []\n";
        let off = |files: &[(&str, &str)], feature: &str| {
            !keep_flags(files, "core/src/lib.rs", &format!("feature = \"{feature}\"")).0
        };
        // No workspace: `app` is the only dependent, and it turns the defaults off.
        let narrow = [
            ("core/Cargo.toml", core),
            ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\ncore = { path = \"../core\", default-features = false, features = [\"extra\"] }\n"),
        ];
        assert!(off(&narrow, "std"));
        // What the dependent asks for by name still counts.
        assert!(!off(&narrow, "extra"));
        // A second dependent that keeps the defaults turns them back on, in either spelling.
        for keeps in [
            "core = { path = \"../core\" }",
            "core = { path = \"../core\", default_features = true }",
        ] {
            let mut files = narrow.to_vec();
            let manifest = format!("[package]\nname = \"tool\"\n[dependencies]\n{keeps}\n");
            files.push(("tool/Cargo.toml", &manifest));
            assert!(!off(&files, "std"), "{keeps}");
        }
        // A second dependent that is optional and never enabled does not.
        let mut files = narrow.to_vec();
        files.push(("tool/Cargo.toml", "[package]\nname = \"tool\"\n[dependencies]\ncore = { path = \"../core\", optional = true }\n"));
        assert!(off(&files, "std"));
        // A package nothing depends on keeps its defaults.
        assert!(!off(&[("core/Cargo.toml", core)], "std"));
    }

    #[test]
    fn a_workspace_member_keeps_its_defaults_and_the_workspace_entry_decides_an_inherited_dependency(
    ) {
        let core = "[package]\nname = \"core\"\n[features]\ndefault = [\"std\"]\nstd = []\n";
        let off =
            |files: &[(&str, &str)]| !keep_flags(files, "core/src/lib.rs", "feature = \"std\"").0;
        let app = "[package]\nname = \"app\"\n[dependencies]\ncore = { path = \"../core\", default-features = false }\n";
        // Built with the workspace, `core` has its defaults whatever `app` asks.
        let member = [
            ("Cargo.toml", "[workspace]\nmembers = [\"core\", \"app\"]\n"),
            ("core/Cargo.toml", core),
            ("app/Cargo.toml", app),
        ];
        assert!(!off(&member));
        // Not a member (outside `members`, not a path dependency Cargo adds because
        // it is excluded), it is built as `app` builds it.
        let excluded = [
            ("Cargo.toml", "[workspace]\nmembers = [\"app\"]\nexclude = [\"core\"]\n"),
            ("core/Cargo.toml", core),
            ("app/Cargo.toml", app),
        ];
        assert!(off(&excluded));
        // An implicit member (a path dependency inside the workspace) has its defaults.
        let implicit = [
            ("Cargo.toml", "[workspace]\nmembers = [\"app\"]\n"),
            ("core/Cargo.toml", core),
            ("app/Cargo.toml", app),
        ];
        assert!(!off(&implicit));
        // `workspace = true` takes `default-features` from the workspace entry.
        let inherited = |entry: &str| {
            let root = format!(
                "[workspace]\nmembers = [\"app\"]\nexclude = [\"core\"]\n[workspace.dependencies]\n{entry}\n"
            );
            let files = [
                ("Cargo.toml", root.as_str()),
                ("core/Cargo.toml", core),
                (
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\n[dependencies]\ncore.workspace = true\n",
                ),
            ];
            off(&files)
        };
        assert!(inherited("core = { path = \"core\", default-features = false }"));
        assert!(!inherited("core = { path = \"core\" }"));
    }

    #[test]
    fn an_optional_dependency_counts_once_a_feature_enables_it() {
        let files = [
            ("core/Cargo.toml", "[package]\nname = \"core\"\n[features]\nextra = []\n"),
            ("app/Cargo.toml", "[package]\nname = \"app\"\n[features]\ndefault = [\"with-core\"]\nwith-core = [\"dep:core\"]\n[dependencies]\ncore = { path = \"../core\", features = [\"extra\"], optional = true }\n"),
        ];
        assert!(keep_flags(&files, "core/src/lib.rs", "feature = \"extra\"").0);
        let files = [
            files[0],
            ("app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\ncore = { path = \"../core\", features = [\"extra\"], optional = true }\n"),
        ];
        assert!(!keep_flags(&files, "core/src/lib.rs", "feature = \"extra\"").0);
    }

    #[test]
    fn a_cfg_on_an_enclosing_inline_mod_gates_the_items_inside_it() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in [
            ("Cargo.toml", "[package]\nname = \"x\"\n[features]\ndefault = [\"on\"]\non = []\noff = []\n"),
            (
                "src/lib.rs",
                "#[cfg(feature = \"off\")]\nmod gated {\n    use crate::a::A;\n    mod deeper;\n    mod inner {\n        use crate::b::B;\n    }\n}\n#[cfg(feature = \"on\")]\nmod open {\n    use crate::c::C;\n}\n",
            ),
        ] {
            let full = dir.path().join(name);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        let index = crate::index_path(dir.path()).unwrap();
        let used: Vec<_> = index.rust_uses.iter().map(|item| item.path.join("::")).collect();
        assert_eq!(used, ["crate::c::C"]);
        assert!(index.rust_mod_decls.is_empty(), "{:?}", index.rust_mod_decls);
        assert_eq!(index.notes.len(), 3, "{:?}", index.notes);
    }
}
