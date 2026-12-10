//! `#[cfg(...)]` on Rust `use` and `mod x;`: is the item off in the default
//! configuration? Only a `feature = "x"` test is decided, from the default
//! features of the nearest `Cargo.toml` with a `[package]`. Everything else
//! (`test`, `unix`, `target_os = ..`, `debug_assertions`, ..) depends on the
//! target or the build flags and is unknown, so that item stays read as active.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::CodeIndex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    fn not(self) -> Self {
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
fn eval(text: &[u8], at: &mut usize, feature: &dyn Fn(&str) -> Tri, depth: usize) -> Tri {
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
                        values.push(eval(text, at, feature, depth + 1));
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

/// The features a manifest turns on by default: `default` and everything it
/// lists, transitively. [`None`] when the text is not a manifest with `[package]`.
fn default_features(manifest: &str) -> Option<BTreeSet<String>> {
    let manifest: toml::Value = toml::from_str(manifest).ok()?;
    manifest.get("package")?;
    let table = manifest.get("features").and_then(|value| value.as_table());
    let mut on = BTreeSet::new();
    let mut pending = vec!["default".to_string()];
    while let Some(name) = pending.pop() {
        if !on.insert(name.clone()) {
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
    Some(on)
}

struct Judge<'a> {
    root: &'a Path,
    manifests: HashMap<PathBuf, Option<BTreeSet<String>>>,
    notes: Vec<String>,
}

impl Judge<'_> {
    /// The default features of the crate that `file` is in, with the manifest's
    /// directory.
    fn features(&mut self, file: &str) -> Option<(PathBuf, BTreeSet<String>)> {
        let mut dir = Path::new(file).parent();
        while let Some(current) = dir {
            let key = current.to_path_buf();
            if !self.manifests.contains_key(&key) {
                let manifest = fs::read_to_string(self.root.join(current).join("Cargo.toml"));
                let parsed = manifest.ok().map(|text| default_features(&text));
                // No manifest here: look in the parent. A manifest without
                // `[package]` (a workspace root) ends the search as unknown.
                match parsed {
                    Some(features) => {
                        self.manifests.insert(key.clone(), features);
                    }
                    None => {
                        dir = current.parent();
                        continue;
                    }
                }
            }
            return self.manifests[&key].clone().map(|features| (key, features));
        }
        None
    }

    /// Whether the item stays: false only when a `cfg` predicate is certainly
    /// false by the crate's default features. A kept item with an unknown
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
            match eval(predicate.as_bytes(), &mut 0, &lookup, 0) {
                Tri::No => {
                    keep = false;
                    let manifest =
                        features.map_or_else(String::new, |(dir, _)| dir.join("Cargo.toml").display().to_string());
                    self.notes.push(format!(
                        "{file}:{line}: skipped {what} under #[cfg({predicate})]: off in the default features of {manifest}"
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
    let mut judge = Judge { root, manifests: HashMap::new(), notes: Vec::new() };
    index.rust_uses.retain(|item| judge.keep(&item.file, item.line, "use", &item.cfg));
    index.rust_mod_decls.retain(|item| judge.keep(&item.file, item.line, "mod", &item.cfg));
    index.notes.extend(judge.notes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(predicate: &str, on: &[&str]) -> Tri {
        let on: BTreeSet<String> = on.iter().map(|name| (*name).to_string()).collect();
        eval(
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
        let manifest = "[package]\nname = \"x\"\n[features]\ndefault = [\"a\"]\na = [\"b\", \"dep:c\"]\nb = []\nextra = []\n";
        let on = default_features(manifest).unwrap();
        assert!(on.contains("a") && on.contains("b") && !on.contains("extra"));
        assert!(default_features("[workspace]\nmembers = []\n").is_none());
    }
}
