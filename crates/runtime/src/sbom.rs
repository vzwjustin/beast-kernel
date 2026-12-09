//! A software bill of materials for a Rust workspace, read from `Cargo.lock`.
//!
//! The output is CycloneDX 1.5 JSON: one component for each locked package,
//! the SHA-256 checksum the lockfile holds for registry packages, a package
//! URL, and the dependency edges. It carries no timestamp, so the same
//! lockfile always gives the same bytes.
//!
//! What it does not hold is data the lockfile does not have: licenses,
//! suppliers, vulnerability data, or a signature. `beast doctor` says so.

use std::path::Path;

use beast_kernel::{BeastError, Result};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The bill of materials for the workspace's `Cargo.lock`.
///
/// # Errors
/// When the workspace has no `Cargo.lock`, or the file does not parse.
pub fn sbom(workspace: &Path) -> Result<Value> {
    let path = workspace.join("Cargo.lock");
    let text = std::fs::read_to_string(&path).map_err(|error| {
        BeastError::Invalid(format!(
            "cannot read {}: {error}. Run `cargo generate-lockfile` first",
            path.display()
        ))
    })?;
    sbom_from_lock(&text)
}

/// The bill of materials for the text of a `Cargo.lock`.
///
/// # Errors
/// When the text is not a lockfile.
pub fn sbom_from_lock(text: &str) -> Result<Value> {
    let lock: Lock = toml::from_str(text)
        .map_err(|error| BeastError::Invalid(format!("Cargo.lock does not parse: {error}")))?;
    let mut packages = lock.package;
    packages
        .sort_by(|a, b| (&a.name, &a.version, &a.source).cmp(&(&b.name, &b.version, &b.source)));
    let refs = references(&packages);
    let components: Vec<Value> = packages
        .iter()
        .zip(&refs)
        .map(|(package, reference)| component(package, reference))
        .collect();
    let dependencies: Vec<Value> = packages
        .iter()
        .zip(&refs)
        .map(|(package, reference)| {
            let mut depends: Vec<&String> = package
                .dependencies
                .iter()
                .flat_map(|entry| resolve(&packages, &refs, entry))
                .collect();
            depends.sort();
            depends.dedup();
            json!({"ref": reference, "dependsOn": depends})
        })
        .collect();
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {"components": [{
                "type": "application",
                "name": "beast",
                "version": env!("CARGO_PKG_VERSION"),
            }]},
        },
        "components": components,
        "dependencies": dependencies,
    }))
}

/// One reference for each package, `name@version`. Two packages with the same
/// name and version from different sources get a counter so no two collide.
fn references(packages: &[Package]) -> Vec<String> {
    let mut seen = std::collections::HashMap::<String, u32>::new();
    packages
        .iter()
        .map(|package| {
            let base = format!("{}@{}", package.name, package.version);
            let count = seen.entry(base.clone()).or_insert(0);
            *count += 1;
            if *count == 1 {
                base
            } else {
                format!("{base}#{count}")
            }
        })
        .collect()
}

fn component(package: &Package, reference: &str) -> Value {
    let mut value = json!({
        "type": "library",
        "bom-ref": reference,
        "name": package.name,
        "version": package.version,
    });
    if let Some(purl) = purl(package) {
        value["purl"] = json!(purl);
    }
    if let Some(checksum) = &package.checksum {
        value["hashes"] = json!([{"alg": "SHA-256", "content": checksum}]);
    }
    if package.source.is_none() {
        // A package with no source is a member of this workspace.
        value["properties"] = json!([{"name": "beast:workspace_member", "value": "true"}]);
    }
    value
}

/// The package URL, for a package that came from a registry or git. A
/// workspace member has none.
fn purl(package: &Package) -> Option<String> {
    let source = package.source.as_deref()?;
    let base = format!("pkg:cargo/{}@{}", package.name, package.version);
    if source == CRATES_IO {
        Some(base)
    } else if let Some(url) = source.strip_prefix("registry+") {
        Some(format!("{base}?repository_url={url}"))
    } else if let Some(url) = source.strip_prefix("git+") {
        // The lockfile ends a git source with `#<commit>`. The query that
        // names the repository stops before it.
        let repository = url.split(['#', '?']).next().unwrap_or(url);
        Some(format!("{base}?vcs_url=git+{repository}"))
    } else {
        None
    }
}

/// The references a lockfile dependency entry names. An entry is `name`,
/// `name version`, or `name version (source)`; the shorter forms are used
/// when only one package fits.
fn resolve<'a>(packages: &[Package], refs: &'a [String], entry: &str) -> Vec<&'a String> {
    let mut parts = entry.splitn(2, ' ');
    let name = parts.next().unwrap_or_default();
    let rest = parts.next().unwrap_or_default();
    let (version, source) = match rest.split_once(" (") {
        Some((version, source)) => (version, Some(source.trim_end_matches(')'))),
        None => (rest, None),
    };
    packages
        .iter()
        .zip(refs)
        .filter(|(package, _)| {
            package.name == name
                && (version.is_empty() || package.version == version)
                && source.is_none_or(|wanted| package.source.as_deref() == Some(wanted))
        })
        .map(|(_, reference)| reference)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["itoa 1.0.0", "old 0.1.0", "old 0.2.0", "gitdep"]

[[package]]
name = "itoa"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"

[[package]]
name = "old"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb"
dependencies = ["itoa"]

[[package]]
name = "old"
version = "0.2.0"
source = "registry+https://example.com/index"
checksum = "cccc"

[[package]]
name = "gitdep"
version = "2.0.0"
source = "git+https://example.com/gitdep.git?rev=abc#0123456789"
"#;

    fn component_named<'a>(bom: &'a Value, name: &str, version: &str) -> &'a Value {
        bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name && c["version"] == version)
            .unwrap_or_else(|| panic!("no component {name} {version}"))
    }

    #[test]
    fn a_lockfile_becomes_a_cyclonedx_bill_of_materials() {
        let bom = sbom_from_lock(LOCK).unwrap();
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.5");
        assert_eq!(bom["components"].as_array().unwrap().len(), 5);

        // A registry package has a package URL and the lockfile's checksum.
        let itoa = component_named(&bom, "itoa", "1.0.0");
        assert_eq!(itoa["purl"], "pkg:cargo/itoa@1.0.0");
        assert_eq!(itoa["hashes"][0]["alg"], "SHA-256");
        assert_eq!(itoa["hashes"][0]["content"], "aaaa");
        // Another registry is named in the URL, and git names the repository
        // without the commit fragment.
        let other = component_named(&bom, "old", "0.2.0");
        assert_eq!(other["purl"], "pkg:cargo/old@0.2.0?repository_url=https://example.com/index");
        let git = component_named(&bom, "gitdep", "2.0.0");
        assert_eq!(
            git["purl"],
            "pkg:cargo/gitdep@2.0.0?vcs_url=git+https://example.com/gitdep.git"
        );
        assert!(git.get("hashes").is_none());
        // A workspace member has no URL and no hash, and says what it is.
        let app = component_named(&bom, "app", "0.1.0");
        assert!(app.get("purl").is_none() && app.get("hashes").is_none());
        assert_eq!(app["properties"][0]["name"], "beast:workspace_member");
    }

    #[test]
    fn dependency_edges_resolve_names_with_and_without_a_version() {
        let bom = sbom_from_lock(LOCK).unwrap();
        let depends = |reference: &str| -> Vec<String> {
            let entry = bom["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["ref"] == reference)
                .unwrap();
            entry["dependsOn"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_string())
                .collect()
        };
        // `old 0.1.0` and `old 0.2.0` name one package each; a bare `gitdep`
        // names the only one.
        assert_eq!(depends("app@0.1.0"), ["gitdep@2.0.0", "itoa@1.0.0", "old@0.1.0", "old@0.2.0"]);
        // A bare `itoa` is the only package with that name.
        assert_eq!(depends("old@0.1.0"), ["itoa@1.0.0"]);
        assert!(depends("itoa@1.0.0").is_empty());
    }

    #[test]
    fn the_same_lockfile_gives_the_same_bytes_and_a_clash_gets_a_counter() {
        let one = serde_json::to_string(&sbom_from_lock(LOCK).unwrap()).unwrap();
        let two = serde_json::to_string(&sbom_from_lock(LOCK).unwrap()).unwrap();
        assert_eq!(one, two);

        let clash = r#"
[[package]]
name = "dup"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "dup"
version = "1.0.0"
source = "git+https://example.com/dup.git#abc"
"#;
        let bom = sbom_from_lock(clash).unwrap();
        let refs: Vec<&str> = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        assert_eq!(refs.len(), 2);
        assert_ne!(refs[0], refs[1], "{refs:?}");
    }

    #[test]
    fn a_missing_or_broken_lockfile_is_an_error_that_says_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let missing = sbom(dir.path()).unwrap_err().to_string();
        assert!(missing.contains("cargo generate-lockfile"), "{missing}");
        std::fs::write(dir.path().join("Cargo.lock"), "[[package]\nname =").unwrap();
        let broken = sbom(dir.path()).unwrap_err().to_string();
        assert!(broken.contains("does not parse"), "{broken}");
        std::fs::write(dir.path().join("Cargo.lock"), LOCK).unwrap();
        assert_eq!(sbom(dir.path()).unwrap()["components"].as_array().unwrap().len(), 5);
    }
}
