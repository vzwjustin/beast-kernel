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

/// The two ways a lockfile names crates.io: the git index and the sparse one.
const CRATES_IO: [&str; 2] =
    ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"];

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
        // The lockfile gives a workspace member and a path dependency outside
        // the workspace the same entry: no source. Say only what it shows.
        value["properties"] = json!([{"name": "beast:local_path_package", "value": "true"}]);
    }
    value
}

/// The package URL, for a package that came from a registry or git. A
/// workspace member has none.
fn purl(package: &Package) -> Option<String> {
    let source = package.source.as_deref()?;
    let base = format!("pkg:cargo/{}@{}", package.name, package.version);
    if CRATES_IO.contains(&source) {
        Some(base)
    } else if let Some(url) =
        source.strip_prefix("registry+").or_else(|| source.strip_prefix("sparse+"))
    {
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

/// [`sbom`] with the license each package declares in its `Cargo.toml`.
///
/// The lockfile holds no licenses, so this asks Cargo: `cargo metadata
/// --format-version 1 --locked --offline` in the workspace. `--locked` keeps
/// it from changing `Cargo.lock`, and `--offline` keeps it off the network, so
/// every package of the lockfile must already be in Cargo's cache. A build
/// fetches only the packages for its own platform, so run `cargo fetch
/// --locked` first.
///
/// # Errors
/// When [`sbom`] fails, `cargo` cannot run, or `cargo metadata` fails.
pub fn sbom_with_licenses(workspace: &Path) -> Result<Value> {
    let mut bom = sbom(workspace)?;
    let output = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(workspace)
        .output()
        .map_err(|error| BeastError::Invalid(format!("cannot run cargo: {error}")))?;
    if !output.status.success() {
        return Err(BeastError::Invalid(format!(
            "cargo metadata failed: {}\nIt runs offline and needs every package in the \
             lockfile, including ones for other platforms that a build does not download. \
             Run `cargo fetch --locked` first",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    add_licenses(&mut bom, &String::from_utf8_lossy(&output.stdout))?;
    Ok(bom)
}

#[derive(Debug, Deserialize)]
struct Metadata {
    #[serde(default)]
    packages: Vec<MetadataPackage>,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    name: String,
    version: String,
    license: Option<String>,
    /// The `license-file` key of `Cargo.toml`, used by a package that names a
    /// file instead of an SPDX expression.
    license_file: Option<String>,
}

/// What one package declares: an SPDX-style text, or only a license file.
#[derive(Clone, Copy)]
enum Declared<'a> {
    Text(&'a str),
    FileOnly(&'a str),
    Nothing,
}

/// Put the license of each component that has one into `bom`, from the JSON
/// `cargo metadata` prints. A package is matched on name and version; two
/// packages with the same name and version (from different sources) are
/// skipped on both sides, because the match could pick the wrong one. Returns
/// how many components got a license; `metadata.properties` records that count
/// against the total. A package with only a `license-file` gets no license: its
/// component gets a `beast:license-file` property with the file's name, and
/// `metadata.properties` counts those too.
///
/// # Errors
/// When the text is not `cargo metadata` JSON.
pub fn add_licenses(bom: &mut Value, metadata: &str) -> Result<usize> {
    // Indexing a value that is not an object by key panics when it is assigned
    // to, so the shape is checked first and a bad one is an error.
    if !bom.is_object() || !(bom["metadata"].is_null() || bom["metadata"].is_object()) {
        return Err(BeastError::Invalid(
            "the bill of materials is not a CycloneDX object with an object metadata".into(),
        ));
    }
    let metadata: Metadata = serde_json::from_str(metadata)
        .map_err(|error| BeastError::Invalid(format!("cargo metadata output: {error}")))?;
    let mut declared = std::collections::HashMap::<(&str, &str), Vec<Declared>>::new();
    for package in &metadata.packages {
        let license = package.license.as_deref().map(str::trim).filter(|text| !text.is_empty());
        // Only the file's name is kept: cargo may give a path on this machine.
        let file = package
            .license_file
            .as_deref()
            .and_then(|path| Path::new(path).file_name())
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty());
        let entry = match (license, file) {
            (Some(text), _) => Declared::Text(text),
            (None, Some(file)) => Declared::FileOnly(file),
            (None, None) => Declared::Nothing,
        };
        declared.entry((package.name.as_str(), package.version.as_str())).or_default().push(entry);
    }
    let total = bom["components"].as_array().map_or(0, Vec::len);
    let mut matched = 0;
    let mut file_only = 0;
    let mut seen = std::collections::HashMap::<(String, String), usize>::new();
    if let Some(components) = bom["components"].as_array() {
        for component in components {
            if let (Some(name), Some(version)) =
                (component["name"].as_str(), component["version"].as_str())
            {
                *seen.entry((name.to_string(), version.to_string())).or_default() += 1;
            }
        }
    }
    if let Some(components) = bom["components"].as_array_mut() {
        for component in components {
            let (Some(name), Some(version)) =
                (component["name"].as_str(), component["version"].as_str())
            else {
                continue;
            };
            let count = seen.get(&(name.to_string(), version.to_string())).copied().unwrap_or(0);
            let Some([entry]) = declared.get(&(name, version)).map(Vec::as_slice) else {
                continue;
            };
            if count != 1 {
                continue;
            }
            match *entry {
                Declared::Text(license) => {
                    component["licenses"] = license_entry(license);
                    matched += 1;
                }
                // The file's name is recorded, but no license is claimed: its
                // text is not read here, so the license stays unknown.
                Declared::FileOnly(file) => {
                    let mut properties =
                        component["properties"].as_array().cloned().unwrap_or_default();
                    properties.push(json!({"name": "beast:license-file", "value": file}));
                    component["properties"] = json!(properties);
                    file_only += 1;
                }
                Declared::Nothing => {}
            }
        }
    }
    let notes = [
        json!({"name": "beast:licenses", "value": format!("{matched} of {total} components")}),
        json!({
            "name": "beast:license-file-only",
            "value": format!("{file_only} components name a license file and no license"),
        }),
    ];
    match bom["metadata"]["properties"].as_array_mut() {
        Some(properties) => properties.extend(notes),
        None => bom["metadata"]["properties"] = json!(notes),
    }
    Ok(matched)
}

/// SPDX license ids a declared license may name. Not the whole SPDX list: a
/// valid id missing here is kept as a license name, never claimed as an id.
const SPDX_IDS: &[&str] = &[
    "0BSD",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Apache-1.1",
    "Apache-2.0",
    "Artistic-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-4-Clause",
    "BSL-1.0",
    "CC-BY-4.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "EPL-1.0",
    "EPL-2.0",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "HPND",
    "ISC",
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "MPL-1.1",
    "MPL-2.0",
    "NCSA",
    "OFL-1.1",
    "OpenSSL",
    "PSF-2.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "WTFPL",
    "Zlib",
];

/// SPDX license exceptions, the word after `WITH`.
const SPDX_EXCEPTIONS: &[&str] = &[
    "Autoconf-exception-3.0",
    "Bison-exception-2.2",
    "Classpath-exception-2.0",
    "GCC-exception-3.1",
    "LLVM-exception",
];

/// Whether `expression` is an SPDX license expression made of the ids above:
/// ids (a `+` may follow one), `AND`, `OR`, `WITH <exception>` and balanced
/// parentheses, in an order that parses. A dangling operator, an empty operand
/// or an unknown word fails.
fn is_spdx_expression(expression: &str) -> bool {
    let padded = expression.replace('(', " ( ").replace(')', " ) ");
    let (mut expect_term, mut after_id, mut expect_exception, mut depth) =
        (true, false, false, 0i32);
    let mut any = false;
    for word in padded.split_whitespace() {
        match word {
            "(" if expect_term => depth += 1,
            // `WITH` follows a single id, never a closed group.
            ")" if !expect_term && !expect_exception && depth > 0 => {
                (depth, after_id) = (depth - 1, false)
            }
            "AND" | "OR" if !expect_term && !expect_exception => {
                (expect_term, after_id) = (true, false);
            }
            "WITH" if after_id => (after_id, expect_exception) = (false, true),
            _ if expect_exception && SPDX_EXCEPTIONS.contains(&word) => expect_exception = false,
            _ if expect_term && SPDX_IDS.contains(&word.strip_suffix('+').unwrap_or(word)) => {
                (expect_term, after_id, any) = (false, true, true);
            }
            _ => return false,
        }
    }
    any && !expect_term && !expect_exception && depth == 0
}

/// The CycloneDX `licenses` array for one declared license. Cargo's field is an
/// SPDX expression, and older crates use `/` for OR. Text that parses as an
/// expression of known SPDX ids becomes an `expression`; anything else, such as
/// `Proprietary`, `MIT/` or an id this list lacks, is kept as a license name and
/// not claimed to be SPDX.
fn license_entry(declared: &str) -> Value {
    let expression = declared.replace('/', " OR ");
    if is_spdx_expression(&expression) {
        json!([{"expression": expression.split_whitespace().collect::<Vec<_>>().join(" ")}])
    } else {
        json!([{"license": {"name": declared}}])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_package_bom() -> Value {
        sbom_from_lock(
            "version = 4\n\
             [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"itoa\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aa\"\n\
             [[package]]\nname = \"nolic\"\nversion = \"2.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"bb\"\n",
        )
        .unwrap()
    }

    #[test]
    fn declared_licenses_land_on_their_components_and_the_count_is_recorded() {
        let mut bom = two_package_bom();
        let metadata = r#"{"packages":[
            {"name":"app","version":"0.1.0","license":"MIT/Apache-2.0"},
            {"name":"itoa","version":"1.0.0","license":"(MIT OR Apache-2.0) AND Unicode-3.0"},
            {"name":"nolic","version":"2.0.0","license":null,"license_file":"/home/x/.cargo/registry/nolic-2.0.0/LICENSE.txt"},
            {"name":"unrelated","version":"9.9.9","license":"MIT"}]}"#;
        assert_eq!(add_licenses(&mut bom, metadata).unwrap(), 2);
        let by = |name: &str| {
            bom["components"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == name)
                .unwrap()
                .clone()
        };
        // A legacy `/` is read as OR, and an expression stays an expression.
        assert_eq!(by("app")["licenses"][0]["expression"], "MIT OR Apache-2.0");
        assert_eq!(by("itoa")["licenses"][0]["expression"], "(MIT OR Apache-2.0) AND Unicode-3.0");
        // A package with only a license file gets no license, and is counted out.
        // Its file is recorded by name only, with no path from this machine.
        assert!(by("nolic").get("licenses").is_none());
        assert_eq!(by("nolic")["properties"][0]["name"], "beast:license-file");
        assert_eq!(by("nolic")["properties"][0]["value"], "LICENSE.txt");
        assert_eq!(bom["metadata"]["properties"][0]["value"], "2 of 3 components");
        assert_eq!(
            bom["metadata"]["properties"][1]["value"],
            "1 components name a license file and no license"
        );
        // A second call on text that is not cargo metadata fails and changes nothing.
        assert!(add_licenses(&mut bom, "not json").is_err());
        // A value of the wrong shape is an error, not a panic.
        for mut wrong in
            [json!("text"), json!([1]), json!({"metadata": "x"}), json!({"metadata": [1]})]
        {
            assert!(add_licenses(&mut wrong, "{}").is_err(), "{wrong}");
        }
    }

    /// Runs the real `cargo metadata` on a throwaway crate that names a license
    /// file and no license, so the field's shape comes from cargo, not from a
    /// hand-written sample.
    #[test]
    fn a_crate_with_only_a_license_file_gets_the_file_name_from_real_cargo_metadata() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();
        std::fs::write(dir.path().join("LICENSE-CUSTOM"), "Custom terms.\n").unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.3.0\"\nedition = \"2021\"\n\
             license-file = \"LICENSE-CUSTOM\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.3.0\"\n",
        )
        .unwrap();
        let bom = sbom_with_licenses(dir.path()).unwrap();
        let component = component_named(&bom, "fixture", "0.3.0");
        assert!(component.get("licenses").is_none(), "{component}");
        let properties = component["properties"].as_array().unwrap();
        assert!(
            properties
                .iter()
                .any(|p| p["name"] == "beast:license-file" && p["value"] == "LICENSE-CUSTOM"),
            "{properties:?}"
        );
        assert!(!bom.to_string().contains(&dir.path().display().to_string()));
    }

    #[test]
    fn text_that_is_not_an_spdx_expression_is_kept_as_a_name_and_two_packages_of_one_version_are_skipped(
    ) {
        assert_eq!(license_entry("MIT")[0]["expression"], "MIT");
        assert_eq!(license_entry("Custom License v2!")[0]["license"]["name"], "Custom License v2!");
        // Plain words and a stray slash are kept as names, not claimed as SPDX.
        for text in [
            "Proprietary",
            "Custom License",
            "MIT/",
            "/",
            "MIT OR",
            "OR MIT",
            "MIT AND OR Apache-2.0",
            "MIT WITH",
            "((MIT)",
            "(MIT",
            "MIT)",
            "()",
            "",
            "mit",
            "Apache-2.0 WITH Nonsense",
            "(MIT OR Apache-2.0) WITH LLVM-exception",
            "(MIT) WITH LLVM-exception",
        ] {
            assert_eq!(license_entry(text)[0]["license"]["name"], text, "{text:?}");
        }
        // Real expressions, including a legacy slash, a `+`, `WITH` and nesting.
        for (text, expected) in [
            ("MIT/Apache-2.0", "MIT OR Apache-2.0"),
            ("GPL-3.0+", "GPL-3.0+"),
            ("Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"),
            ("(MIT OR Apache-2.0) AND Unicode-3.0", "(MIT OR Apache-2.0) AND Unicode-3.0"),
            ("ISC AND (Apache-2.0 OR (ISC OR MIT))", "ISC AND (Apache-2.0 OR (ISC OR MIT))"),
        ] {
            assert_eq!(license_entry(text)[0]["expression"], expected, "{text:?}");
        }
        let mut bom = sbom_from_lock(
            "version = 4\n\
             [[package]]\nname = \"twin\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aa\"\n\
             [[package]]\nname = \"twin\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/t#abc\"\n",
        )
        .unwrap();
        let metadata = r#"{"packages":[
            {"name":"twin","version":"1.0.0","license":"MIT"},
            {"name":"twin","version":"1.0.0","license":"GPL-3.0"}]}"#;
        assert_eq!(add_licenses(&mut bom, metadata).unwrap(), 0);
        assert!(bom["components"].as_array().unwrap().iter().all(|c| c.get("licenses").is_none()));
    }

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

[[package]]
name = "sparsed"
version = "3.0.0"
source = "sparse+https://registry.example.com/index/"
checksum = "dddd"

[[package]]
name = "sparse-io"
version = "4.0.0"
source = "sparse+https://index.crates.io/"
checksum = "eeee"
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
        assert_eq!(bom["components"].as_array().unwrap().len(), 7);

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
        // A sparse registry is handled like a registry, and the sparse index
        // of crates.io needs no repository URL.
        let sparse = component_named(&bom, "sparsed", "3.0.0");
        assert_eq!(
            sparse["purl"],
            "pkg:cargo/sparsed@3.0.0?repository_url=https://registry.example.com/index/"
        );
        assert_eq!(
            component_named(&bom, "sparse-io", "4.0.0")["purl"],
            "pkg:cargo/sparse-io@4.0.0"
        );
        // A package with no source has no URL and no hash. It is labelled only
        // as local: the lockfile cannot say whether it is a workspace member.
        let app = component_named(&bom, "app", "0.1.0");
        assert!(app.get("purl").is_none() && app.get("hashes").is_none());
        assert_eq!(app["properties"][0]["name"], "beast:local_path_package");
        assert!(!app.to_string().contains("workspace_member"));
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
        assert_eq!(sbom(dir.path()).unwrap()["components"].as_array().unwrap().len(), 7);
    }
}
