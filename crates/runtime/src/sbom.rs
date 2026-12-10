//! A software bill of materials for a Rust workspace, read from `Cargo.lock`.
//!
//! The output is CycloneDX 1.5 JSON: one component for each locked package,
//! the SHA-256 checksum the lockfile holds for registry packages, a package
//! URL, and the dependency edges. It carries no timestamp, so the same
//! lockfile always gives the same bytes.
//!
//! What it does not hold is data the lockfile does not have: licenses,
//! suppliers, vulnerability data, or a signature. `beast doctor` says so.
//!
//! A lockfile also lists packages the `beast` binary does not contain: the Linux
//! app's drawing crates, build-only packages, proc macros, other platforms'
//! packages. So [`SbomScope::Shipped`], the default, keeps only what `cargo
//! tree` resolves for the `beast-cli` package: normal dependencies for the
//! target this build is for, with default features. [`SbomScope::All`] keeps
//! every package in the lockfile.

use std::path::Path;

use beast_kernel::{BeastError, Result};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::package::BUILD_TARGET;

/// Which packages of the lockfile a bill of materials lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomScope {
    /// The packages the `beast` binary links: `beast-cli`'s normal
    /// dependencies, resolved by `cargo tree` for [`BUILD_TARGET`] with default
    /// features. Proc macros, build-only and dev-only packages, and other
    /// platforms' packages are left out. A workspace with no package named
    /// `beast-cli` has no such binary, so it lists everything, and says so.
    Shipped,
    /// Every package in the lockfile.
    All,
}

/// The workspace package that builds the `beast` binary.
const SHIPPED_PACKAGE: &str = "beast-cli";

#[derive(Debug, Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Debug, Clone, Deserialize)]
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

/// The bill of materials for the workspace's `Cargo.lock`, limited to `scope`.
/// `metadata.properties` has a `beast:scope` entry that says what was kept.
///
/// [`SbomScope::Shipped`] runs `cargo tree --locked --offline`. That needs the
/// packages for this platform in Cargo's cache, which a build leaves there, and
/// it does not touch `Cargo.lock`.
///
/// # Errors
/// When the workspace has no `Cargo.lock`, or the file does not parse; or, for
/// [`SbomScope::Shipped`] in a workspace with a `beast-cli` package, when `cargo`
/// cannot run or `cargo tree` fails or names a package the lockfile lacks.
pub fn sbom(workspace: &Path, scope: SbomScope) -> Result<Value> {
    Ok(scoped_sbom(workspace, scope)?.0)
}

/// The bill of materials, and whether it was narrowed to the shipped packages.
fn scoped_sbom(workspace: &Path, scope: SbomScope) -> Result<(Value, bool)> {
    let path = workspace.join("Cargo.lock");
    let text = std::fs::read_to_string(&path).map_err(|error| {
        BeastError::Invalid(format!(
            "cannot read {}: {error}. Run `cargo generate-lockfile` first",
            path.display()
        ))
    })?;
    let mut packages = parse_lock(&text)?;
    let total = packages.len();
    let (note, narrowed) = if scope == SbomScope::All {
        (format!("all {total} packages in Cargo.lock"), false)
    } else if !packages.iter().any(|p| p.name == SHIPPED_PACKAGE && p.source.is_none()) {
        (
            format!(
                "all {total} packages in Cargo.lock; the workspace has no package named \
                 {SHIPPED_PACKAGE}, so there is no beast binary to narrow them to"
            ),
            false,
        )
    } else {
        packages = shipped_packages(workspace, packages)?;
        (
            format!(
                "{} of {total} packages in Cargo.lock: the normal dependencies of \
                 {SHIPPED_PACKAGE} for {BUILD_TARGET} with default features, as cargo tree \
                 resolves them; proc macros, build-only and dev-only packages are left out",
                packages.len()
            ),
            true,
        )
    };
    let mut bom = bom_of(packages);
    bom["metadata"]["properties"] = json!([{"name": "beast:scope", "value": note}]);
    Ok((bom, narrowed))
}

/// The bill of materials for the text of a `Cargo.lock`: every package in it.
///
/// # Errors
/// When the text is not a lockfile.
pub fn sbom_from_lock(text: &str) -> Result<Value> {
    Ok(bom_of(parse_lock(text)?))
}

fn parse_lock(text: &str) -> Result<Vec<Package>> {
    let lock: Lock = toml::from_str(text)
        .map_err(|error| BeastError::Invalid(format!("Cargo.lock does not parse: {error}")))?;
    Ok(lock.package)
}

/// Where a package comes from, as far as `cargo tree` and the lockfile both show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    CratesIo,
    OtherRegistry,
    Git,
    Path,
}

impl Origin {
    fn of_lock(package: &Package) -> Self {
        match package.source.as_deref() {
            None => Self::Path,
            Some(source) if CRATES_IO.contains(&source) => Self::CratesIo,
            Some(source) if source.starts_with("git+") => Self::Git,
            Some(_) => Self::OtherRegistry,
        }
    }
}

/// One line of `cargo tree --format {p}`: `name vVERSION`, then the source in
/// parentheses unless it is crates.io.
#[derive(Debug, PartialEq, Eq)]
struct TreeEntry {
    name: String,
    version: String,
    origin: Origin,
}

/// Read `cargo tree --prefix none --format {p}` output. A line ending in ` (*)`
/// repeats a package printed above, and is read like any other. Output that
/// does not fit the format is an error, so a change in Cargo's text cannot
/// silently empty the bill.
fn parse_tree(output: &str) -> Result<Vec<TreeEntry>> {
    let mut entries = Vec::new();
    for line in output.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let bad = || BeastError::Invalid(format!("cannot read this line of cargo tree: {line:?}"));
        let text = line.strip_suffix(" (*)").unwrap_or(line);
        let (name, rest) = text.split_once(" v").ok_or_else(bad)?;
        let (version, origin) = match rest.split_once(" (") {
            Some((version, origin)) => (version, Some(origin.strip_suffix(')').ok_or_else(bad)?)),
            None => (rest, None),
        };
        let origin = match origin {
            None => Origin::CratesIo,
            Some(text) if text.starts_with("registry `") => Origin::OtherRegistry,
            Some(text) if text.contains("://") => Origin::Git,
            Some(_) => Origin::Path,
        };
        if name.is_empty() || version.is_empty() || name.contains(' ') || version.contains(' ') {
            return Err(bad());
        }
        entries.push(TreeEntry { name: name.into(), version: version.into(), origin });
    }
    if entries.is_empty() {
        return Err(BeastError::Invalid("cargo tree printed no packages".into()));
    }
    Ok(entries)
}

/// The packages of `packages` that `entries` name. Two packages with one name
/// and version (from different sources) are told apart by origin; when that
/// does not settle it, both are kept, because dropping a shipped package is the
/// worse mistake.
fn select(packages: Vec<Package>, entries: &[TreeEntry]) -> Result<Vec<Package>> {
    let mut keep = vec![false; packages.len()];
    for entry in entries {
        let named: Vec<usize> = (0..packages.len())
            .filter(|&i| packages[i].name == entry.name && packages[i].version == entry.version)
            .collect();
        if named.is_empty() {
            return Err(BeastError::Invalid(format!(
                "cargo tree lists {} {}, which Cargo.lock does not have",
                entry.name, entry.version
            )));
        }
        let same_origin: Vec<usize> = named
            .iter()
            .copied()
            .filter(|&i| Origin::of_lock(&packages[i]) == entry.origin)
            .collect();
        for i in if same_origin.is_empty() || named.len() == 1 { named } else { same_origin } {
            keep[i] = true;
        }
    }
    Ok(packages
        .into_iter()
        .zip(keep)
        .filter_map(|(package, kept)| kept.then_some(package))
        .collect())
}

/// Keep the packages `cargo tree` resolves for the `beast-cli` package.
fn shipped_packages(workspace: &Path, packages: Vec<Package>) -> Result<Vec<Package>> {
    let output = std::process::Command::new("cargo")
        .args(["tree", "--package", SHIPPED_PACKAGE, "--edges", "normal,no-proc-macro"])
        .args(["--prefix", "none", "--format", "{p}", "--target", BUILD_TARGET])
        .args(["--color", "never", "--locked", "--offline"])
        .current_dir(workspace)
        .output()
        .map_err(|error| BeastError::Invalid(format!("cannot run cargo: {error}")))?;
    if !output.status.success() {
        return Err(BeastError::Invalid(format!(
            "cargo tree failed: {}\nIt runs offline and needs the packages for {BUILD_TARGET} \
             in Cargo's cache. Run `cargo fetch --locked` first, or pass --all to list the \
             whole lockfile",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    select(packages, &parse_tree(&String::from_utf8_lossy(&output.stdout))?)
}

/// The CycloneDX document for `packages`.
fn bom_of(mut packages: Vec<Package>) -> Value {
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
    json!({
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
    })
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
/// it from changing `Cargo.lock`, and `--offline` keeps it off the network.
/// When the bill was narrowed to the shipped packages, the command adds
/// `--filter-platform` for [`BUILD_TARGET`], and Cargo then needs only the
/// packages for this platform, which a build leaves in its cache. For
/// [`SbomScope::All`], or a workspace with no `beast-cli`, every package of the
/// lockfile must be in the cache, including other platforms' packages that a
/// build does not download: run `cargo fetch --locked` first.
///
/// # Errors
/// When [`sbom`] fails, `cargo` cannot run, or `cargo metadata` fails.
pub fn sbom_with_licenses(workspace: &Path, scope: SbomScope) -> Result<Value> {
    let (mut bom, narrowed) = scoped_sbom(workspace, scope)?;
    let mut command = std::process::Command::new("cargo");
    command.args(["metadata", "--format-version", "1", "--locked", "--offline"]);
    if narrowed {
        command.args(["--filter-platform", BUILD_TARGET]);
    }
    let output = command
        .current_dir(workspace)
        .output()
        .map_err(|error| BeastError::Invalid(format!("cannot run cargo: {error}")))?;
    if !output.status.success() {
        return Err(BeastError::Invalid(format!(
            "cargo metadata failed: {}\nIt runs offline and needs {} in Cargo's cache. \
             Run `cargo fetch --locked` first",
            String::from_utf8_lossy(&output.stderr).trim(),
            if narrowed {
                format!("the packages for {BUILD_TARGET}")
            } else {
                "every package in the lockfile, including ones for other platforms that a \
                 build does not download"
                    .to_string()
            }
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
        let bom = sbom_with_licenses(dir.path(), SbomScope::Shipped).unwrap();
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
        let missing = sbom(dir.path(), SbomScope::Shipped).unwrap_err().to_string();
        assert!(missing.contains("cargo generate-lockfile"), "{missing}");
        std::fs::write(dir.path().join("Cargo.lock"), "[[package]\nname =").unwrap();
        let broken = sbom(dir.path(), SbomScope::All).unwrap_err().to_string();
        assert!(broken.contains("does not parse"), "{broken}");
        std::fs::write(dir.path().join("Cargo.lock"), LOCK).unwrap();
        // No `beast-cli` in this lockfile, so the default lists all seven and says why.
        let bom = sbom(dir.path(), SbomScope::Shipped).unwrap();
        assert_eq!(bom["components"].as_array().unwrap().len(), 7);
        let scope = bom["metadata"]["properties"][0]["value"].as_str().unwrap();
        assert!(
            scope.starts_with("all 7 packages") && scope.contains("no package named"),
            "{scope}"
        );
    }

    #[test]
    fn cargo_tree_lines_are_read_by_name_version_and_origin_and_a_surprise_is_an_error() {
        let entry = |name: &str, version: &str, origin| TreeEntry {
            name: name.into(),
            version: version.into(),
            origin,
        };
        let tree = "beast-cli v0.1.0 (/work/crates/cli)\n\
                    serde v1.0.229\n\
                    serde v1.0.229 (*)\n\
                    \n\
                    gitdep v2.0.0-rc.1 (https://example.com/gitdep.git?rev=abc#0123456)\n\
                    other v0.2.0 (registry `internal`)\n";
        assert_eq!(
            parse_tree(tree).unwrap(),
            [
                entry("beast-cli", "0.1.0", Origin::Path),
                entry("serde", "1.0.229", Origin::CratesIo),
                entry("serde", "1.0.229", Origin::CratesIo),
                entry("gitdep", "2.0.0-rc.1", Origin::Git),
                entry("other", "0.2.0", Origin::OtherRegistry),
            ]
        );
        for bad in ["", "\n\n", "serde", "serde 1.0.0", "serde v1.0.0 (broken", "v1.0.0"] {
            assert!(parse_tree(bad).is_err(), "{bad:?}");
        }

        // Same name and version from two sources: the origin picks one. A name
        // the lockfile lacks is an error; an origin that settles nothing keeps both.
        let twins = parse_lock(
            "[[package]]\nname = \"twin\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aa\"\n\
             [[package]]\nname = \"twin\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/t#abc\"\n",
        )
        .unwrap();
        let kept = select(twins, &[entry("twin", "1.0.0", Origin::Git)]).unwrap();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].source.as_deref().unwrap().starts_with("git+"));
        let twins = parse_lock(
            "[[package]]\nname = \"twin\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/a#1\"\n\
             [[package]]\nname = \"twin\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/b#2\"\n",
        )
        .unwrap();
        assert_eq!(select(twins.clone(), &[entry("twin", "1.0.0", Origin::Git)]).unwrap().len(), 2);
        let error = select(twins, &[entry("ghost", "1.0.0", Origin::CratesIo)]).unwrap_err();
        assert!(error.to_string().contains("ghost 1.0.0"), "{error}");
    }

    /// A workspace whose `beast-cli` links one package and whose other member
    /// links the app's drawing package. Every kind of package that is in the
    /// lockfile and not in the binary is there once. Path packages only, so
    /// `cargo generate-lockfile --offline` can make the lockfile.
    fn workspace_with_a_gui(root: &Path) {
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        // Path dependencies inside the workspace directory are members too.
        let package = |dir: &str, name: &str, extra: &str| {
            let text = format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 license = \"MIT\"\n{extra}"
            );
            write(&format!("{dir}/Cargo.toml"), &text);
            write(&format!("{dir}/src/lib.rs"), "");
        };
        write("Cargo.toml", "[workspace]\nresolver = \"2\"\nmembers = [\"cli\", \"gui\"]\n");
        package(
            "cli",
            "beast-cli",
            "\n[dependencies]\nlinked = { path = \"../linked\" }\nderive = { path = \"../derive\" }\n\
             optional = { path = \"../optional\", optional = true }\n\
             [build-dependencies]\nbuilder = { path = \"../builder\" }\n\
             [dev-dependencies]\ndevonly = { path = \"../devonly\" }\n\
             [target.'cfg(target_os = \"no-such-os\")'.dependencies]\n\
             elsewhere = { path = \"../elsewhere\" }\n\
             [features]\nextra = [\"dep:optional\"]\n",
        );
        write("cli/build.rs", "fn main() {}\n");
        package(
            "gui",
            "gui",
            "\n[dependencies]\ndrawing = { path = \"../drawing\" }\nlinked = { path = \"../linked\" }\n",
        );
        for name in ["linked", "drawing", "builder", "devonly", "optional", "elsewhere"] {
            package(name, name, "");
        }
        package("derive", "derive", "\n[lib]\nproc-macro = true\n");
        let generated = std::process::Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .output()
            .expect("cargo");
        assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
    }

    fn names(bom: &Value) -> Vec<&str> {
        bom["components"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect()
    }

    #[test]
    fn the_default_lists_only_what_beast_cli_links_and_all_lists_the_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        workspace_with_a_gui(dir.path());
        let lock = std::fs::read(dir.path().join("Cargo.lock")).unwrap();

        let shipped = sbom(dir.path(), SbomScope::Shipped).unwrap();
        // The binary, and the one normal dependency. Not the proc macro, the build
        // dependency, the dev dependency, the package behind a feature that is off,
        // the package for another OS, or what only the other member uses.
        assert_eq!(names(&shipped), ["beast-cli", "linked"]);
        let scope = shipped["metadata"]["properties"][0]["value"].as_str().unwrap();
        assert!(scope.starts_with("2 of 9 packages in Cargo.lock"), "{scope}");
        assert!(scope.contains("beast-cli") && scope.contains(BUILD_TARGET), "{scope}");
        // Edges point only at packages that are listed.
        let edges = shipped["dependencies"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0]["ref"], "beast-cli@0.1.0");
        assert_eq!(edges[0]["dependsOn"], json!(["linked@0.1.0"]));
        assert_eq!(edges[1]["dependsOn"], json!([]));

        let all = sbom(dir.path(), SbomScope::All).unwrap();
        assert_eq!(all["components"].as_array().unwrap().len(), 9);
        assert!(names(&all).contains(&"drawing") && names(&all).contains(&"derive"));
        assert_eq!(all["metadata"]["properties"][0]["value"], "all 9 packages in Cargo.lock");

        // The bill is the same bytes each time, and the lockfile is untouched.
        assert_eq!(shipped, sbom(dir.path(), SbomScope::Shipped).unwrap());
        assert_eq!(std::fs::read(dir.path().join("Cargo.lock")).unwrap(), lock);

        // Licenses come from `cargo metadata --filter-platform`, and cover the
        // listed packages: the count is out of 2.
        let licensed = sbom_with_licenses(dir.path(), SbomScope::Shipped).unwrap();
        assert_eq!(names(&licensed), ["beast-cli", "linked"]);
        assert_eq!(licensed["components"][1]["licenses"][0]["expression"], "MIT");
        let notes = licensed["metadata"]["properties"].to_string();
        assert!(notes.contains("2 of 2 components"), "{notes}");
        assert_eq!(std::fs::read(dir.path().join("Cargo.lock")).unwrap(), lock);
    }

    #[test]
    fn a_failing_cargo_tree_is_an_error_that_says_to_fetch_or_pass_all() {
        let dir = tempfile::tempdir().unwrap();
        workspace_with_a_gui(dir.path());
        // A manifest cargo cannot read makes `cargo tree` fail; the lockfile still parses.
        std::fs::write(dir.path().join("Cargo.toml"), "not a manifest\n").unwrap();
        let error = sbom(dir.path(), SbomScope::Shipped).unwrap_err().to_string();
        assert!(
            error.contains("cargo tree failed") && error.contains("cargo fetch --locked"),
            "{error}"
        );
        assert!(error.contains("--all"), "{error}");
        // `All` needs no cargo at all.
        assert_eq!(
            sbom(dir.path(), SbomScope::All).unwrap()["components"].as_array().unwrap().len(),
            9
        );
    }

    /// The real workspace: the bill for `beast-cli` has the libraries the binary
    /// links and none of the Linux app's drawing crates.
    #[test]
    fn this_repository_lists_the_binary_and_not_the_linux_app() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let shipped = sbom(&root, SbomScope::Shipped).unwrap();
        let all = sbom(&root, SbomScope::All).unwrap();
        let listed = names(&shipped);
        for wanted in ["beast-cli", "beast-kernel", "beast-runtime", "clap", "serde_json"] {
            assert!(listed.contains(&wanted), "{wanted} is missing");
        }
        for left_out in ["beast-gui", "eframe", "egui", "rfd", "tempfile", "syn"] {
            assert!(!listed.contains(&left_out), "{left_out} is listed");
        }
        assert!(names(&all).contains(&"beast-gui") && names(&all).contains(&"eframe"));
        assert!(listed.len() < names(&all).len());
    }
}
