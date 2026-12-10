//! Release packaging: a reproducible `.tar.gz`, its SBOM and a `SHA256SUMS` file.
//!
//! `beast package` writes three files into one directory:
//!
//! - `beast-<version>-<target>.tar.gz`, holding one directory with the `beast`
//!   binary, `README.md`, any `LICENSE*`, `LICENCE*` or `COPYING*` file from the
//!   workspace root, and `sbom.cdx.json`;
//! - `sbom.cdx.json`, the same bill of materials, beside the archive;
//! - `SHA256SUMS`, in the format `sha256sum -c` reads.
//!
//! The archive is reproducible: entries are sorted by name, every timestamp is
//! 0, owner ids are 0, owner names are empty, the gzip header holds no time,
//! file name or host, and the compression level is fixed. The same inputs give
//! the same bytes with the same `beast` build. That does not make the binary
//! itself reproducible, and the compressed bytes may change if the `flate2`
//! version does; the checksum file covers what was built, not how.
//!
//! Nothing here signs anything or reaches the network. [`verify`] re-reads
//! `SHA256SUMS`, checks each file listed, and checks that the archive holds an
//! executable `beast`, a `README.md` and the same SBOM that sits beside it.
//! The SBOM lists the packages the binary links; see [`SbomScope`].

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use beast_kernel::{sha256_hex, BeastError, Result};
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use serde::Serialize;

use crate::sbom::SbomScope;

/// The target triple this build of `beast` was compiled for.
pub const BUILD_TARGET: &str = env!("BEAST_TARGET");
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The checksum file `package` writes and `verify` reads.
pub const SUMS_FILE: &str = "SHA256SUMS";
/// The bill of materials, in the archive and beside it.
pub const SBOM_FILE: &str = "sbom.cdx.json";

/// One file and the SHA-256 of its bytes.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Checksum {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

/// What [`package`] wrote.
#[derive(Debug, Clone, Serialize)]
pub struct PackageReport {
    pub version: String,
    pub target: String,
    pub directory: PathBuf,
    /// The files listed in `SHA256SUMS`, in its order.
    pub files: Vec<Checksum>,
    /// The names inside the archive, in order.
    pub archive_entries: Vec<String>,
}

/// Inputs to [`package`].
pub struct PackageOptions<'a> {
    /// The workspace root: `README.md`, license files and `Cargo.lock` come from it.
    pub workspace: &'a Path,
    /// The built `beast` executable to put in the archive.
    pub binary: &'a Path,
    /// The directory to write into. It is created if missing.
    pub out_dir: &'a Path,
    /// The target name for the archive, normally [`BUILD_TARGET`].
    pub target: &'a str,
    /// Add declared licenses to the SBOM (needs the packages in Cargo's cache).
    pub licenses: bool,
    /// Which locked packages the SBOM lists.
    pub scope: SbomScope,
}

struct Entry {
    name: String,
    mode: u32,
    data: Vec<u8>,
}

/// Build the archive, the SBOM and `SHA256SUMS` in `options.out_dir`.
///
/// # Errors
/// When an input is missing (`README.md`, the binary, `Cargo.lock`), the target
/// name has characters other than letters, digits, `.`, `_` and `-`, or a file
/// cannot be written.
pub fn package(options: &PackageOptions<'_>) -> Result<PackageReport> {
    let target = options.target;
    if target.is_empty()
        || !target.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BeastError::Invalid(format!(
            "target {target:?} must be letters, digits, '.', '_' and '-' only"
        )));
    }
    let binary = fs::read(options.binary).map_err(|error| {
        BeastError::Invalid(format!("cannot read binary {}: {error}", options.binary.display()))
    })?;
    let readme = fs::read(options.workspace.join("README.md")).map_err(|error| {
        BeastError::Invalid(format!(
            "cannot read README.md in {}: {error}",
            options.workspace.display()
        ))
    })?;
    let bom = if options.licenses {
        crate::sbom::sbom_with_licenses(options.workspace, options.scope)?
    } else {
        crate::sbom::sbom(options.workspace, options.scope)?
    };
    let mut sbom_text = serde_json::to_string_pretty(&bom)
        .map_err(|error| BeastError::Invalid(format!("cannot write the SBOM: {error}")))?;
    sbom_text.push('\n');

    let top = format!("beast-{VERSION}-{target}");
    let mut entries = vec![
        Entry { name: format!("{top}/beast"), mode: 0o755, data: binary },
        Entry { name: format!("{top}/README.md"), mode: 0o644, data: readme },
        Entry {
            name: format!("{top}/{SBOM_FILE}"),
            mode: 0o644,
            data: sbom_text.clone().into_bytes(),
        },
    ];
    for name in license_file_names(options.workspace)? {
        let data = fs::read(options.workspace.join(&name))?;
        entries.push(Entry { name: format!("{top}/{name}"), mode: 0o644, data });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let archive = gzip(&tar_bytes(&top, &entries)?)?;

    fs::create_dir_all(options.out_dir)?;
    let archive_name = format!("{top}.tar.gz");
    let mut files = vec![
        Checksum {
            sha256: sha256_hex(&archive),
            bytes: archive.len() as u64,
            name: archive_name.clone(),
        },
        Checksum {
            sha256: sha256_hex(sbom_text.as_bytes()),
            bytes: sbom_text.len() as u64,
            name: SBOM_FILE.to_string(),
        },
    ];
    files.sort_by(|a, b| a.name.cmp(&b.name));
    write_output(&options.out_dir.join(&archive_name), &archive)?;
    write_output(&options.out_dir.join(SBOM_FILE), sbom_text.as_bytes())?;
    let sums: String =
        files.iter().map(|file| format!("{}  {}\n", file.sha256, file.name)).collect();
    write_output(&options.out_dir.join(SUMS_FILE), sums.as_bytes())?;

    let mut archive_entries = vec![format!("{top}/")];
    archive_entries.extend(entries.into_iter().map(|entry| entry.name));
    Ok(PackageReport {
        version: VERSION.to_string(),
        target: target.to_string(),
        directory: options.out_dir.to_path_buf(),
        files,
        archive_entries,
    })
}

fn gzip(tar: &[u8]) -> Result<Vec<u8>> {
    let mut archive = Vec::new();
    // No file name, no time (0), and a fixed "unknown" OS byte: nothing in the
    // header depends on the machine or the moment.
    let mut gz =
        GzBuilder::new().mtime(0).operating_system(255).write(&mut archive, Compression::default());
    gz.write_all(tar)?;
    gz.finish()?;
    Ok(archive)
}

/// Write one output file. An existing link or other non-regular file at the
/// path is refused, so a link planted in the output directory cannot make the
/// write truncate a file somewhere else. (Not atomic against a link planted
/// between this check and the write.)
fn write_output(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err(BeastError::Invalid(format!(
                "{} exists and is not a regular file; remove it and run again",
                path.display()
            )));
        }
    }
    fs::write(path, bytes)?;
    Ok(())
}

/// Names of the license files at the root of `workspace`: regular files named
/// `LICENSE*`, `LICENCE*` or `COPYING*`, sorted.
fn license_file_names(workspace: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(workspace)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
        let is_license = ["LICENSE", "LICENCE", "COPYING"].iter().any(|p| name.starts_with(p));
        if is_license && entry.file_type()?.is_file() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// A POSIX ustar archive: a directory entry, then the files. Every owner field
/// is 0 or empty and every timestamp is 0.
fn tar_bytes(top: &str, entries: &[Entry]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&tar_header(&format!("{top}/"), 0o755, 0, b'5')?);
    for entry in entries {
        out.extend_from_slice(&tar_header(&entry.name, entry.mode, entry.data.len() as u64, b'0')?);
        out.extend_from_slice(&entry.data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    // The end of an archive is two blocks of zeros.
    out.extend_from_slice(&[0u8; 1024]);
    Ok(out)
}

fn put_octal(field: &mut [u8], value: u64) -> Result<()> {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    if text.len() > width {
        return Err(BeastError::Invalid(format!("{value} does not fit a tar header field")));
    }
    field[..width].copy_from_slice(text.as_bytes());
    Ok(())
}

fn tar_header(name: &str, mode: u32, size: u64, kind: u8) -> Result<[u8; 512]> {
    if name.len() > 100 || !name.is_ascii() {
        return Err(BeastError::Invalid(format!(
            "archive name {name:?} must be ASCII and at most 100 bytes"
        )));
    }
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    put_octal(&mut header[100..108], u64::from(mode))?;
    put_octal(&mut header[108..116], 0)?; // uid
    put_octal(&mut header[116..124], 0)?; // gid
    put_octal(&mut header[124..136], size)?;
    put_octal(&mut header[136..148], 0)?; // mtime
    header[148..156].fill(b' '); // the checksum counts its own field as spaces
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    // Owner and group names stay empty.
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let text = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(text.as_bytes());
    Ok(header)
}

/// The most decompressed bytes [`verify`] reads from an archive. A real one is
/// a few tens of megabytes; the cap stops a compression bomb.
const MAX_ARCHIVE_BYTES: u64 = 2 << 30;

/// Check every file `SHA256SUMS` lists, in `dir`, then check that what the sums
/// cover is a whole release: the sums list the archive and the SBOM, and the
/// archive holds an executable `beast`, a `README.md` and an `sbom.cdx.json`
/// that is byte for byte the SBOM beside it.
///
/// This tells a damaged or inconsistent release from a good one. It does not
/// tell a release someone rebuilt, with new sums, from the original: nothing is
/// signed.
///
/// # Errors
/// When `SHA256SUMS` is missing, empty or malformed, names a path outside
/// `dir`, or any listed file is missing or does not match its hash (the error
/// names every file that failed); or, with the hashes right, when the sums do
/// not list one archive and the SBOM, or the archive is not a gzip tar with the
/// entries above.
pub fn verify(dir: &Path) -> Result<Vec<Checksum>> {
    let sums_path = dir.join(SUMS_FILE);
    let text = fs::read_to_string(&sums_path).map_err(|error| {
        BeastError::Invalid(format!("cannot read {}: {error}", sums_path.display()))
    })?;
    let mut checked = Vec::new();
    let mut failures = Vec::new();
    // The bytes that were hashed, kept for the archive check, so a file cannot
    // change between the hash and the read.
    let mut kept: Vec<(String, Vec<u8>)> = Vec::new();
    for (number, line) in text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
        let bad = |why: &str| {
            BeastError::Invalid(format!("{SUMS_FILE} line {}: {why}: {line:?}", number + 1))
        };
        let (hash, name) =
            line.split_once("  ").ok_or_else(|| bad("expected '<sha256>  <name>'"))?;
        let name = name.strip_prefix('*').unwrap_or(name);
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad("the hash is not 64 lowercase hex digits"));
        }
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
            return Err(bad("the name must be a file directly inside the directory"));
        }
        let file = dir.join(name);
        // A link could lead anywhere, and a FIFO or a device would block the
        // read, so only a regular file inside the directory is hashed.
        match fs::symlink_metadata(&file) {
            Err(error) => {
                failures.push(format!("{name}: cannot read: {error}"));
                continue;
            }
            Ok(meta) if !meta.file_type().is_file() => {
                failures.push(format!("{name}: not a regular file in the directory"));
                continue;
            }
            Ok(_) => {}
        }
        match fs::read(&file) {
            Err(error) => failures.push(format!("{name}: cannot read: {error}")),
            Ok(bytes) => {
                let actual = sha256_hex(&bytes);
                if actual == hash {
                    checked.push(Checksum {
                        name: name.to_string(),
                        sha256: actual,
                        bytes: bytes.len() as u64,
                    });
                    if name == SBOM_FILE || name.ends_with(".tar.gz") {
                        kept.push((name.to_string(), bytes));
                    }
                } else {
                    failures.push(format!("{name}: expected {hash}, got {actual}"));
                }
            }
        }
    }
    if checked.is_empty() && failures.is_empty() {
        return Err(BeastError::Invalid(format!("{SUMS_FILE} lists no files")));
    }
    if failures.is_empty() {
        check_release(&kept)?;
        Ok(checked)
    } else {
        Err(BeastError::Invalid(format!(
            "{} of {} files failed verification:\n{}",
            failures.len(),
            failures.len() + checked.len(),
            failures.join("\n")
        )))
    }
}

/// The release checks of [`verify`], on the archive and SBOM bytes it hashed.
fn check_release(kept: &[(String, Vec<u8>)]) -> Result<()> {
    let archives: Vec<&(String, Vec<u8>)> =
        kept.iter().filter(|(name, _)| name.ends_with(".tar.gz")).collect();
    let [(archive_name, archive)] = archives.as_slice() else {
        return Err(BeastError::Invalid(format!(
            "{SUMS_FILE} must list exactly one .tar.gz archive; it lists {}",
            archives.len()
        )));
    };
    let Some((_, beside)) = kept.iter().find(|(name, _)| name == SBOM_FILE) else {
        return Err(BeastError::Invalid(format!("{SUMS_FILE} does not list {SBOM_FILE}")));
    };
    let bad = |why: &str| BeastError::Invalid(format!("{archive_name}: {why}"));
    let top = archive_name.strip_suffix(".tar.gz").unwrap_or(archive_name);

    let mut tar = Vec::new();
    GzDecoder::new(archive.as_slice())
        .take(MAX_ARCHIVE_BYTES + 1)
        .read_to_end(&mut tar)
        .map_err(|error| bad(&format!("is not a gzip file: {error}")))?;
    if tar.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(bad("holds more than 2 GiB once unpacked"));
    }
    let files = tar_files(&tar).map_err(|why| bad(&why))?;
    let find = |name: &str| {
        let wanted = format!("{top}/{name}");
        files
            .iter()
            .find(|file| file.name == wanted)
            .ok_or_else(|| bad(&format!("has no {wanted}")))
    };
    if let Some(stray) = files.iter().find(|file| !file.name.starts_with(&format!("{top}/"))) {
        return Err(bad(&format!("holds {} outside {top}/", stray.name)));
    }
    let binary = find("beast")?;
    if binary.mode & 0o111 == 0 || binary.data.is_empty() {
        return Err(bad("its beast is empty or not executable"));
    }
    find("README.md")?;
    if find(SBOM_FILE)?.data != beside.as_slice() {
        return Err(bad(&format!("its {SBOM_FILE} is not the {SBOM_FILE} beside it")));
    }
    Ok(())
}

/// One regular file read from a tar.
struct TarFile<'a> {
    name: String,
    mode: u32,
    data: &'a [u8],
}

/// The regular files of a POSIX tar, up to its zero blocks. Each header's
/// checksum is checked, and a size that runs past the end is an error, not a
/// panic. Directories and other entry kinds are skipped.
fn tar_files(tar: &[u8]) -> std::result::Result<Vec<TarFile<'_>>, String> {
    let octal = |field: &[u8]| -> std::result::Result<u64, String> {
        let text = std::str::from_utf8(field).map_err(|_| "a header field is not text")?;
        u64::from_str_radix(text.trim_matches(['\0', ' ']), 8)
            .map_err(|_| format!("a header number is not octal: {text:?}"))
    };
    let mut files = Vec::new();
    let mut at = 0usize;
    loop {
        let Some(header) = tar.get(at..at + 512) else {
            return Err("ends before its closing zero blocks".into());
        };
        if header.iter().all(|&b| b == 0) {
            return Ok(files);
        }
        let mut blank = header.to_vec();
        blank[148..156].fill(b' ');
        let sum: u64 = blank.iter().map(|&b| u64::from(b)).sum();
        if octal(&header[148..156])? != sum {
            return Err(format!("the header at byte {at} fails its checksum"));
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8(header[..name_end].to_vec())
            .map_err(|_| format!("the name of the entry at byte {at} is not UTF-8"))?;
        let size = usize::try_from(octal(&header[124..136])?)
            .map_err(|_| format!("{name} is too large"))?;
        let start = at + 512;
        let data = size
            .checked_add(start)
            .and_then(|end| tar.get(start..end))
            .ok_or_else(|| format!("{name} runs past the end of the archive"))?;
        if matches!(header[156], b'0' | 0) {
            let mode = u32::try_from(octal(&header[100..108])?)
                .map_err(|_| format!("{name} has an impossible mode"))?;
            files.push(TarFile { name, mode, data });
        }
        at = start + size.div_ceil(512) * 512;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    const LOCK: &str = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";

    /// A workspace with the files `package` reads, and a stand-in binary.
    fn workspace(dir: &Path) -> PathBuf {
        let root = dir.join("ws");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("Cargo.lock"), LOCK).unwrap();
        fs::write(root.join("README.md"), "# readme\n").unwrap();
        fs::write(root.join("LICENSE-MIT"), "mit text\n").unwrap();
        fs::write(root.join("LICENSE-APACHE"), "apache text\n").unwrap();
        fs::write(root.join("NOTES.txt"), "not a license\n").unwrap();
        fs::write(dir.join("beast-bin"), b"\x7fELF fake binary \x00\x01\x02").unwrap();
        root
    }

    fn run(dir: &Path, root: &Path, out: &str) -> PackageReport {
        package(&PackageOptions {
            workspace: root,
            binary: &dir.join("beast-bin"),
            out_dir: &dir.join(out),
            target: "x86_64-unknown-linux-gnu",
            licenses: false,
            scope: SbomScope::Shipped,
        })
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn verify_refuses_a_link_and_package_does_not_write_through_one() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        let report = run(dir.path(), &root, "out");
        let out = dir.path().join("out");
        // Replace a listed file with a link to a file elsewhere: verification
        // must not read through it.
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        let listed = &report.files[0].name;
        fs::remove_file(out.join(listed)).unwrap();
        symlink(&outside, out.join(listed)).unwrap();
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("not a regular file"), "{error}");
        assert!(!error.contains(&sha256_hex(b"secret")), "the link's target was hashed: {error}");
        // A link planted at an output name is refused and its target untouched.
        let again = dir.path().join("again");
        fs::create_dir_all(&again).unwrap();
        symlink(&outside, again.join(SBOM_FILE)).unwrap();
        let error = package(&PackageOptions {
            workspace: &root,
            binary: &dir.path().join("beast-bin"),
            out_dir: &again,
            target: "x86_64-unknown-linux-gnu",
            licenses: false,
            scope: SbomScope::Shipped,
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("not a regular file"), "{error}");
        assert_eq!(fs::read(&outside).unwrap(), b"secret");
    }

    struct TarEntry {
        name: String,
        mode: u64,
        uid: u64,
        gid: u64,
        mtime: u64,
        uname: Vec<u8>,
        kind: u8,
        data: Vec<u8>,
    }

    fn octal(field: &[u8]) -> u64 {
        let text = std::str::from_utf8(field).unwrap().trim_matches(['\0', ' ']);
        u64::from_str_radix(text, 8).unwrap()
    }

    /// Read the tar, checking each header's checksum, until the zero blocks.
    fn read_tar(tar: &[u8]) -> Vec<TarEntry> {
        let mut entries = Vec::new();
        let mut at = 0;
        while tar[at..at + 512].iter().any(|&b| b != 0) {
            let header = &tar[at..at + 512];
            let mut copy = header.to_vec();
            copy[148..156].fill(b' ');
            let sum: u64 = copy.iter().map(|&b| u64::from(b)).sum();
            assert_eq!(octal(&header[148..156]), sum, "header checksum");
            let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
            let size = octal(&header[124..136]) as usize;
            let data = tar[at + 512..at + 512 + size].to_vec();
            entries.push(TarEntry {
                name: String::from_utf8(header[..name_end].to_vec()).unwrap(),
                mode: octal(&header[100..108]),
                uid: octal(&header[108..116]),
                gid: octal(&header[116..124]),
                mtime: octal(&header[136..148]),
                uname: header[265..297].to_vec(),
                kind: header[156],
                data,
            });
            at += 512 + size.div_ceil(512) * 512;
        }
        // Two zero blocks end it, and nothing follows them.
        assert_eq!(tar.len(), at + 1024);
        assert!(tar[at..].iter().all(|&b| b == 0));
        entries
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn packaging_twice_from_the_same_inputs_gives_identical_bytes_and_the_sums_verify() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        let one = run(dir.path(), &root, "out1");
        // A pause is not needed: no timestamp reaches the archive. Touch a file
        // anyway, so a changed mtime on an input cannot matter.
        fs::write(root.join("README.md"), "# readme\n").unwrap();
        let two = run(dir.path(), &root, "out2");
        let name = format!("beast-{VERSION}-x86_64-unknown-linux-gnu.tar.gz");
        for file in [name.as_str(), SBOM_FILE, SUMS_FILE] {
            assert_eq!(
                fs::read(dir.path().join("out1").join(file)).unwrap(),
                fs::read(dir.path().join("out2").join(file)).unwrap(),
                "{file} differs between two runs"
            );
        }
        assert_eq!(one.files, two.files);
        assert_eq!(
            fs::read_to_string(dir.path().join("out1").join(SUMS_FILE)).unwrap(),
            format!("{}  {name}\n{}  {SBOM_FILE}\n", one.files[0].sha256, one.files[1].sha256)
        );
        let checked = verify(&dir.path().join("out1")).unwrap();
        assert_eq!(checked, one.files);
    }

    #[test]
    fn the_archive_holds_sorted_entries_with_fixed_owner_and_time_and_the_inputs_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        let report = run(dir.path(), &root, "out");
        let top = format!("beast-{VERSION}-x86_64-unknown-linux-gnu");
        let archive = fs::read(dir.path().join("out").join(format!("{top}.tar.gz"))).unwrap();
        // The gzip header: magic, deflate, no flags, mtime 0, OS 255.
        assert_eq!(&archive[..4], [0x1f, 0x8b, 8, 0]);
        assert_eq!(&archive[4..8], [0, 0, 0, 0]);
        assert_eq!(archive[9], 255);
        let tar = gunzip(&archive);
        let entries = read_tar(&tar);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                format!("{top}/"),
                format!("{top}/LICENSE-APACHE"),
                format!("{top}/LICENSE-MIT"),
                format!("{top}/README.md"),
                format!("{top}/beast"),
                format!("{top}/sbom.cdx.json"),
            ]
        );
        assert_eq!(report.archive_entries, names);
        for entry in &entries {
            assert_eq!((entry.uid, entry.gid, entry.mtime), (0, 0, 0), "{}", entry.name);
            assert!(entry.uname.iter().all(|&b| b == 0), "{}", entry.name);
        }
        assert_eq!(entries[0].kind, b'5');
        let by = |suffix: &str| entries.iter().find(|e| e.name.ends_with(suffix)).unwrap();
        assert_eq!(by("/beast").mode, 0o755);
        assert_eq!(by("/beast").data, b"\x7fELF fake binary \x00\x01\x02");
        assert_eq!(by("README.md").mode, 0o644);
        assert_eq!(by("README.md").data, b"# readme\n");
        assert_eq!(by("LICENSE-MIT").data, b"mit text\n");
        // NOTES.txt is not a license file, so it is not packed.
        assert!(!names.iter().any(|n| n.contains("NOTES")));
        // The SBOM in the archive is the one beside it, and names the lockfile's package.
        let beside = fs::read(dir.path().join("out").join(SBOM_FILE)).unwrap();
        assert_eq!(by("sbom.cdx.json").data, beside);
        let bom: serde_json::Value = serde_json::from_slice(&beside).unwrap();
        assert_eq!(bom["components"][0]["name"], "app");
        // Nothing of this machine is in the archive: not the build directory,
        // and not the user or host names.
        let haystack = String::from_utf8_lossy(&tar).to_string();
        assert!(!haystack.contains(&dir.path().display().to_string()));
    }

    #[test]
    fn a_changed_input_changes_the_archive_and_the_old_sums_no_longer_verify() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        run(dir.path(), &root, "out1");
        fs::write(dir.path().join("beast-bin"), b"a different binary").unwrap();
        run(dir.path(), &root, "out2");
        let name = format!("beast-{VERSION}-x86_64-unknown-linux-gnu.tar.gz");
        assert_ne!(
            fs::read(dir.path().join("out1").join(&name)).unwrap(),
            fs::read(dir.path().join("out2").join(&name)).unwrap()
        );
        // Put the second run's archive next to the first run's sums.
        fs::copy(dir.path().join("out2").join(&name), dir.path().join("out1").join(&name)).unwrap();
        let error = verify(&dir.path().join("out1")).unwrap_err().to_string();
        assert!(error.contains("1 of 2 files failed") && error.contains(&name), "{error}");
    }

    #[test]
    fn verify_fails_on_a_tampered_file_a_missing_file_and_a_bad_sums_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        run(dir.path(), &root, "out");
        let out = dir.path().join("out");
        assert_eq!(verify(&out).unwrap().len(), 2);

        // One flipped byte in the SBOM.
        let sbom = fs::read(out.join(SBOM_FILE)).unwrap();
        let mut tampered = sbom.clone();
        tampered[0] ^= 1;
        fs::write(out.join(SBOM_FILE), &tampered).unwrap();
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("1 of 2 files failed") && error.contains(SBOM_FILE), "{error}");
        fs::write(out.join(SBOM_FILE), &sbom).unwrap();
        assert!(verify(&out).is_ok());

        // A listed file that is gone.
        fs::remove_file(out.join(SBOM_FILE)).unwrap();
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("cannot read"), "{error}");
        fs::write(out.join(SBOM_FILE), &sbom).unwrap();

        let good = fs::read_to_string(out.join(SUMS_FILE)).unwrap();
        let hash = "a".repeat(64);
        for (sums, expect) in [
            (String::new(), "lists no files"),
            ("not a sums line\n".to_string(), "expected '<sha256>  <name>'"),
            (format!("{}  x\n", "A".repeat(64)), "64 lowercase hex"),
            (format!("{hash}  ../escape\n"), "directly inside"),
            (format!("{hash}  sub/file\n"), "directly inside"),
            (format!("{hash}  ..\n"), "directly inside"),
        ] {
            fs::write(out.join(SUMS_FILE), &sums).unwrap();
            let error = verify(&out).unwrap_err().to_string();
            assert!(error.contains(expect), "{sums:?} -> {error}");
        }
        fs::remove_file(out.join(SUMS_FILE)).unwrap();
        assert!(verify(&out).unwrap_err().to_string().contains("cannot read"));
        fs::write(out.join(SUMS_FILE), good).unwrap();
        assert!(verify(&out).is_ok());
    }

    /// Replace the archive in `out` with one made from `entries`, and write sums
    /// that match it, so only the release checks beyond the hashes can object.
    fn swap_archive(out: &Path, entries: &[Entry], sums: impl Fn(&str, &str) -> String) {
        let top = format!("beast-{VERSION}-x86_64-unknown-linux-gnu");
        let name = format!("{top}.tar.gz");
        let archive = gzip(&tar_bytes(&top, entries).unwrap()).unwrap();
        fs::write(out.join(&name), &archive).unwrap();
        let sbom = fs::read(out.join(SBOM_FILE)).unwrap();
        let archive_line = format!("{}  {name}\n", sha256_hex(&archive));
        let sbom_line = format!("{}  {SBOM_FILE}\n", sha256_hex(&sbom));
        fs::write(out.join(SUMS_FILE), sums(&archive_line, &sbom_line)).unwrap();
    }

    #[test]
    fn verify_also_checks_the_archive_holds_a_binary_a_readme_and_the_sbom_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        run(dir.path(), &root, "out");
        let out = dir.path().join("out");
        let top = format!("beast-{VERSION}-x86_64-unknown-linux-gnu");
        let sbom = fs::read(out.join(SBOM_FILE)).unwrap();
        let entry = |name: &str, mode: u32, data: &[u8]| Entry {
            name: format!("{top}/{name}"),
            mode,
            data: data.to_vec(),
        };
        let good = || {
            vec![
                entry("README.md", 0o644, b"# readme\n"),
                entry("beast", 0o755, b"binary"),
                entry(SBOM_FILE, 0o644, &sbom),
            ]
        };
        let both = |archive: &str, sbom: &str| format!("{archive}{sbom}");
        // The same files in the same order the real package writes pass.
        swap_archive(&out, &good(), both);
        assert_eq!(verify(&out).unwrap().len(), 2);

        let without = |name: &str| {
            let mut entries = good();
            entries.retain(|e| !e.name.ends_with(name));
            entries
        };
        let refused = |entries: Vec<Entry>, expect: &str| {
            swap_archive(&out, &entries, both);
            let error = verify(&out).unwrap_err().to_string();
            assert!(error.contains(expect), "wanted {expect:?}: {error}");
        };
        for missing in ["README.md", "beast", SBOM_FILE] {
            refused(without(&format!("/{missing}")), &format!("has no {top}/{missing}"));
        }
        let mut plain = good();
        plain[1].mode = 0o644;
        refused(plain, "empty or not executable");
        let mut empty = good();
        empty[1].data.clear();
        refused(empty, "empty or not executable");
        let mut other_sbom = good();
        other_sbom[2].data = b"{}".to_vec();
        refused(other_sbom, "is not the sbom.cdx.json beside it");
        let mut stray = good();
        stray.push(Entry { name: "elsewhere/file".into(), mode: 0o644, data: vec![] });
        refused(stray, "outside");

        // The sums must list one archive and the SBOM.
        swap_archive(&out, &good(), |_, sbom| sbom.to_string());
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("exactly one .tar.gz archive; it lists 0"), "{error}");
        swap_archive(&out, &good(), |archive, _| archive.to_string());
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("does not list sbom.cdx.json"), "{error}");
        swap_archive(&out, &good(), |archive, sbom| format!("{archive}{archive}{sbom}"));
        let error = verify(&out).unwrap_err().to_string();
        assert!(error.contains("exactly one .tar.gz archive; it lists 2"), "{error}");

        // An archive that is not gzip, or whose tar is cut short or damaged,
        // is an error that names the archive and does not panic.
        let name = format!("{top}.tar.gz");
        let sums_for = |bytes: &[u8]| {
            fs::write(out.join(&name), bytes).unwrap();
            fs::write(
                out.join(SUMS_FILE),
                format!("{}  {name}\n{}  {SBOM_FILE}\n", sha256_hex(bytes), sha256_hex(&sbom)),
            )
            .unwrap();
            verify(&out).unwrap_err().to_string()
        };
        let error = sums_for(b"this is not gzip");
        assert!(error.contains(&name) && error.contains("not a gzip file"), "{error}");
        let tar = tar_bytes(&top, &good()).unwrap();
        let error = sums_for(&gzip(&tar[..tar.len() - 1024]).unwrap());
        assert!(error.contains("ends before its closing zero blocks"), "{error}");
        // Cut inside the 9 bytes of the first file's data.
        let error = sums_for(&gzip(&tar[..1030]).unwrap());
        assert!(error.contains("runs past the end"), "{error}");
        let mut damaged = tar.clone();
        damaged[10] ^= 0xff;
        let error = sums_for(&gzip(&damaged).unwrap());
        assert!(error.contains("fails its checksum"), "{error}");
    }

    #[test]
    fn missing_inputs_and_a_bad_target_are_errors_that_name_the_problem() {
        let dir = tempfile::tempdir().unwrap();
        let root = workspace(dir.path());
        let out = dir.path().join("never");
        let missing = dir.path().join("no-such-binary");
        let binary = dir.path().join("beast-bin");
        let with = |binary: &Path, target: &str| {
            package(&PackageOptions {
                workspace: &root,
                binary,
                out_dir: &out,
                target,
                licenses: false,
                scope: SbomScope::Shipped,
            })
            .unwrap_err()
            .to_string()
        };
        let error = with(&missing, "x86_64-unknown-linux-gnu");
        assert!(error.contains("cannot read binary"), "{error}");
        for target in ["", "a/b", "../x", "a b"] {
            let error = with(&binary, target);
            assert!(error.contains("must be letters"), "{target:?}: {error}");
        }
        fs::remove_file(root.join("README.md")).unwrap();
        let error = with(&binary, "t");
        assert!(error.contains("README.md"), "{error}");
        fs::write(root.join("README.md"), "x").unwrap();
        fs::remove_file(root.join("Cargo.lock")).unwrap();
        let error = with(&binary, "t");
        assert!(error.contains("cargo generate-lockfile"), "{error}");
        // Nothing was written by the failed runs.
        assert!(!out.exists());
    }

    #[test]
    fn a_name_longer_than_a_tar_header_field_is_refused() {
        assert!(tar_header(&"a".repeat(101), 0o644, 0, b'0').is_err());
        assert!(tar_header("caf\u{e9}", 0o644, 0, b'0').is_err());
        assert!(tar_header("ok", 0o644, 1 << 40, b'0').is_err());
        assert!(tar_header("ok", 0o644, 123, b'0').is_ok());
    }
}
