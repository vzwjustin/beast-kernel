//! A workspace snapshot as one byte string, and its safe unpacking.
//!
//! `beast package` writes a tar for a release; nothing in the tree reads one
//! back, and a snapshot of source files needs paths longer than a tar header
//! holds. So a snapshot is a small format of its own:
//!
//! ```text
//! "BSNAP1\n"
//! repeated:  name length (u16, 0 ends the list) | name (UTF-8) | executable (1 byte, 0 or 1) | size (u64) | bytes
//! ```
//!
//! Files are sorted by name, so the same tree gives the same bytes and the same
//! SHA-256. Only regular files are carried: no links, devices or directories
//! (a directory is made for the files in it).
//!
//! Unpacking is the part a hostile coordinator would attack, so it checks every
//! name before it writes anything and writes only into a directory the caller
//! made: a name must be relative, hold no `..`, `.`, empty, `\` or NUL part, and
//! must not touch `.git` or `.beast` (which would let a snapshot plant git hooks
//! or rewrite the worker's own policy). Files are created with `create_new`, so
//! nothing already on disk is followed or replaced, and the resolved path is
//! checked against the workspace jail again after the directories exist.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use beast_kernel::{resolve_in_workspace, BeastError, Result};

use super::{MAX_BLOB_BYTES, MAX_SNAPSHOT_FILES};

const MAGIC: &[u8] = b"BSNAP1\n";
/// Directories that are never packed: version control, the harness's own state
/// (which holds the database and the policy), and build output.
const SKIPPED_DIRECTORIES: &[&str] = &[".git", ".beast", "target", "node_modules"];

/// What `pack_snapshot` left out and put in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackStats {
    pub files: usize,
    /// Files not packed because the path looks like a secret (`.env`, `*.pem`,
    /// `id_rsa`, `.ssh/`, `.aws/`), a link, or something other than a regular file.
    pub skipped: Vec<String>,
}

/// Pack the files under `root`.
///
/// # Errors
/// When the tree holds more than [`MAX_SNAPSHOT_FILES`] files, a file or the
/// whole snapshot is larger than [`MAX_BLOB_BYTES`], or a name is not UTF-8 or
/// is longer than 65535 bytes.
pub fn pack_snapshot(root: &Path) -> Result<(Vec<u8>, PackStats)> {
    let mut found = Vec::new();
    let mut stats = PackStats::default();
    collect(root, root, &mut found, &mut stats)?;
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = MAGIC.to_vec();
    for (name, path, executable, size) in &found {
        let name_bytes = name.as_bytes();
        let name_length = u16::try_from(name_bytes.len())
            .ok()
            .filter(|length| *length > 0)
            .ok_or_else(|| BeastError::Invalid(format!("path {name:?} is too long to pack")))?;
        let data = fs::read(path)?;
        if data.len() as u64 != *size {
            return Err(BeastError::Invalid(format!("{name} changed while it was packed")));
        }
        if out.len() + data.len() + name_bytes.len() + 16 > MAX_BLOB_BYTES {
            return Err(BeastError::Invalid(format!(
                "the snapshot is larger than {MAX_BLOB_BYTES} bytes; \
                 the transfer limit is a safety cap and is not configurable"
            )));
        }
        out.extend_from_slice(&name_length.to_be_bytes());
        out.extend_from_slice(name_bytes);
        out.push(u8::from(*executable));
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&data);
    }
    out.extend_from_slice(&0u16.to_be_bytes());
    stats.files = found.len();
    Ok((out, stats))
}

fn collect(
    root: &Path,
    directory: &Path,
    found: &mut Vec<(String, PathBuf, bool, u64)>,
    stats: &mut PackStats,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(directory)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|_| BeastError::Invalid("path outside the snapshot root".into()))?
            .to_string_lossy()
            .replace('\\', "/");
        let kind = entry.file_type()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() {
            if !SKIPPED_DIRECTORIES.contains(&name.as_ref()) {
                collect(root, &path, found, stats)?;
            }
            continue;
        }
        // A linked worktree has a `.git` file, not a directory.
        if matches!(name.as_ref(), ".git" | ".beast") {
            continue;
        }
        if !kind.is_file() || beast_tools::secret_path(&relative) {
            stats.skipped.push(relative);
            continue;
        }
        if std::str::from_utf8(relative.as_bytes()).is_err() || name.contains('\u{fffd}') {
            return Err(BeastError::Invalid(format!("path {relative:?} is not valid UTF-8")));
        }
        let meta = entry.metadata()?;
        if meta.len() > MAX_BLOB_BYTES as u64 {
            return Err(BeastError::Invalid(format!(
                "{relative} is larger than the {MAX_BLOB_BYTES} byte transfer limit"
            )));
        }
        if found.len() >= MAX_SNAPSHOT_FILES {
            return Err(BeastError::Invalid(format!(
                "the workspace has more than {MAX_SNAPSHOT_FILES} files to send"
            )));
        }
        found.push((relative, path, is_executable(&meta), meta.len()));
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}

/// Check one name from a snapshot and return it as a relative path.
///
/// # Errors
/// For an absolute path, a `..`, `.`, empty or `\` or NUL part, a drive letter,
/// or any part named `.git` or `.beast` in any letter case.
pub fn safe_relative_name(name: &str) -> Result<PathBuf> {
    let bad = |why: &str| BeastError::Invalid(format!("unsafe path {name:?} in a snapshot: {why}"));
    if name.is_empty() {
        return Err(bad("empty"));
    }
    if name.starts_with('/') {
        return Err(bad("absolute"));
    }
    if name.contains('\\') || name.contains('\0') {
        return Err(bad("contains a backslash or NUL"));
    }
    if name.as_bytes().get(1) == Some(&b':') {
        return Err(bad("looks like a drive path"));
    }
    let mut path = PathBuf::new();
    for part in name.split('/') {
        match part {
            "" => return Err(bad("empty component")),
            "." | ".." => return Err(bad("'.' or '..' component")),
            other if other.eq_ignore_ascii_case(".git") || other.eq_ignore_ascii_case(".beast") => {
                return Err(bad("touches .git or .beast"));
            }
            other => path.push(other),
        }
    }
    Ok(path)
}

/// Unpack `bytes` into the existing, empty directory `dest`. Returns the names
/// written, in order.
///
/// Nothing is written until the whole snapshot has parsed and every name has
/// passed [`safe_relative_name`], so a bad entry anywhere leaves `dest` empty.
///
/// # Errors
/// For a malformed snapshot, more than [`MAX_SNAPSHOT_FILES`] files, a repeated
/// name, a name that is also the parent directory of another, an unsafe name, or
/// a write that fails.
pub fn unpack_snapshot(bytes: &[u8], dest: &Path) -> Result<Vec<String>> {
    let entries = parse(bytes)?;
    let mut names: Vec<&str> = entries.iter().map(|entry| entry.name).collect();
    names.sort_unstable();
    for pair in names.windows(2) {
        if pair[0] == pair[1] {
            return Err(BeastError::Invalid(format!("the snapshot names {} twice", pair[0])));
        }
        if pair[1].starts_with(&format!("{}/", pair[0])) {
            return Err(BeastError::Invalid(format!(
                "the snapshot has {} as a file and as a directory",
                pair[0]
            )));
        }
    }
    let relatives =
        entries.iter().map(|entry| safe_relative_name(entry.name)).collect::<Result<Vec<_>>>()?;
    let mut written = Vec::new();
    for (entry, relative) in entries.iter().zip(&relatives) {
        let target = dest.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // The jail again, now that the directories exist: the result must stay
        // inside `dest` whatever the name was.
        let resolved = resolve_in_workspace(dest, relative)?;
        if !resolved.starts_with(dest.canonicalize()?) {
            return Err(BeastError::Protected(format!("{} escapes the job workspace", entry.name)));
        }
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
        file.write_all(entry.data)?;
        drop(file);
        #[cfg(unix)]
        if entry.executable {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        }
        written.push(entry.name.to_string());
    }
    Ok(written)
}

struct Entry<'a> {
    name: &'a str,
    executable: bool,
    data: &'a [u8],
}

fn parse(bytes: &[u8]) -> Result<Vec<Entry<'_>>> {
    let malformed = |why: &str| BeastError::Invalid(format!("malformed snapshot: {why}"));
    let mut rest = bytes.strip_prefix(MAGIC).ok_or_else(|| malformed("bad header"))?;
    let mut entries = Vec::new();
    loop {
        let (length, after) =
            rest.split_first_chunk::<2>().ok_or_else(|| malformed("truncated"))?;
        rest = after;
        let length = usize::from(u16::from_be_bytes(*length));
        if length == 0 {
            break;
        }
        if entries.len() >= MAX_SNAPSHOT_FILES {
            return Err(malformed("too many files"));
        }
        if rest.len() < length + 9 {
            return Err(malformed("truncated"));
        }
        let (name, after) = rest.split_at(length);
        let name = std::str::from_utf8(name).map_err(|_| malformed("a name is not UTF-8"))?;
        let (flag, after) = after.split_first().ok_or_else(|| malformed("truncated"))?;
        if *flag > 1 {
            return Err(malformed("bad executable flag"));
        }
        let (size, after) = after.split_first_chunk::<8>().ok_or_else(|| malformed("truncated"))?;
        let size = usize::try_from(u64::from_be_bytes(*size))
            .map_err(|_| malformed("a file is too large"))?;
        if size > after.len() {
            return Err(malformed("a file is cut short"));
        }
        let (data, after) = after.split_at(size);
        entries.push(Entry { name, executable: *flag == 1, data });
        rest = after;
    }
    if !rest.is_empty() {
        return Err(malformed("bytes after the end"));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for (name, data) in entries {
            out.extend_from_slice(&(name.len() as u16).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(&(data.len() as u64).to_be_bytes());
            out.extend_from_slice(data);
        }
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    fn tree(dir: &Path) {
        fs::create_dir_all(dir.join("src/deep")).unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(dir.join("src/deep/b.txt"), "b").unwrap();
        fs::write(dir.join("top.txt"), "top").unwrap();
        fs::write(dir.join(".env"), "SECRET=1").unwrap();
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".git/config"), "[core]").unwrap();
        fs::create_dir_all(dir.join(".beast")).unwrap();
        fs::write(dir.join(".beast/config.toml"), "x").unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("target/out"), "x").unwrap();
    }

    #[test]
    fn a_tree_round_trips_and_leaves_out_secrets_state_and_build_output() {
        let source = tempfile::tempdir().unwrap();
        tree(source.path());
        let (bytes, stats) = pack_snapshot(source.path()).unwrap();
        assert_eq!(stats.files, 3);
        assert_eq!(stats.skipped, vec![".env".to_string()]);
        // Packing again gives the same bytes.
        assert_eq!(pack_snapshot(source.path()).unwrap().0, bytes);

        let dest = tempfile::tempdir().unwrap();
        let written = unpack_snapshot(&bytes, dest.path()).unwrap();
        assert_eq!(written, ["src/deep/b.txt", "src/lib.rs", "top.txt"]);
        assert_eq!(fs::read_to_string(dest.path().join("src/lib.rs")).unwrap(), "pub fn a() {}\n");
        assert!(!dest.path().join(".env").exists());
        assert!(!dest.path().join(".git").exists());
        assert!(!dest.path().join(".beast").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_executable_bit_travels_and_a_link_does_not() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let source = tempfile::tempdir().unwrap();
        fs::write(source.path().join("run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(source.path().join("run.sh"), fs::Permissions::from_mode(0o755))
            .unwrap();
        symlink("/etc/passwd", source.path().join("link")).unwrap();
        let (bytes, stats) = pack_snapshot(source.path()).unwrap();
        assert_eq!(stats.skipped, vec!["link".to_string()]);
        let dest = tempfile::tempdir().unwrap();
        unpack_snapshot(&bytes, dest.path()).unwrap();
        let mode = fs::metadata(dest.path().join("run.sh")).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111);
    }

    #[test]
    fn dot_dot_absolute_and_protected_names_are_refused_and_nothing_is_written() {
        for name in [
            "../escape.txt",
            "a/../../escape.txt",
            "/etc/cron.d/x",
            "a//b",
            "./a",
            "a/./b",
            "a\\b",
            "a\0b",
            ".git/hooks/pre-commit",
            "sub/.GIT/config",
            ".beast/config.toml",
            ".Beast/config.toml",
            "C:/x",
            "",
        ] {
            let dest = tempfile::tempdir().unwrap();
            let bytes = raw(&[("fine.txt", b"ok"), (name, b"bad")]);
            let error = unpack_snapshot(&bytes, dest.path());
            assert!(error.is_err(), "{name:?} was accepted");
            assert_eq!(
                fs::read_dir(dest.path()).unwrap().count(),
                0,
                "{name:?}: a file was written before the bad entry was refused"
            );
        }
        // Nothing landed next to the destination either.
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("work");
        fs::create_dir(&dest).unwrap();
        assert!(unpack_snapshot(&raw(&[("../escape.txt", b"x")]), &dest).is_err());
        assert!(!parent.path().join("escape.txt").exists());
    }

    #[test]
    fn a_name_used_twice_or_as_both_file_and_directory_is_refused() {
        let dest = tempfile::tempdir().unwrap();
        assert!(unpack_snapshot(&raw(&[("a", b"1"), ("a", b"2")]), dest.path()).is_err());
        assert!(unpack_snapshot(&raw(&[("a", b"1"), ("a/b", b"2")]), dest.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_link_in_the_destination_is_not_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        symlink(outside.path(), dest.path().join("out")).unwrap();
        let result = unpack_snapshot(&raw(&[("out/file.txt", b"x")]), dest.path());
        assert!(result.is_err());
        assert!(!outside.path().join("file.txt").exists());
    }

    #[test]
    fn a_truncated_or_padded_snapshot_is_malformed() {
        let good = raw(&[("a.txt", b"hello")]);
        let dest = tempfile::tempdir().unwrap();
        assert!(unpack_snapshot(&good[..good.len() - 3], dest.path()).is_err());
        let mut padded = good.clone();
        padded.push(0);
        assert!(unpack_snapshot(&padded, dest.path()).is_err());
        assert!(unpack_snapshot(b"not a snapshot", dest.path()).is_err());
        let mut lying = good;
        // The size field says far more bytes than follow.
        let at = MAGIC.len() + 2 + 5 + 1;
        lying[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(unpack_snapshot(&lying, dest.path()).is_err());
        assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);
    }
}
