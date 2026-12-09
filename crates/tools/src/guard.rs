//! Files a shell command may not change.
//!
//! The file tools refuse a write to BEAST's own configuration and to
//! acceptance criteria. A shell command cannot be checked ahead of time, so
//! those files are copied before the command runs and put back after it if
//! they changed. The agent then cannot keep a change to its own policy,
//! hooks, or holdout cases through the shell.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use beast_kernel::{sha256_hex, Capability, Policy};

/// A file larger than this is watched and cannot be put back.
const FILE_BYTES: usize = 1024 * 1024;
/// The most bytes kept for putting files back.
const TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// The most files watched. More than this and the rest are not watched.
const FILES: usize = 2000;

/// Configuration files and directories under `.beast/`. The database and
/// worktrees are not here: the harness itself writes them while a command runs.
const STATE_DIRS: [&str; 5] = ["filters", "skills", "plugins", "contracts", "trust"];
const CRITERIA_DIRS: [&str; 2] = ["contracts/protected", "eval/holdout"];

struct Kept {
    hash: String,
    /// The bytes, when the file was small enough to keep.
    bytes: Option<Vec<u8>>,
}

/// The guarded files as they were before a command ran.
pub struct Guard {
    workspace: PathBuf,
    roots: Vec<PathBuf>,
    files: BTreeMap<PathBuf, Kept>,
    /// Every path under the roots before the command, directories and files
    /// past the copy limits included. Only a path missing here is new.
    existed: BTreeSet<PathBuf>,
}

impl Guard {
    /// Copy every guarded file `policy` does not let the agent write.
    #[must_use]
    pub fn before(policy: &Policy) -> Self {
        let workspace = policy.workspace.clone();
        let mut roots = Vec::new();
        if !policy.allows(&Capability::WritePolicy) {
            let state = workspace.join(".beast");
            if let Ok(entries) = fs::read_dir(&state) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path
                        .extension()
                        .is_some_and(|extension| extension == "toml" || extension == "sig")
                    {
                        roots.push(path);
                    }
                }
            }
            // A configuration file that does not exist yet must not appear.
            // `genome.json` is the architecture baseline a person approved; a
            // command that rewrites it could hide drift.
            for name in
                ["config.toml", "hooks.toml", "models.toml", "architecture.toml", "genome.json"]
            {
                let path = state.join(name);
                if !roots.contains(&path) {
                    roots.push(path);
                }
            }
            roots.extend(STATE_DIRS.iter().map(|name| state.join(name)));
        }
        if !policy.allows(&Capability::WriteEvalCriteria) {
            roots.extend(CRITERIA_DIRS.iter().map(|name| workspace.join(name)));
        }
        Self::watching(workspace, roots)
    }

    /// Copy the parts of the repository's `.git` that make git run a program:
    /// its config, its hooks, and `info/` (which holds attributes). Linked
    /// worktrees share all three with the checkout they were made from.
    ///
    /// It is separate from [`Guard::before`] because an agent that may write
    /// to git is allowed to run `git config` itself. It is meant for a child
    /// whose copy of the repository is not its own.
    #[must_use]
    pub fn for_git(workspace: &Path) -> Self {
        let git = workspace.join(".git");
        let roots = ["config", "hooks", "info"].iter().map(|name| git.join(name)).collect();
        Self::watching(workspace.to_path_buf(), roots)
    }

    fn watching(workspace: PathBuf, roots: Vec<PathBuf>) -> Self {
        let mut guard = Self { workspace, roots, files: BTreeMap::new(), existed: BTreeSet::new() };
        guard.existed = guard.present();
        let mut held = 0usize;
        for path in guard.listed() {
            if guard.files.len() >= FILES {
                break;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let hash = sha256_hex(&bytes);
            let keep = bytes.len() <= FILE_BYTES && held + bytes.len() <= TOTAL_BYTES;
            if keep {
                held += bytes.len();
            }
            guard.files.insert(path, Kept { hash, bytes: keep.then_some(bytes) });
        }
        guard
    }

    /// Every path under the roots, the roots included, links not followed.
    fn present(&self) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        for root in &self.roots {
            for entry in walkdir::WalkDir::new(root).follow_links(false).into_iter().flatten() {
                found.insert(entry.into_path());
            }
        }
        found
    }

    /// Every regular file under the roots, links not followed.
    fn listed(&self) -> Vec<PathBuf> {
        self.existed
            .iter()
            .filter(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file()))
            .cloned()
            .collect()
    }

    /// Put back what changed. Returns one line per file, relative to the
    /// workspace, saying what was done.
    #[must_use]
    pub fn after(&self) -> Vec<String> {
        let relative =
            |path: &Path| path.strip_prefix(&self.workspace).unwrap_or(path).display().to_string();
        let mut notes = Vec::new();
        for (path, kept) in &self.files {
            let same = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
                && fs::read(path).is_ok_and(|bytes| sha256_hex(&bytes) == kept.hash);
            if same {
                continue;
            }
            notes.push(match &kept.bytes {
                Some(bytes) if put_back(path, bytes) => format!("{} (restored)", relative(path)),
                _ => format!("{} (changed and could not be restored)", relative(path)),
            });
        }
        // Anything new under a root is the command's: a link, a file, or a
        // directory. It is removed.
        for root in &self.roots {
            let entries: Vec<_> = walkdir::WalkDir::new(root)
                .follow_links(false)
                .contents_first(true)
                .into_iter()
                .flatten()
                .collect();
            for entry in entries {
                let path = entry.path();
                if self.existed.contains(path) {
                    // It was there before the command, so it stays: an empty
                    // directory, or a file past the copy limits.
                    continue;
                }
                if entry.file_type().is_dir() {
                    // A directory the command made goes once its files are gone.
                    let _ = fs::remove_dir(path);
                } else {
                    let removed = fs::remove_file(path).is_ok();
                    notes.push(format!(
                        "{} ({})",
                        relative(path),
                        if removed { "new file removed" } else { "new file could not be removed" }
                    ));
                }
            }
        }
        notes
    }
}

/// Write `bytes` at `path`, replacing whatever is there now.
fn put_back(path: &Path, bytes: &[u8]) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => {
            if fs::remove_dir_all(path).is_err() {
                return false;
            }
        }
        // A link is removed, not written through.
        Ok(_) => {
            if fs::remove_file(path).is_err() {
                return false;
            }
        }
        Err(_) => {}
    }
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    fs::write(path, bytes).is_ok()
}
