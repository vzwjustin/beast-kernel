//! Read-only `git` for the Changes panel and the branch name.
//!
//! Each function runs one `git` command in the workspace with the environment
//! of the app, and none of them writes: `status`, `diff`, `symbolic-ref` and
//! `rev-parse` only. `GIT_OPTIONAL_LOCKS=0` keeps `status` from refreshing the
//! index. The text is parsed by the pure functions in [`crate::model`].

use std::path::Path;
use std::process::Command;

fn run(workspace: &Path, args: &[&str]) -> Result<(String, bool), String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["-c", "core.quotepath=off", "-c", "color.ui=never"])
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("git did not start: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() || output.status.code() == Some(1) && !text.is_empty() {
        Ok((text, output.status.success()))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// `git status --porcelain -z --untracked-files=all`, or why it failed (for
/// example, the folder is not a git repository).
///
/// # Errors
/// When `git` is missing or the workspace is not inside a repository.
pub fn status(workspace: &Path) -> Result<String, String> {
    run(workspace, &["status", "--porcelain", "-z", "--untracked-files=all"]).map(|(text, _)| text)
}

/// The path of `workspace` inside its repository, like `crates/gui/`, or an
/// empty string at the root. `git status` prints paths from the root.
#[must_use]
pub fn prefix(workspace: &Path) -> String {
    run(workspace, &["rev-parse", "--show-prefix"])
        .map(|(text, _)| text.trim().to_string())
        .unwrap_or_default()
}

/// The current branch, or `detached at <hash>`, or `None` outside a repository.
#[must_use]
pub fn branch(workspace: &Path) -> Option<String> {
    if let Ok((text, _)) = run(workspace, &["symbolic-ref", "--short", "-q", "HEAD"]) {
        let name = text.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    let (hash, _) = run(workspace, &["rev-parse", "--short", "HEAD"]).ok()?;
    Some(format!("detached at {}", hash.trim()))
}

/// The unified diff of `path` against the last commit. A file git does not
/// track yet is shown as all new. An empty answer means no difference.
///
/// # Errors
/// When `git` cannot produce a diff.
pub fn diff(workspace: &Path, path: &str, untracked: bool) -> Result<String, String> {
    if untracked {
        return run(workspace, &["diff", "--no-color", "--no-index", "--", "/dev/null", path])
            .map(|(text, _)| text);
    }
    let with_head = run(workspace, &["diff", "--no-color", "--no-ext-diff", "HEAD", "--", path]);
    match with_head {
        Ok((text, _)) => Ok(text),
        // A repository with no commit yet has no HEAD: compare with the index.
        Err(_) => run(workspace, &["diff", "--no-color", "--no-ext-diff", "--", path])
            .map(|(text, _)| text),
    }
}
