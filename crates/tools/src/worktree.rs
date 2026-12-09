//! Isolated git worktrees for BEAST experiments.
//!
//! `create_experiment_worktree` detaches `<repo>/.beast/worktrees/<name>` at the
//! current primary `HEAD`. `base_still_matches` re-reads that primary checkout
//! and compares it to the revision recorded for the experiment.
//! `accept_experiment` returns the caller's summary only when that checkout
//! still matches.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use crate::git_status::git_in;

/// A detached worktree created under `<repo>/.beast/worktrees/<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Worktree {
    /// Canonical directory of the linked worktree.
    pub path: PathBuf,
    /// Canonical primary checkout the worktree was added from.
    pub repo: PathBuf,
    /// Caller-supplied worktree name.
    pub name: String,
    /// Full `HEAD` revision of the worktree at creation.
    pub revision: String,
}

/// Create a detached worktree at `repo`'s current `HEAD`.
///
/// The name must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,40}$` and must not contain
/// `..`, a slash, or be empty. `repo` must already be a git checkout.
pub fn create_experiment_worktree(repo: &Path, name: &str) -> Result<Worktree, String> {
    create_experiment_worktree_at(repo, name, "HEAD")
}

/// [`create_experiment_worktree`] detached at `rev` instead of `HEAD`. `rev` is
/// passed to git as a revision, so a value that starts with `-` is refused. The
/// worktree's `revision` is the full commit `rev` names.
pub fn create_experiment_worktree_at(
    repo: &Path,
    name: &str,
    rev: &str,
) -> Result<Worktree, String> {
    if rev.is_empty() || rev.starts_with('-') || rev.chars().any(char::is_whitespace) {
        return Err(format!("{rev:?} is not a revision"));
    }
    validate_name(name)?;
    let repo = repo.canonicalize().map_err(|error| format!("repository path: {error}"))?;
    if !repo.join(".git").exists() {
        return Err(format!("{} is not a git checkout", repo.display()));
    }

    let dest = repo.join(".beast").join("worktrees").join(name);
    if dest.file_name().and_then(|component| component.to_str()) != Some(name) {
        return Err(format!("invalid worktree name '{name}'"));
    }
    reject_symlink_parents(&repo)?;
    if dest.symlink_metadata().is_ok() {
        return Err(format!("worktree destination already exists: {}", dest.display()));
    }

    let output = git_in(&repo)
        .arg("worktree")
        .arg("add")
        .arg("--detach")
        .arg(&dest)
        .arg(rev)
        .output()
        .map_err(|error| format!("git failed to start: {error}"))?;
    if !output.status.success() {
        let failure = git_failure("git worktree add", &output);
        if let Ok(real) = dest.canonicalize() {
            if !resolves_inside_worktrees(&repo, &real, name) {
                return Err(remove_or_report(&repo, &real, failure));
            }
        }
        return Err(failure);
    }

    let real = dest
        .canonicalize()
        .map_err(|error| remove_or_report(&repo, &dest, format!("worktree path: {error}")))?;
    if !resolves_inside_worktrees(&repo, &real, name) {
        return Err(remove_or_report(
            &repo,
            &real,
            format!("worktree path {} resolved outside .beast/worktrees", real.display()),
        ));
    }

    let revision = match worktree_base(&real) {
        Ok(revision) => revision,
        Err(error) => return Err(remove_or_report(&repo, &real, error)),
    };
    Ok(Worktree { path: real, repo, name: name.to_string(), revision })
}

/// Remove a worktree that `create_experiment_worktree` made for `repo`, with
/// its administrative entry. It refuses any path that is not directly under
/// `<repo>/.beast/worktrees`, so it cannot be pointed at the repository or at
/// other files. A worktree that is already gone is not an error.
pub fn remove_experiment_worktree(repo: &Path, worktree: &Path) -> Result<(), String> {
    let repo = repo.canonicalize().map_err(|error| format!("repository path: {error}"))?;
    let allowed = repo.join(".beast").join("worktrees");
    let target = worktree.canonicalize().unwrap_or_else(|_| worktree.to_path_buf());
    if target.parent() != Some(allowed.as_path()) {
        return Err(format!(
            "{} is not a worktree under {}; it was not removed",
            worktree.display(),
            allowed.display()
        ));
    }
    remove_worktree(&repo, &target)
}

/// Run `git rev-parse HEAD` in `path` and return the full revision.
pub fn worktree_base(path: &Path) -> Result<String, String> {
    let output = git_in(path)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|error| format!("git failed to start: {error}"))?;
    if !output.status.success() {
        return Err(git_failure("git rev-parse HEAD", &output));
    }
    let revision = String::from_utf8(output.stdout)
        .map_err(|_| "git rev-parse HEAD returned non-utf8".to_string())?;
    let revision = revision.trim();
    if revision.is_empty() || revision.chars().any(char::is_whitespace) {
        return Err("git rev-parse HEAD returned an unusable revision".into());
    }
    Ok(revision.to_string())
}

/// Whether the primary checkout that owns `worktree` is still exactly `expected_revision`.
///
/// The linked worktree stays detached, so a later commit on the primary checkout
/// makes this false. A git failure is also false.
#[must_use]
pub fn base_still_matches(worktree: &Worktree, expected_revision: &str) -> bool {
    match worktree_base(&worktree.repo) {
        Ok(current) => current == expected_revision,
        Err(_) => false,
    }
}

/// Return `summary` only when the primary checkout is still `expected_revision`.
///
/// The recheck uses [`base_still_matches`], which reads the primary checkout
/// (`Worktree::repo`) rather than the detached worktree. A moved base produces
/// an error that does not include `summary`. An empty summary is unchanged
/// when the revision still matches.
pub fn accept_experiment(
    repo: &Path,
    worktree: &Path,
    expected_revision: &str,
    summary: &str,
) -> Result<String, String> {
    let recorded = Worktree {
        path: worktree.to_path_buf(),
        repo: repo.to_path_buf(),
        name: String::new(),
        revision: expected_revision.to_string(),
    };
    if base_still_matches(&recorded, expected_revision) {
        Ok(summary.to_string())
    } else {
        Err("base revision moved".to_string())
    }
}

fn remove_or_report(repo: &Path, dest: &Path, error: String) -> String {
    match remove_worktree(repo, dest) {
        Ok(()) => error,
        Err(cleanup) => format!("{error}; failed to remove worktree: {cleanup}"),
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.contains("..") {
        return Err(format!("worktree name '{name}' must not contain '..'"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(format!("worktree name '{name}' must not contain a slash"));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("worktree name is empty".into());
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!("worktree name '{name}' is not allowed"));
    }
    let mut extra = 0usize;
    for character in chars {
        extra += 1;
        if extra > 40
            || !(character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
        {
            return Err(format!("worktree name '{name}' is not allowed"));
        }
    }
    Ok(())
}

fn reject_symlink_parents(repo: &Path) -> Result<(), String> {
    let beast = repo.join(".beast");
    if is_symlink(&beast) {
        return Err(
            ".beast is a symlink; refusing to place a worktree outside the repository".into()
        );
    }
    let worktrees = beast.join("worktrees");
    if is_symlink(&worktrees) {
        return Err(
            ".beast/worktrees is a symlink; refusing to place a worktree outside the repository"
                .into(),
        );
    }
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn resolves_inside_worktrees(repo: &Path, dest: &Path, name: &str) -> bool {
    let allowed = repo.join(".beast").join("worktrees");
    dest.starts_with(&allowed)
        && dest.parent() == Some(allowed.as_path())
        && dest.file_name().and_then(|component| component.to_str()) == Some(name)
}

fn remove_worktree(repo: &Path, dest: &Path) -> Result<(), String> {
    let target = dest.canonicalize().unwrap_or_else(|_| dest.to_path_buf());
    if target.parent().is_none() || target == repo {
        return Err("refusing to remove the repository while cleaning up a worktree".into());
    }
    let _ = git_in(repo).arg("worktree").arg("remove").arg("--force").arg(&target).output();
    if target.exists() {
        fs::remove_dir_all(&target).map_err(|error| format!("remove worktree: {error}"))?;
    }
    if let Some(parent) = target.parent() {
        if parent.file_name().and_then(|component| component.to_str()) == Some("worktrees")
            && !parent.starts_with(repo)
        {
            let _ = fs::remove_dir(parent);
        }
    }
    let _ = git_in(repo).args(["worktree", "prune"]).output();
    Ok(())
}

fn git_failure(action: &str, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
    if detail.is_empty() {
        format!("{action} failed with {}", output.status)
    } else {
        format!("{action} failed with {}: {detail}", output.status)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        accept_experiment, base_still_matches, create_experiment_worktree,
        remove_experiment_worktree, worktree_base,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    fn git_available() -> bool {
        Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn skip_without_git() -> bool {
        if git_available() {
            return false;
        }
        eprintln!("skipping: git binary is missing");
        true
    }

    fn git_ok(repo: &Path, args: &[&str]) {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("git binary is missing");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn commit_all(repo: &Path, message: &str) {
        git_ok(repo, &["add", "-A"]);
        git_ok(
            repo,
            &[
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.email=beast@example.com",
                "-c",
                "user.name=BEAST",
                "commit",
                "-m",
                message,
            ],
        );
    }

    fn init_repo(path: &Path) {
        fs::create_dir_all(path).unwrap();
        git_ok(path, &["init"]);
        fs::write(path.join("README"), "one\n").unwrap();
        commit_all(path, "first");
    }

    #[test]
    fn non_git_directory_is_rejected_and_creates_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let error = create_experiment_worktree(&repo, "exp").unwrap_err();
        assert!(!error.is_empty());
        assert!(!repo.join(".beast").exists(), "{error}");
        assert!(!parent.path().join("exp").exists(), "{error}");
    }

    #[test]
    fn worktree_head_matches_the_repository_head() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let repo_head = worktree_base(&repo).unwrap();
        let worktree_head = worktree_base(&worktree.path).unwrap();
        assert_eq!(worktree_head, repo_head);
        assert_eq!(worktree.revision, repo_head);
        assert!(worktree.path.ends_with(PathBuf::from(".beast/worktrees/exp").as_path()));
        assert!(base_still_matches(&worktree, &repo_head));
        assert!(!base_still_matches(&worktree, "not-the-revision"));
    }

    #[test]
    fn a_worktree_can_be_made_at_an_older_revision_and_an_option_is_not_a_revision() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let first = worktree_base(&repo).unwrap();
        fs::write(repo.join("README"), "two\n").unwrap();
        commit_all(&repo, "second");

        let old = super::create_experiment_worktree_at(&repo, "old", &first).unwrap();
        assert_eq!(old.revision, first);
        assert_eq!(fs::read_to_string(old.path.join("README")).unwrap(), "one\n");
        // The primary checkout is where it was.
        assert_eq!(fs::read_to_string(repo.join("README")).unwrap(), "two\n");
        assert!(super::create_experiment_worktree_at(&repo, "opt", "--orphan").is_err());
        assert!(super::create_experiment_worktree_at(&repo, "none", "no-such-rev").is_err());
        assert!(!repo.join(".beast/worktrees/opt").exists());
    }

    #[test]
    fn base_does_not_match_after_a_second_commit_on_the_main_repo() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let old = worktree_base(&worktree.path).unwrap();
        assert!(base_still_matches(&worktree, &old));

        fs::write(repo.join("README"), "two\n").unwrap();
        commit_all(&repo, "second");

        assert_eq!(worktree_base(&worktree.path).unwrap(), old);
        assert_ne!(worktree_base(&repo).unwrap(), old);
        assert!(!base_still_matches(&worktree, &old));
    }

    #[test]
    fn accept_returns_the_summary_when_the_recorded_revision_still_matches() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let current = worktree_base(&repo).unwrap();
        assert_eq!(worktree.revision, current);

        let summary =
            accept_experiment(&repo, &worktree.path, &current, "land the experiment").unwrap();
        assert_eq!(summary, "land the experiment");
        assert_eq!(accept_experiment(&repo, &worktree.path, &current, "").unwrap(), "");
    }

    #[test]
    fn accept_rejects_a_moved_base_without_echoing_the_summary() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let old = worktree.revision.clone();

        fs::write(repo.join("README"), "two\n").unwrap();
        commit_all(&repo, "second");

        let error = accept_experiment(&repo, &worktree.path, &old, "fake success").unwrap_err();
        assert!(error.contains("base revision moved"), "{error}");
        assert!(!error.contains("fake success"), "{error}");
        assert!(!error.contains("land the experiment"), "{error}");
    }

    #[test]
    fn escape_name_is_rejected_and_creates_nothing_outside_the_repo() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let outside = parent.path().join("escape");
        let error = create_experiment_worktree(&repo, "../escape").unwrap_err();
        assert!(!error.is_empty());
        assert!(!outside.exists(), "{error}");
        assert!(!repo.join("escape").exists(), "{error}");
        assert!(!repo.join(".beast").join("escape").exists(), "{error}");
        assert!(!repo.join(".beast").exists(), "{error}");
    }

    #[test]
    fn other_invalid_names_create_nothing() {
        let names = ["", "..", ".", "foo/bar", "foo\\bar", "a..b", &"a".repeat(42)];
        for name in names {
            let parent = tempfile::tempdir().unwrap();
            let repo = parent.path().join("repo");
            fs::create_dir(&repo).unwrap();
            let error = create_experiment_worktree(&repo, name).unwrap_err();
            assert!(!repo.join(".beast").exists(), "{name}: {error}");
        }
    }

    #[test]
    fn symlink_worktree_parent_is_rejected_and_leaves_nothing_outside() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(repo.join(".beast")).unwrap();
        std::os::unix::fs::symlink(outside.path(), repo.join(".beast").join("worktrees")).unwrap();
        let error = create_experiment_worktree(&repo, "exp").unwrap_err();
        assert!(!outside.path().join("exp").exists(), "{error}");
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none(), "{error}");
    }

    #[test]
    fn a_worktree_is_removed_with_its_git_entry_and_nothing_else_is() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "gone").unwrap();
        fs::write(worktree.path.join("scratch.txt"), "x").unwrap();
        // A path outside .beast/worktrees, the repository itself included, is refused.
        assert!(remove_experiment_worktree(&repo, &repo).is_err());
        assert!(remove_experiment_worktree(&repo, parent.path()).is_err());
        assert!(repo.join(".git").exists());
        remove_experiment_worktree(&repo, &worktree.path).unwrap();
        assert!(!worktree.path.exists());
        let listed = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&listed.stdout).contains("gone"));
        // Removing it again is not an error.
        remove_experiment_worktree(&repo, &worktree.path).unwrap();
    }

    #[test]
    fn symlink_beast_directory_is_rejected_and_leaves_nothing_outside() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), repo.join(".beast")).unwrap();
        let error = create_experiment_worktree(&repo, "exp").unwrap_err();
        assert!(!outside.path().join("exp").exists(), "{error}");
        assert!(!outside.path().join("worktrees").exists(), "{error}");
        assert!(fs::read_dir(outside.path()).unwrap().next().is_none(), "{error}");
    }
}
