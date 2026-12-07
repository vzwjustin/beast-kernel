//! Read-only `git status` for one repository path.
//!
//! `git_status` runs `git status --porcelain=v1` through `Command::new("git")`
//! with `-C`. `git_mutation_refused` reports argument lists that name
//! `commit`, `push`, `reset`, `clean`, or `rebase`.

use std::path::Path;
use std::process::{Command, Output, Stdio};

const REFUSED_ARGUMENTS: &[&str] = &["commit", "push", "reset", "clean", "rebase"];

/// Arguments passed after `-C <repo>`. These stay free of refused subcommands.
const STATUS_ARGUMENTS: &[&str] = &["status", "--porcelain=v1"];

/// True when any argument is `commit`, `push`, `reset`, `clean`, or `rebase`.
#[must_use]
pub fn git_mutation_refused(args: &[String]) -> bool {
    args.iter().any(|arg| REFUSED_ARGUMENTS.contains(&arg.as_str()))
}

/// Run `git -C <repo> status --porcelain=v1` and return stdout.
///
/// The process is `Command::new("git")`. Its arguments are `-C`, `repo`,
/// `status`, and `--porcelain=v1`. When those status arguments would be
/// refused, the function returns an error and does not spawn git.
pub fn git_status(repo: &Path) -> Result<String, String> {
    let args: Vec<String> = STATUS_ARGUMENTS.iter().copied().map(str::to_string).collect();
    if git_mutation_refused(&args) {
        return Err("git status refused a mutating argument".to_string());
    }
    let output = git_command()
        .arg("-C")
        .arg(repo)
        .args(&args)
        .output()
        .map_err(|error| format!("git failed to start: {error}"))?;
    if !output.status.success() {
        return Err(git_failure("git status --porcelain=v1", &output));
    }
    String::from_utf8(output.stdout).map_err(|_| "git status returned non-utf8".to_string())
}

/// A `git` command that reads no repository location from the environment,
/// so `-C <workspace>` decides which repository it works on, and that reads
/// nothing from stdin.
pub(crate) fn git_command() -> Command {
    let mut command = Command::new("git");
    command.stdin(Stdio::null());
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_NAMESPACE",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
    ] {
        command.env_remove(key);
    }
    command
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
    use super::{git_mutation_refused, git_status};
    use std::fs;
    use std::path::Path;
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

    fn head_count(repo: &Path) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-list", "--count", "HEAD"])
            .output()
            .expect("git rev-list");
        assert!(
            output.status.success(),
            "git rev-list --count HEAD failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn init_repo(path: &Path) {
        fs::create_dir_all(path).unwrap();
        git_ok(path, &["init"]);
        fs::write(path.join("README"), "one\n").unwrap();
        git_ok(path, &["add", "README"]);
        git_ok(
            path,
            &[
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.email=beast@example.com",
                "-c",
                "user.name=BEAST",
                "commit",
                "-m",
                "first",
            ],
        );
    }

    #[test]
    fn untracked_file_shows_in_git_status() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        fs::write(repo.join("untracked.txt"), "hello\n").unwrap();

        let status = git_status(&repo).unwrap();
        assert!(status.contains("untracked.txt"), "{status}");
    }

    #[test]
    fn git_mutation_refused_is_true_for_commit() {
        assert!(git_mutation_refused(&[String::from("commit")]));
        assert!(git_mutation_refused(&[String::from("status"), String::from("commit"),]));
        for word in ["push", "reset", "clean", "rebase"] {
            assert!(git_mutation_refused(&[String::from(word)]), "{word}");
        }
        assert!(!git_mutation_refused(&[]));
        assert!(!git_mutation_refused(&[String::from("status"), String::from("--porcelain=v1"),]));
    }

    #[test]
    fn git_status_does_not_create_a_commit() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        fs::write(repo.join("untracked.txt"), "hello\n").unwrap();
        let before = head_count(&repo);

        let status = git_status(&repo).unwrap();

        assert!(status.contains("untracked.txt"), "{status}");
        assert_eq!(head_count(&repo), before);
    }
}
