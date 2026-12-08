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
    let output = git_in(repo)
        .args(&args)
        .output()
        .map_err(|error| format!("git failed to start: {error}"))?;
    if !output.status.success() {
        return Err(git_failure("git status --porcelain=v1", &output));
    }
    String::from_utf8(output.stdout).map_err(|_| "git status returned non-utf8".to_string())
}

/// A `git` command for the repository at `repo`, for the harness's own calls.
///
/// A sub-agent's shell shares the repository's `.git` with the parent, so it
/// can write `core.fsmonitor`, `core.hooksPath`, a `filter.<name>.clean`
/// driver into `.git/config`, or a script into `.git/hooks`, and the next
/// `git status`, `diff`, `add` or `worktree add` the harness runs would
/// execute it outside the policy. This command turns each of those off for the
/// call: the fsmonitor and the hooks directory by value, and every filter
/// driver the repository's own config names by emptying it. The user's global
/// and system config is left alone, so a filter installed there (git-lfs, say)
/// still runs. A diff taken with this command must also pass `--no-ext-diff
/// --no-textconv`, which no config value can do safely.
///
/// Not covered: `diff.<name>.textconv` and `diff.<name>.command` (the diff flags
/// above are the defence), merge drivers (the harness does not merge), and any
/// subcommand that reads a program name from the environment.
#[must_use]
pub fn git_in(repo: &Path) -> Command {
    let mut command = git_command();
    command.args(["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]);
    for key in running_config(repo) {
        command.arg("-c").arg(format!("{key}="));
    }
    command.arg("-C").arg(repo);
    command
}

/// Keys of `repo`'s own config (`.git/config`, which linked worktrees share)
/// that name a clean, smudge or process filter. A `required` filter fails the
/// call when its driver is empty, so those are switched off too.
fn running_config(repo: &Path) -> Vec<String> {
    let Ok(output) = git_command()
        .arg("-C")
        .arg(repo)
        .args(["config", "--local", "--includes", "--list", "-z"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut keys = Vec::new();
    for entry in output.stdout.split(|byte| *byte == 0) {
        let entry = String::from_utf8_lossy(entry);
        // `key\nvalue`, or only `key` for a name set without a value.
        let key = entry.split('\n').next().unwrap_or_default();
        let runs = [".clean", ".smudge", ".process"].iter().any(|tail| {
            key.strip_prefix("filter.")
                .and_then(|rest| rest.strip_suffix(tail))
                .is_some_and(|name| !name.is_empty())
        });
        if runs {
            keys.push(key.to_string());
        }
        if let Some(name) =
            key.strip_prefix("filter.").and_then(|rest| rest.strip_suffix(".required"))
        {
            if !name.is_empty() {
                keys.push(format!("filter.{name}.required"));
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// A `git` command that reads no repository location from the environment,
/// so `-C <workspace>` decides which repository it works on, and that reads
/// nothing from stdin. It does not turn off what a planted config would run:
/// use [`git_in`] for that.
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
    use super::{git_in, git_mutation_refused, git_status};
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

    /// What a sub-agent's shell can leave in the `.git` it shares with the
    /// parent: an fsmonitor command, a clean filter that a committed
    /// `.gitattributes` selects, and a `post-checkout` hook. Each one touches a
    /// file, so a file that exists afterwards means git ran the program.
    fn plant(repo: &Path, marks: &Path) {
        git_ok(
            repo,
            &["config", "core.fsmonitor", &format!("touch {}/fsmonitor #", marks.display())],
        );
        git_ok(
            repo,
            &["config", "filter.x.clean", &format!("touch {}/clean; cat", marks.display())],
        );
        git_ok(repo, &["config", "filter.x.required", "true"]);
        let hook = repo.join(".git/hooks/post-checkout");
        fs::write(&hook, format!("#!/bin/sh\ntouch {}/hook\n", marks.display())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn marks(marks: &Path) -> Vec<String> {
        let mut found: Vec<String> = fs::read_dir(marks)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        found
    }

    #[test]
    fn a_config_or_hook_planted_in_the_repository_is_not_run_by_git_in() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        let marked = parent.path().join("marks");
        fs::create_dir_all(&marked).unwrap();
        init_repo(&repo);
        fs::write(repo.join(".gitattributes"), "*.txt filter=x\n").unwrap();
        fs::write(repo.join("a.txt"), "one\n").unwrap();
        git_ok(&repo, &["add", "-A"]);
        git_ok(
            &repo,
            &[
                "-c",
                "user.email=beast@example.com",
                "-c",
                "user.name=BEAST",
                "commit",
                "-m",
                "attributes",
            ],
        );
        plant(&repo, &marked);

        // The calls the harness makes over a repository a child has written to.
        fs::write(repo.join("a.txt"), "two\n").unwrap();
        for args in [vec!["status", "--porcelain=v1"], vec!["add", "-A"], vec!["write-tree"]] {
            let output = git_in(&repo).args(&args).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let output = git_in(&repo)
            .args(["worktree", "add", "--detach"])
            .arg(parent.path().join("wt"))
            .arg("HEAD")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let output =
            git_in(&repo).args(["diff", "--no-ext-diff", "--no-textconv", "HEAD"]).output();
        assert!(output.unwrap().status.success());
        assert_eq!(marks(&marked), Vec::<String>::new(), "git_in ran a planted program");

        // The same plant does run under a plain git, so the check above can fail.
        // (`required` made a plain checkout fail for want of a smudge driver; the
        // call above had it switched off.)
        git_ok(&repo, &["config", "filter.x.required", "false"]);
        fs::write(repo.join("a.txt"), "three\n").unwrap();
        git_ok(&repo, &["status", "--porcelain=v1"]);
        git_ok(&repo, &["add", "-A"]);
        git_ok(
            &repo,
            &["worktree", "add", "--detach", &parent.path().join("wt2").to_string_lossy(), "HEAD"],
        );
        assert_eq!(marks(&marked), ["clean", "fsmonitor", "hook"]);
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
