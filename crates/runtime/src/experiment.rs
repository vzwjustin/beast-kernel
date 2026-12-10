//! Commit an experiment only while the primary checkout is unchanged.
//!
//! `beast_tools::accept_experiment` re-reads that checkout. The session log is
//! updated only after the check returns the summary. `run_checked_experiment`
//! runs one program in a detached worktree and commits that result.

use std::path::Path;
use std::process::{Command, Stdio};

use beast_kernel::{BeastError, Result};
use beast_store::Store;
use beast_tools::{accept_experiment, create_experiment_worktree};

use crate::bisect::BisectReport;

/// Append an `experiment_result` event when the primary checkout still matches.
///
/// `accept_experiment` runs first. Its error is returned and no event is
/// stored. A matching revision stores the accepted summary and that revision.
pub fn commit_experiment_result(
    store: &Store,
    session_id: &str,
    repo: &Path,
    worktree: &Path,
    expected_revision: &str,
    summary: &str,
) -> Result<()> {
    let accepted =
        accept_experiment(repo, worktree, expected_revision, summary).map_err(BeastError::Other)?;
    store.append_event(
        session_id,
        "experiment_result",
        serde_json::json!({
            "summary": accepted,
            "revision": expected_revision,
        }),
    )?;
    Ok(())
}

/// Append an `experiment_result` event holding the result of a bisection: a
/// summary line, the bad revision searched, and the whole report (the commits
/// tested, the culprit and the merges descended through).
///
/// Whatever the outcome is gets recorded, including a bisection that found no
/// culprit; the event says which. Unlike `commit_experiment_result` there is no
/// worktree to check, because a bisection reads history and changes nothing.
pub fn record_bisect_result(store: &Store, session_id: &str, report: &BisectReport) -> Result<()> {
    let detail = serde_json::to_value(report)
        .map_err(|error| BeastError::Other(format!("bisect report: {error}")))?;
    store.append_event(
        session_id,
        "experiment_result",
        serde_json::json!({
            "summary": format!("bisect: {}", report.message),
            "revision": report.bad,
            "bisect": detail,
        }),
    )?;
    Ok(())
}

/// Run one program in a detached worktree and store its exit when the base is unchanged.
///
/// `name` uses the rules in `beast_tools::create_experiment_worktree`, so `..`
/// and slashes are rejected. `program` must be a single file name with no `/`
/// and no whitespace. `sh`, `bash`, `bwrap`, `python`, `python3`, `node`,
/// `perl`, `ruby`, `env`, `busybox`, `curl`, `wget`, `nc`, `ncat`, `socat`,
/// `ssh`, `scp`, `sftp`, and `rsync` are refused, as is any name whose first
/// character is `-`. Refusal happens before a worktree is created and before a
/// child is spawned. The child is `Command::new(program)` with `args` and
/// `current_dir` set to the worktree.
/// No shell is used. The summary passed to `commit_experiment_result` contains
/// the program name and the exit code, along with the revision recorded when
/// the worktree was created. A primary checkout that moves before that commit
/// leaves the summary unstored.
pub fn run_checked_experiment(
    store: &Store,
    session_id: &str,
    repo: &Path,
    name: &str,
    program: &str,
    args: &[&str],
) -> Result<()> {
    validate_program(program)?;
    let worktree = create_experiment_worktree(repo, name).map_err(BeastError::Other)?;
    let revision = worktree.revision;
    let code = run_program(program, args, &worktree.path)?;
    let summary = format!("{program} exited {code}");
    commit_experiment_result(store, session_id, repo, &worktree.path, &revision, &summary)
}

fn validate_program(program: &str) -> Result<()> {
    if program.starts_with('-')
        || matches!(
            program,
            "sh" | "bash"
                | "bwrap"
                | "python"
                | "python3"
                | "node"
                | "perl"
                | "ruby"
                | "env"
                | "busybox"
                | "curl"
                | "wget"
                | "nc"
                | "ncat"
                | "socat"
                | "ssh"
                | "scp"
                | "sftp"
                | "rsync"
        )
    {
        return Err(BeastError::Invalid(format!("experiment program '{program}' is refused")));
    }
    if program.is_empty()
        || program.contains('/')
        || program.contains('\\')
        || program.chars().any(char::is_whitespace)
    {
        return Err(BeastError::Invalid(
            "experiment program must be a single file name without '/' or whitespace".into(),
        ));
    }
    Ok(())
}

fn run_program(program: &str, args: &[&str], worktree: &Path) -> Result<i32> {
    let status = Command::new(program)
        .args(args)
        .current_dir(worktree)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| {
            BeastError::Other(format!("experiment program '{program}' failed to start: {error}"))
        })?;
    status.code().ok_or_else(|| {
        BeastError::Other(format!("experiment program '{program}' exited without a status"))
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use beast_kernel::now_rfc3339;
    use beast_store::{db_path, SessionRow, Store};
    use beast_tools::create_experiment_worktree;

    use super::{commit_experiment_result, run_checked_experiment};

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

    fn open_session(workspace: &Path) -> (Store, String) {
        let store = Store::open(&db_path(workspace)).unwrap();
        let now = now_rfc3339();
        store
            .create_session(&SessionRow {
                id: "experiment".into(),
                created_at: now.clone(),
                updated_at: now,
                provider: "mock".into(),
                model: "mock-fast".into(),
                status: "running".into(),
                workspace: workspace.display().to_string(),
                parent_id: None,
            })
            .unwrap();
        let session = store.session("experiment").unwrap();
        (store, session.id)
    }

    fn write_spawn_marker(directory: &Path, name: &str, marker: &Path) {
        let program = directory.join(name);
        let body =
            format!("#!/bin/sh\nprintf '%s\\n' '{name}' >> '{path}'\n", path = marker.display());
        fs::write(&program, body).unwrap();
        let mut permissions = fs::metadata(&program).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&program, permissions).unwrap();
    }

    fn event_text(store: &Store, session_id: &str) -> String {
        store
            .events(session_id)
            .unwrap()
            .iter()
            .map(|event| format!("{} {}", event.kind, event.payload))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn matching_revision_stores_the_summary() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let revision = worktree.revision.clone();
        let (store, session_id) = open_session(parent.path());
        let summary = "land the experiment";

        commit_experiment_result(&store, &session_id, &repo, &worktree.path, &revision, summary)
            .unwrap();

        let text = event_text(&store, &session_id);
        assert!(text.contains("experiment_result"), "{text}");
        assert!(text.contains(summary), "{text}");
        assert!(text.contains(&revision), "{text}");
    }

    #[test]
    fn moved_base_does_not_store_the_summary() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let worktree = create_experiment_worktree(&repo, "exp").unwrap();
        let old = worktree.revision.clone();
        let (store, session_id) = open_session(parent.path());
        let summary = "must-not-store-this-summary";

        fs::write(repo.join("README"), "two\n").unwrap();
        commit_all(&repo, "second");

        let error =
            commit_experiment_result(&store, &session_id, &repo, &worktree.path, &old, summary)
                .unwrap_err();
        assert!(error.to_string().contains("base revision moved"), "{error}");
        let text = event_text(&store, &session_id);
        assert!(!text.contains("experiment_result"), "{text}");
        assert!(!text.contains(summary), "{text}");
    }

    #[test]
    fn run_checked_experiment_records_true_when_revision_matches() {
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let (store, session_id) = open_session(parent.path());

        run_checked_experiment(&store, &session_id, &repo, "exp", "true", &[]).unwrap();

        let text = event_text(&store, &session_id);
        assert!(text.contains("experiment_result"), "{text}");
        assert!(text.contains("true"), "{text}");
        assert!(text.contains("exited 0"), "{text}");
    }

    #[test]
    fn program_must_be_one_file_name_and_shells_are_refused() {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("not-a-repo");
        fs::create_dir(&repo).unwrap();
        let (store, session_id) = open_session(parent.path());
        let cases = [
            ("sh", "refused"),
            ("bash", "refused"),
            ("bwrap", "refused"),
            ("python", "refused"),
            ("python3", "refused"),
            ("node", "refused"),
            ("perl", "refused"),
            ("ruby", "refused"),
            ("env", "refused"),
            ("busybox", "refused"),
            ("curl", "refused"),
            ("wget", "refused"),
            ("nc", "refused"),
            ("ncat", "refused"),
            ("socat", "refused"),
            ("ssh", "refused"),
            ("scp", "refused"),
            ("sftp", "refused"),
            ("rsync", "refused"),
            ("-", "refused"),
            ("-rf", "refused"),
            ("--", "refused"),
            ("-/bin/sh", "refused"),
            ("/bin/true", "single file name"),
            ("my program", "single file name"),
            ("a/b", "single file name"),
            ("", "single file name"),
        ];
        for (program, needle) in cases {
            let error = run_checked_experiment(&store, &session_id, &repo, "exp", program, &[])
                .unwrap_err();
            assert!(error.to_string().contains(needle), "{program}: {error}");
            assert!(!repo.join(".beast").exists(), "{program}: {error}");
        }
        let text = event_text(&store, &session_id);
        assert!(!text.contains("experiment_result"), "{text}");
    }

    #[test]
    fn worktree_names_reject_dotdot_and_slashes() {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let (store, session_id) = open_session(parent.path());
        for name in ["../escape", "foo/bar", "foo\\bar", "a..b", ".."] {
            let error =
                run_checked_experiment(&store, &session_id, &repo, name, "true", &[]).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("..") || message.contains("slash"), "{name}: {message}");
            assert!(!parent.path().join("escape").exists(), "{name}: {message}");
            assert!(!repo.join(".beast").exists(), "{name}: {message}");
        }
        let text = event_text(&store, &session_id);
        assert!(!text.contains("experiment_result"), "{text}");
        assert!(!text.contains("true"), "{text}");
    }

    #[test]
    fn interpreters_are_refused_before_any_child() {
        if std::env::var_os("BEAST_EXPERIMENT_CHILD").is_some() {
            assert_interpreters_do_not_spawn();
            return;
        }
        if skip_without_git() {
            return;
        }
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("repo");
        init_repo(&repo);
        let bin = parent.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let marker = parent.path().join("spawned");
        for name in [
            "python",
            "python3",
            "node",
            "perl",
            "ruby",
            "env",
            "busybox",
            "curl",
            "wget",
            "nc",
            "ncat",
            "socat",
            "ssh",
            "scp",
            "sftp",
            "rsync",
            "-rf",
            "beast-allowed-probe",
        ] {
            write_spawn_marker(&bin, name, &marker);
        }
        let mut path = OsString::from(bin.as_os_str());
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("experiment::tests::interpreters_are_refused_before_any_child")
            .env("BEAST_EXPERIMENT_CHILD", "1")
            .env("BEAST_WORKSPACE", parent.path())
            .env("PATH", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "beast-allowed-probe\n");
    }

    fn assert_interpreters_do_not_spawn() {
        let workspace = Path::new(&std::env::var("BEAST_WORKSPACE").unwrap()).to_path_buf();
        let repo = workspace.join("repo");
        let marker = workspace.join("spawned");
        let (store, session_id) = open_session(&workspace);
        for program in [
            "python", "python3", "node", "perl", "ruby", "env", "busybox", "curl", "wget", "nc",
            "ncat", "socat", "ssh", "scp", "sftp", "rsync", "-rf",
        ] {
            let error = run_checked_experiment(&store, &session_id, &repo, "exp", program, &[])
                .unwrap_err();
            let message = error.to_string();
            assert!(message.contains("refused"), "{program}: {message}");
            assert!(!repo.join(".beast").exists(), "{program}: {message}");
            assert!(!marker.exists(), "{program} spawned a child");
        }
        let text = event_text(&store, &session_id);
        assert!(!text.contains("experiment_result"), "{text}");
        run_checked_experiment(&store, &session_id, &repo, "exp", "beast-allowed-probe", &[])
            .unwrap();
    }
}
