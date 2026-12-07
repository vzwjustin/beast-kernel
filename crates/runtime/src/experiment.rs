//! Commit an experiment only while the primary checkout is unchanged.
//!
//! `beast_tools::accept_experiment` re-reads that checkout. The session log is
//! updated only after the check returns the summary.

use std::path::Path;

use beast_kernel::{BeastError, Result};
use beast_store::Store;
use beast_tools::accept_experiment;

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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use beast_kernel::now_rfc3339;
    use beast_store::{db_path, SessionRow, Store};
    use beast_tools::create_experiment_worktree;

    use super::commit_experiment_result;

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
        assert!(!text.contains(summary), "{text}");
    }
}
