//! Read-only `git` for the Changes panel and the branch name.
//!
//! Each method runs one `git` command in the workspace with the environment
//! of the app, and none of them writes: `status`, `diff`, `symbolic-ref` and
//! `rev-parse` only. `GIT_OPTIONAL_LOCKS=0` keeps `status` from refreshing the
//! index. The text is parsed by the pure functions in [`crate::model`].
//!
//! A [`Git`] is one piece of work: a deadline shared by its commands and a flag
//! that the window raises when the answer is no longer wanted. `git` runs in its
//! own process group, and a command that passes the deadline or sees the flag is
//! killed with everything it started, so a huge repository or a stale question
//! cannot leave a `git` running.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;

/// How long the commands of one piece of work may take together.
pub const TIMEOUT: Duration = Duration::from_secs(20);

/// How often a running command is checked against its deadline and the flag.
const POLL: Duration = Duration::from_millis(5);

/// Why a command gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The deadline passed; `git` was killed.
    TimedOut(Duration),
    /// The flag was raised; `git` was killed.
    Cancelled,
    /// `git` did not start, or said no (for example, not a repository).
    Other(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimedOut(limit) => {
                write!(f, "git did not answer in {}s and was stopped", limit.as_secs_f32())
            }
            Self::Cancelled => f.write_str("git was stopped because it was no longer needed"),
            Self::Other(text) => f.write_str(text),
        }
    }
}

/// One piece of `git` work: its deadline and its cancel flag.
#[derive(Clone)]
pub struct Git {
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    deadline: Instant,
    /// The `PATH` the commands search for `git`, so a test can put a stand-in first.
    #[cfg(test)]
    search_path: Option<String>,
}

/// The two pipes of a running command, each read to its end on a thread.
struct Pipes {
    out: Receiver<Vec<u8>>,
    err: Receiver<Vec<u8>>,
}

fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Receiver<Vec<u8>> {
    let (tx, rx) = channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        let _ = tx.send(bytes);
    });
    rx
}

impl Pipes {
    fn of(child: &mut Child) -> Self {
        Self { out: drain(child.stdout.take()), err: drain(child.stderr.take()) }
    }

    /// What was read. A grandchild that kept a pipe open does not hold this for
    /// more than half a second.
    fn text(&self) -> (String, String) {
        let wait = |rx: &Receiver<Vec<u8>>| {
            let bytes = rx.recv_timeout(Duration::from_millis(500)).unwrap_or_default();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        (wait(&self.out), wait(&self.err))
    }
}

/// Kill the command and everything it started, then collect it.
fn stop(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

impl Git {
    /// Work that may take `timeout` in all and is abandoned when `cancel` is raised.
    #[must_use]
    pub fn new(cancel: Arc<AtomicBool>, timeout: Duration) -> Self {
        Self {
            cancel,
            timeout,
            deadline: Instant::now() + timeout,
            #[cfg(test)]
            search_path: None,
        }
    }

    /// Look for `git` in `dir` first, then in the usual places.
    #[cfg(test)]
    #[must_use]
    pub fn first_on_path(mut self, dir: &Path) -> Self {
        self.search_path = Some(format!("{}:/usr/bin:/bin", dir.display()));
        self
    }

    fn run(&self, workspace: &Path, args: &[&str]) -> Result<(String, bool), Failure> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(Failure::Cancelled);
        }
        // The commands of one piece of work share a deadline: none starts after it.
        if Instant::now() >= self.deadline {
            return Err(Failure::TimedOut(self.timeout));
        }
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(workspace)
            .args(["-c", "core.quotepath=off", "-c", "color.ui=never"])
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        #[cfg(test)]
        if let Some(path) = &self.search_path {
            command.env("PATH", path);
        }
        let mut child = command
            .spawn()
            .map_err(|error| Failure::Other(format!("git did not start: {error}")))?;
        let pipes = Pipes::of(&mut child);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    stop(&mut child);
                    return Err(Failure::Other(format!("git did not finish: {error}")));
                }
            }
            if self.cancel.load(Ordering::SeqCst) {
                stop(&mut child);
                return Err(Failure::Cancelled);
            }
            if Instant::now() >= self.deadline {
                stop(&mut child);
                return Err(Failure::TimedOut(self.timeout));
            }
            thread::sleep(POLL);
        };
        let (text, errors) = pipes.text();
        if status.success() || status.code() == Some(1) && !text.is_empty() {
            Ok((text, status.success()))
        } else {
            Err(Failure::Other(errors.trim().to_string()))
        }
    }

    /// `git status --porcelain -z --untracked-files=all`, or why it failed (for
    /// example, the folder is not a git repository).
    ///
    /// # Errors
    /// When `git` is missing, was stopped, or the workspace is not inside a repository.
    pub fn status(&self, workspace: &Path) -> Result<String, Failure> {
        self.run(workspace, &["status", "--porcelain", "-z", "--untracked-files=all"])
            .map(|(text, _)| text)
    }

    /// The path of `workspace` inside its repository, like `crates/gui/`, or an
    /// empty string at the root. `git status` prints paths from the root.
    #[must_use]
    pub fn prefix(&self, workspace: &Path) -> String {
        self.run(workspace, &["rev-parse", "--show-prefix"])
            .map(|(text, _)| text.trim().to_string())
            .unwrap_or_default()
    }

    /// The current branch, or `detached at <hash>`, or `None` outside a repository.
    #[must_use]
    pub fn branch(&self, workspace: &Path) -> Option<String> {
        if let Ok((text, _)) = self.run(workspace, &["symbolic-ref", "--short", "-q", "HEAD"]) {
            let name = text.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        let (hash, _) = self.run(workspace, &["rev-parse", "--short", "HEAD"]).ok()?;
        Some(format!("detached at {}", hash.trim()))
    }

    /// The unified diff of `path` against the last commit. A file git does not
    /// track yet is shown as all new. An empty answer means no difference.
    ///
    /// # Errors
    /// When `git` cannot produce a diff, or was stopped.
    pub fn diff(&self, workspace: &Path, path: &str, untracked: bool) -> Result<String, Failure> {
        if untracked {
            return self
                .run(workspace, &["diff", "--no-color", "--no-index", "--", "/dev/null", path])
                .map(|(text, _)| text);
        }
        match self.run(workspace, &["diff", "--no-color", "--no-ext-diff", "HEAD", "--", path]) {
            Ok((text, _)) => Ok(text),
            // A repository with no commit yet has no HEAD: compare with the index.
            Err(Failure::Other(_)) => self
                .run(workspace, &["diff", "--no-color", "--no-ext-diff", "--", path])
                .map(|(text, _)| text),
            Err(stopped) => Err(stopped),
        }
    }
}
