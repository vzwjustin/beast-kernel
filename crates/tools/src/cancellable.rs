//! A shell command that can be cancelled from another thread.
//!
//! `beast compete --stop-at-first-verified` ends the test commands of the
//! candidates still running once one candidate verifies. The command runs in
//! its own process group and a cancel signals the whole group, the way a
//! timed-out tool command is ended, so a test runner's children go with it.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{kill_tree, read_limited, Captured};

/// The most output kept from one command: enough for a large test log.
const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;

/// How a cancellable command ended.
#[derive(Clone, Debug)]
pub struct CancellableRun {
    /// The exit code, `None` when a signal ended the command.
    pub exit_code: Option<i32>,
    /// Standard output, then standard error.
    pub output: String,
    /// The command was killed because `cancel` was set while it ran. A command
    /// that had already exited when the flag was set is not cancelled.
    pub cancelled: bool,
    /// The command was killed because it was still running at the time limit.
    pub timed_out: bool,
    /// Wall time from the start of the command to its end or its kill.
    pub elapsed: Duration,
}

/// Run `command` with `sh -c` in `cwd`, in its own process group, and kill the
/// group if `cancel` becomes true before it exits, or if it is still running
/// after `timeout` (`None` sets no limit). When `cancel` is already set nothing
/// is started.
///
/// # Errors
/// The command could not be started or waited for.
pub fn run_shell_cancellable(
    command: &str,
    cwd: &Path,
    cancel: &AtomicBool,
    timeout: Option<Duration>,
) -> Result<CancellableRun, String> {
    let started = Instant::now();
    if cancel.load(Ordering::SeqCst) {
        return Ok(CancellableRun {
            exit_code: None,
            output: String::new(),
            cancelled: true,
            timed_out: false,
            elapsed: started.elapsed(),
        });
    }
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(command)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|error| format!("spawn failed: {error}"))?;
    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (out_sender, out_receiver) = std::sync::mpsc::channel();
    let (err_sender, err_receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = out_sender.send(read_limited(stdout, OUTPUT_LIMIT));
    });
    std::thread::spawn(move || {
        let _ = err_sender.send(read_limited(stderr, OUTPUT_LIMIT));
    });
    // A job that moved to its own session is outside the group that is
    // signalled and can hold the pipes open, so the readers get a moment and
    // are then left behind.
    let collect = |receiver: std::sync::mpsc::Receiver<Captured>| {
        receiver.recv_timeout(Duration::from_millis(500)).unwrap_or_default().text_with_notice()
    };
    let (status, cancelled, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (Some(status), false, false),
            Ok(None) if cancel.load(Ordering::SeqCst) => {
                kill_tree(pid);
                let _ = child.wait();
                break (None, true, false);
            }
            Ok(None) if timeout.is_some_and(|limit| started.elapsed() > limit) => {
                kill_tree(pid);
                let _ = child.wait();
                break (None, false, true);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                kill_tree(pid);
                return Err(error.to_string());
            }
        }
    };
    let elapsed = started.elapsed();
    // Whatever the command left running in its group ends with it.
    kill_tree(pid);
    let stdout = collect(out_receiver);
    let stderr = collect(err_receiver);
    Ok(CancellableRun {
        exit_code: status.and_then(|status| status.code()),
        output: format!("{stdout}\n{stderr}"),
        cancelled,
        timed_out,
        elapsed,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn a_command_that_finishes_is_not_cancelled_and_reports_its_exit_and_output() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let run =
            run_shell_cancellable("echo out; echo err >&2; exit 3", dir.path(), &cancel, None)
                .unwrap();
        assert!(!run.cancelled);
        assert_eq!(run.exit_code, Some(3));
        assert!(run.output.contains("out") && run.output.contains("err"), "{run:?}");
    }

    #[test]
    fn setting_the_flag_kills_the_whole_process_group_quickly() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild-survived");
        // The inner sh is a grandchild of the shell that is signalled.
        let command = format!("(sleep 3; touch '{}') & sleep 30", marker.display());
        let cancel = Arc::new(AtomicBool::new(false));
        let setter = {
            let cancel = Arc::clone(&cancel);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                cancel.store(true, Ordering::SeqCst);
            })
        };
        let run = run_shell_cancellable(&command, dir.path(), &cancel, None).unwrap();
        setter.join().unwrap();
        assert!(run.cancelled, "{run:?}");
        assert!(run.elapsed < Duration::from_secs(5), "{run:?}");
        std::thread::sleep(Duration::from_millis(3500));
        assert!(!marker.exists(), "a grandchild outlived the cancel");
    }

    #[test]
    fn a_flag_already_set_starts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(true);
        let run = run_shell_cancellable("touch started", dir.path(), &cancel, None).unwrap();
        assert!(run.cancelled);
        assert!(!dir.path().join("started").exists());
    }

    #[test]
    fn a_command_still_running_at_the_limit_is_killed_with_its_group_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild-survived");
        let command = format!("(sleep 3; touch '{}') & sleep 30", marker.display());
        let cancel = AtomicBool::new(false);
        let run =
            run_shell_cancellable(&command, dir.path(), &cancel, Some(Duration::from_millis(300)))
                .unwrap();
        assert!(run.timed_out && !run.cancelled, "{run:?}");
        assert!(run.elapsed < Duration::from_secs(5), "{run:?}");
        std::thread::sleep(Duration::from_millis(3500));
        assert!(!marker.exists(), "a grandchild outlived the time limit");
        // A command that ends in time is not timed out.
        let run =
            run_shell_cancellable("exit 0", dir.path(), &cancel, Some(Duration::from_secs(30)))
                .unwrap();
        assert!(!run.timed_out && run.exit_code == Some(0), "{run:?}");
    }
}
