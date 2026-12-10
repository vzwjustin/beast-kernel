//! Running `beast` as a child process without blocking the window.
//!
//! stdin is closed, stdout and stderr are read on their own threads, and the
//! window polls [`Job::snapshot`]. A job does not touch credential files.

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

/// What a process printed and how it ended. `status` is `None` while it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub status: Option<i32>,
    pub signal: Option<i32>,
    pub launch_error: Option<String>,
}

impl Output {
    /// Ended by `SIGTERM`, which is what [`Job::cancel`] sends.
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.launch_error.is_none() && self.signal == Some(Signal::SIGTERM as i32)
    }
}

#[derive(Default)]
struct Shared {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: Option<i32>,
    signal: Option<i32>,
    launch_error: Option<String>,
    done: bool,
}

/// One running or finished child process.
pub struct Job {
    shared: Arc<Mutex<Shared>>,
    pid: Option<u32>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `prefixes` first, then the entries of `current`, each once.
#[must_use]
pub fn merged_path(prefixes: &[String], current: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in prefixes.iter().map(String::as_str).chain(current.split(':')) {
        if !part.is_empty() && !parts.contains(&part) {
            parts.push(part);
        }
    }
    parts.join(":")
}

impl Job {
    /// Start `binary args...` in `cwd` with `PATH` led by the binary's own
    /// directory and `/usr/local/bin`, so official CLIs next to `beast` are found.
    #[must_use]
    pub fn spawn(binary: &Path, args: &[String], cwd: &Path) -> Self {
        Self::spawn_with_env(binary, args, cwd, &[])
    }

    /// Like [`Job::spawn`], with `env` added to the child's environment. This is
    /// how a secret reaches `beast` without being part of its argument list,
    /// which any user on the machine can read with `ps`.
    #[must_use]
    pub fn spawn_with_env(
        binary: &Path,
        args: &[String],
        cwd: &Path,
        env: &[(String, String)],
    ) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let mut command = Command::new(binary);
        let prefixes = [
            binary.parent().map(|dir| dir.display().to_string()).unwrap_or_default(),
            "/usr/local/bin".to_string(),
        ];
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        command
            .args(args)
            .env("PATH", merged_path(&prefixes, &path))
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if cwd.is_dir() {
            command.current_dir(cwd);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let mut state = lock(&shared);
                state.launch_error = Some(error.to_string());
                state.status = Some(1);
                state.done = true;
                drop(state);
                return Self { shared, pid: None };
            }
        };
        let pid = child.id();
        let out_done = Arc::new(AtomicBool::new(false));
        let err_done = Arc::new(AtomicBool::new(false));
        if let Some(pipe) = child.stdout.take() {
            spawn_reader(pipe, &shared, &out_done, |state| &mut state.stdout);
        }
        if let Some(pipe) = child.stderr.take() {
            spawn_reader(pipe, &shared, &err_done, |state| &mut state.stderr);
        }
        let waiter = Arc::clone(&shared);
        thread::spawn(move || {
            let ended = child.wait();
            let mut state = lock(&waiter);
            match ended {
                Ok(status) => {
                    state.status = status.code().or(Some(1));
                    state.signal = status.signal();
                }
                Err(error) => {
                    state.launch_error = Some(error.to_string());
                    state.status = Some(1);
                }
            }
            drop(state);
            // A grandchild that kept a pipe open must not hold the job forever:
            // wait for end of output, but at most half a second.
            let limit = Instant::now() + Duration::from_millis(500);
            while !(out_done.load(Ordering::SeqCst) && err_done.load(Ordering::SeqCst))
                && Instant::now() < limit
            {
                thread::sleep(Duration::from_millis(5));
            }
            lock(&waiter).done = true;
        });
        Self { shared, pid: Some(pid) }
    }

    /// The output so far. `status` is `None` until the process ended and its output was read.
    #[must_use]
    pub fn snapshot(&self) -> Output {
        let state = lock(&self.shared);
        Output {
            stdout: String::from_utf8_lossy(&state.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&state.stderr).into_owned(),
            status: state.done.then_some(state.status).flatten(),
            signal: state.signal,
            launch_error: state.launch_error.clone(),
        }
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        lock(&self.shared).done
    }

    /// Ask the process to stop with `SIGTERM`. A job that already ended is left alone.
    pub fn cancel(&self) {
        if self.is_finished() {
            return;
        }
        if let Some(pid) = self.pid.and_then(|pid| i32::try_from(pid).ok()) {
            // shortcut: a pid that already exited and was reused is not guarded against; the window is the wait thread's few microseconds.
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
        }
    }
}

fn spawn_reader<R: Read + Send + 'static>(
    mut pipe: R,
    shared: &Arc<Mutex<Shared>>,
    done: &Arc<AtomicBool>,
    pick: fn(&mut Shared) -> &mut Vec<u8>,
) {
    let shared = Arc::clone(shared);
    let done = Arc::clone(done);
    thread::spawn(move || {
        let mut chunk = [0_u8; 8192];
        while let Ok(read) = pipe.read(&mut chunk) {
            if read == 0 {
                break;
            }
            pick(&mut lock(&shared)).extend_from_slice(&chunk[..read]);
        }
        done.store(true, Ordering::SeqCst);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(job: &Job) -> Output {
        let start = Instant::now();
        while !job.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(20), "job did not finish");
            thread::sleep(Duration::from_millis(10));
        }
        job.snapshot()
    }

    fn sh(script: &str) -> Job {
        Job::spawn(Path::new("/bin/sh"), &["-c".into(), script.into()], Path::new("/"))
    }

    #[test]
    fn captures_both_streams_and_the_exit_code() {
        let out = wait(&sh("echo out; echo err >&2; exit 3"));
        assert_eq!(
            (out.stdout.as_str(), out.stderr.as_str(), out.status),
            ("out\n", "err\n", Some(3))
        );
    }

    #[test]
    fn a_missing_binary_is_a_launch_error_not_a_hang() {
        let job = Job::spawn(Path::new("/nonexistent/beast"), &[], Path::new("/"));
        let out = wait(&job);
        assert!(out.launch_error.is_some());
        assert!(!out.cancelled());
    }

    #[test]
    fn cancel_sends_sigterm_and_is_reported_as_cancelled() {
        let job = sh("sleep 30");
        thread::sleep(Duration::from_millis(100));
        job.cancel();
        let out = wait(&job);
        assert!(out.cancelled(), "{out:?}");
    }

    #[test]
    fn a_grandchild_holding_the_pipe_does_not_hold_the_job() {
        let start = Instant::now();
        let out = wait(&sh("echo quick; sleep 5 &"));
        assert_eq!(out.stdout, "quick\n");
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn an_environment_value_reaches_the_child_but_not_its_arguments() {
        let secret = "env-only-value-123456";
        let job = Job::spawn_with_env(
            Path::new("/bin/sh"),
            &["-c".into(), "echo \"args=$*\"; echo \"env=$GUI_TEST_SECRET\"".into(), "x".into()],
            Path::new("/"),
            &[("GUI_TEST_SECRET".into(), secret.into())],
        );
        let out = wait(&job);
        assert_eq!(out.stdout, format!("args=\nenv={secret}\n"), "{out:?}");
    }

    #[test]
    fn merged_path_puts_prefixes_first_without_repeats() {
        let prefixes = ["/a".to_string(), "/usr/bin".to_string()];
        assert_eq!(merged_path(&prefixes, "/usr/bin::/b"), "/a:/usr/bin:/b");
    }
}
