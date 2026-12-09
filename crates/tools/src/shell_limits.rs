//! Opt-in OS limits on one shell command: CPU time, address space, and the
//! largest file it may write.
//!
//! There is no `setrlimit` call here (no `unsafe`). The limits are applied by
//! the shell's own `ulimit` builtin, in a prefix that runs before the model's
//! command. The command text is never spliced into the prefix: it is the
//! single-quoted argument of a final `exec sh -c`, so quotes and `;` in it
//! cannot end the prefix early or skip it. `ulimit` sets the hard limit too,
//! so the command cannot raise a limit back up.
//!
//! A limit is per process, not per command tree: a command that starts many
//! processes can use many times the limit in total. The wall-clock timeout
//! still applies to all of them.

use std::process::ExitStatus;

/// Per-command limits for the `shell` tool. Zero means no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShellLimits {
    /// CPU seconds one process may use (`RLIMIT_CPU`).
    pub cpu_seconds: u64,
    /// Address space in MiB one process may map (`RLIMIT_AS`).
    pub memory_mb: u64,
    /// The largest file in MiB one process may write (`RLIMIT_FSIZE`).
    pub file_mb: u64,
}

/// Phrases an allocator, the C library, or a language runtime prints when an
/// allocation fails. Exact text, case as printed.
pub(crate) const OUT_OF_MEMORY: &[&str] = &[
    "Cannot allocate memory",
    "out of memory",
    "Out of memory",
    "memory allocation of",
    "std::bad_alloc",
    "MemoryError",
    "JavaScript heap out of memory",
    "can't allocate region",
    "unable to allocate",
];

/// Exit status when `ulimit` could not set a limit; the command did not run.
/// The message on stderr says so, but a command may exit 125 itself, so the
/// status alone is not explained.
const NOT_APPLIED: i32 = 125;
/// 128 plus the number of `SIGXCPU` and `SIGXFSZ` on Linux and macOS.
const SIGXCPU_EXIT: i32 = 128 + 24;
const SIGXFSZ_EXIT: i32 = 128 + 25;

impl ShellLimits {
    #[must_use]
    pub fn any(&self) -> bool {
        self.cpu_seconds > 0 || self.memory_mb > 0 || self.file_mb > 0
    }

    /// The text to give `sh -c` in place of `command`. With no limit set it is
    /// `command` unchanged.
    #[must_use]
    pub fn wrap(&self, command: &str) -> String {
        if !self.any() {
            return command.to_string();
        }
        let mut script = String::new();
        // The soft limit is one second under the hard one so the process gets
        // SIGXCPU, which says what happened. With equal limits Linux sends
        // SIGKILL, which looks like any other kill. Only the soft limit has to
        // be set: a hard limit already at `cpu_seconds` cannot be raised, and
        // then the command still runs under the limit, with a plain kill.
        if self.cpu_seconds > 0 {
            let hard = self.cpu_seconds.saturating_add(1);
            script.push_str(&apply(&format!("ulimit -S -t {}", self.cpu_seconds), "CPU time"));
            script.push_str(&format!("ulimit -H -t {hard} 2>/dev/null; "));
        }
        if self.memory_mb > 0 {
            // `ulimit -v` counts KiB.
            let kib = self.memory_mb.saturating_mul(1024);
            script.push_str(&apply(&format!("ulimit -v {kib}"), "memory"));
        }
        if self.file_mb > 0 {
            // POSIX `ulimit -f` counts 512-byte blocks.
            let blocks = self.file_mb.saturating_mul(2048);
            script.push_str(&apply(&format!("ulimit -f {blocks}"), "file size"));
        }
        script.push_str("exec sh -c '");
        script.push_str(&command.replace('\'', "'\\''"));
        script.push('\'');
        script
    }

    /// What the limits can say about a finished command: a note naming the
    /// limit when the exit status is the one a limit's signal produces. The
    /// status is all that is known here: a command, or a shell that ran it,
    /// can exit 152 or 153 for its own reasons, so the note says "most likely"
    /// and says so. A failed allocation under the memory limit has no signal
    /// and no status of its own: the note is given only when a memory limit is
    /// set, the command failed, and its output holds a phrase an allocator or
    /// runtime prints when memory runs out, and it says only that the output
    /// reads that way. A command that fails for another reason and prints such
    /// a phrase gets the note too.
    #[must_use]
    pub fn explain(&self, exit: i32, output: &str) -> Option<String> {
        if exit != 0 && self.memory_mb > 0 && exit != SIGXCPU_EXIT && exit != SIGXFSZ_EXIT {
            if let Some(phrase) = OUT_OF_MEMORY.iter().find(|phrase| output.contains(**phrase)) {
                return Some(format!(
                    "the output says {phrase:?}, and shell_memory_mb = {} limits the address space of each process. The command may have run into that limit (it may also have used the real memory of the machine, or failed for another reason)",
                    self.memory_mb
                ));
            }
        }
        match exit {
            SIGXCPU_EXIT if self.cpu_seconds > 0 => Some(format!(
                "exit {SIGXCPU_EXIT} is what SIGXCPU gives, which the CPU time limit (shell_cpu_seconds = {}) sends to a process that has used that many seconds of CPU time. The command was most likely stopped by it; a command that exits {SIGXCPU_EXIT} by itself looks the same",
                self.cpu_seconds
            )),
            SIGXFSZ_EXIT if self.file_mb > 0 => Some(format!(
                "exit {SIGXFSZ_EXIT} is what SIGXFSZ gives, which the file size limit (shell_file_mb = {}) sends to a process that writes a larger file. The command was most likely stopped by it, and the file was cut at the limit; a command that exits {SIGXFSZ_EXIT} by itself looks the same",
                self.file_mb
            )),
            _ => None,
        }
    }
}

/// `steps || { say so; exit 125; }`, so a limit that cannot be set (for
/// example one above an inherited hard limit) stops the command from running
/// without it.
fn apply(steps: &str, what: &str) -> String {
    format!(
        "{steps} || {{ echo 'beast: the {what} limit could not be applied; the command was not run' >&2; exit {NOT_APPLIED}; }}; "
    )
}

/// The exit code of a finished process. A process ended by a signal has no
/// code; it is reported as a shell reports it, 128 plus the signal number.
#[must_use]
pub(crate) fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::ShellLimits;

    #[test]
    fn no_limit_leaves_the_command_alone() {
        let command = "echo 'hi'; ulimit -t unlimited";
        assert_eq!(ShellLimits::default().wrap(command), command);
        assert!(ShellLimits::default().explain(152, "").is_none());
        assert!(ShellLimits::default().explain(1, "Cannot allocate memory").is_none());
    }

    #[test]
    fn the_wrapper_sets_each_limit_before_the_quoted_command() {
        let limits = ShellLimits { cpu_seconds: 3, memory_mb: 256, file_mb: 2 };
        let wrapped = limits.wrap("echo 'a'; echo \"b\"");
        assert!(wrapped.starts_with("ulimit -S -t 3 || {"), "{wrapped}");
        assert!(wrapped.contains("ulimit -H -t 4 2>/dev/null; "), "{wrapped}");
        assert!(wrapped.contains("ulimit -v 262144 || {"), "{wrapped}");
        assert!(wrapped.contains("ulimit -f 4096 || {"), "{wrapped}");
        assert!(wrapped.ends_with("exec sh -c 'echo '\\''a'\\''; echo \"b\"'"), "{wrapped}");
        // Every limit comes before the command.
        let command_at = wrapped.find("exec sh -c").unwrap();
        assert!(wrapped.rfind("ulimit").unwrap() < command_at);
    }

    #[cfg(unix)]
    #[test]
    fn a_limit_that_cannot_be_set_stops_the_command_from_running() {
        // The outer shell has already lowered the hard CPU limit to 1 s, so
        // the wrapper cannot raise it to 10 s.
        let wrapped = ShellLimits { cpu_seconds: 10, ..ShellLimits::default() }.wrap("echo ran");
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("ulimit -t 1; {wrapped}")])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125));
        assert!(String::from_utf8_lossy(&output.stdout).is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("CPU time limit could not be applied"), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_limit_already_at_the_cpu_limit_does_not_refuse_the_command() {
        // The outer shell sets soft and hard to 2 s. The wrapper cannot raise
        // the hard limit to 3 s, but the 2 s limit holds, so the command runs.
        let wrapped = ShellLimits { cpu_seconds: 2, ..ShellLimits::default() }.wrap("echo ran");
        let output = std::process::Command::new("sh")
            .args(["-c", &format!("ulimit -t 2; {wrapped}")])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ran");
    }

    #[test]
    fn only_the_signals_a_limit_sends_are_explained() {
        let cpu = ShellLimits { cpu_seconds: 2, ..ShellLimits::default() };
        let note = cpu.explain(152, "").unwrap();
        assert!(note.contains("shell_cpu_seconds = 2"));
        // The status cannot prove a signal, so the note must not claim one.
        assert!(note.contains("most likely") && note.contains("exits 152 by itself"), "{note}");
        assert!(cpu.explain(153, "").is_none());
        assert!(cpu.explain(137, "").is_none());
        let file = ShellLimits { file_mb: 1, ..ShellLimits::default() };
        assert!(file.explain(153, "").unwrap().contains("shell_file_mb = 1"));
        assert!(file.explain(152, "").is_none());
        // No claim about memory from the status alone: a failed allocation is an ordinary error.
        let memory = ShellLimits { memory_mb: 64, ..ShellLimits::default() };
        assert!(memory.explain(1, "").is_none() && memory.explain(137, "").is_none());
    }

    #[test]
    fn an_out_of_memory_phrase_under_a_memory_limit_is_noted_with_its_doubt() {
        let memory = ShellLimits { memory_mb: 64, ..ShellLimits::default() };
        let note = memory.explain(1, "python: MemoryError").unwrap();
        assert!(note.contains("MemoryError") && note.contains("shell_memory_mb = 64"), "{note}");
        assert!(note.contains("may have"), "{note}");
        // A success, a failure with no such phrase, and no memory limit give nothing.
        assert!(memory.explain(0, "MemoryError was handled").is_none());
        assert!(memory.explain(1, "no such file").is_none());
        let none = ShellLimits { cpu_seconds: 2, ..ShellLimits::default() };
        assert!(none.explain(1, "Cannot allocate memory").is_none());
        // A limit's own signal keeps its own note.
        let both = ShellLimits { cpu_seconds: 2, memory_mb: 64, ..ShellLimits::default() };
        assert!(both.explain(152, "out of memory").unwrap().contains("SIGXCPU"));
    }
}
