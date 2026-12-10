//! Confine a command with Landlock, then become it.
//!
//! Usage: `beast-landlock-exec [--check] [--write DIR]... -- PROGRAM [ARG]...`
//!
//! The process may read and execute anywhere and write only beneath each
//! `--write` directory (and `/dev/null`-style device files). It then replaces
//! itself with `PROGRAM`, which inherits the restriction and cannot lift it.
//! Exit 2 when the kernel does not enforce a Landlock ruleset: nothing ran.
//! `beast-tools` starts this under `unshare --net` for a shell command when
//! bubblewrap cannot start. No `unsafe` is involved: the `landlock` crate makes
//! the syscalls and `std`'s safe `CommandExt::exec` does the hand-over.

use std::process::ExitCode;

fn main() -> ExitCode {
    beast_tools::landlock_exec_main(std::env::args_os().skip(1).collect())
}
