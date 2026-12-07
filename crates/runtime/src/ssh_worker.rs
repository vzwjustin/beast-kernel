//! One SSH command with a base-revision lease.
//!
//! This plans and runs a single remote command. It is not a worker fleet and
//! it is not Kubernetes. A plan is produced only when the host is safe to pass
//! as one argument and `revision_matches` is still true. `run_ssh_worker`
//! starts `program` with [`std::process::Command`] and never invokes `sh -c`.

use std::path::Path;
use std::process::{Command, Stdio};

/// One remote command that was planned while the base revision still matched.
///
/// The host and the remote command are each a single process argument. The
/// plan is not a shell script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshPlan {
    host: String,
    remote_command: String,
}

/// Build a one-command SSH plan, or refuse before a plan exists.
///
/// An empty host, a host that contains whitespace or quotes, and a host that
/// starts with `-` are rejected. When `revision_matches` is false the error
/// contains `base revision moved` and no plan is returned.
pub fn plan_ssh_worker(
    host: &str,
    remote_command: &str,
    revision_matches: bool,
) -> Result<SshPlan, String> {
    if !revision_matches {
        return Err("base revision moved".to_string());
    }
    validate_host(host)?;
    Ok(SshPlan { host: host.to_string(), remote_command: remote_command.to_string() })
}

/// Run `plan` as `program` and return the process exit code.
///
/// `program` is started with [`Command::new`]. The host is one argument and
/// the remote command is one argument. When `program`'s file name is `ssh`,
/// `BatchMode=yes` is passed as an ssh option. This function does not invoke
/// `sh -c`.
pub fn run_ssh_worker(program: &str, plan: &SshPlan) -> Result<i32, String> {
    let mut command = Command::new(program);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if is_ssh(program) {
        command.arg("-o").arg("BatchMode=yes");
    }
    command.arg(&plan.host).arg(&plan.remote_command);
    let status =
        command.status().map_err(|error| format!("ssh worker failed to start: {error}"))?;
    status.code().ok_or_else(|| "ssh worker exited without a status".to_string())
}

/// Classify a finished SSH command against the lease.
///
/// Exit 0 while the revision still matches is `succeeded`. A moved revision is
/// `rejected` even when the exit code is 0. A non-zero exit whose revision
/// still matches is `failed`.
#[must_use]
pub fn classify_ssh_result(exit_code: i32, revision_still_matches: bool) -> &'static str {
    if !revision_still_matches {
        return "rejected";
    }
    if exit_code == 0 {
        "succeeded"
    } else {
        "failed"
    }
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("host is empty".to_string());
    }
    if host.starts_with('-') {
        return Err("host must not start with '-'".to_string());
    }
    if host.chars().any(|character| character.is_whitespace() || is_quote(character)) {
        return Err("host contains whitespace or quotes".to_string());
    }
    Ok(())
}

fn is_quote(character: char) -> bool {
    matches!(character, '"' | '\'' | '`')
}

fn is_ssh(program: &str) -> bool {
    Path::new(program).file_name().is_some_and(|name| name == "ssh")
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    use super::{classify_ssh_result, plan_ssh_worker, run_ssh_worker};

    fn shell_quote(path: &Path) -> String {
        let text = path.to_str().unwrap();
        format!("'{}'", text.replace('\'', "'\\''"))
    }

    fn install_recorder(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let program = dir.join(name);
        let log = dir.join(format!("{name}.argv"));
        let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexit 0\n", shell_quote(&log));
        let mut file =
            OpenOptions::new().write(true).create_new(true).mode(0o755).open(&program).unwrap();
        file.write_all(script.as_bytes()).unwrap();
        (program, log)
    }

    fn recorded_args(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log).unwrap().lines().map(str::to_string).collect()
    }

    #[test]
    fn empty_whitespace_quoted_and_dashed_hosts_do_not_build_a_plan() {
        assert_eq!(plan_ssh_worker("", "true", true).unwrap_err(), "host is empty");
        for host in ["worker host", "worker\thost", "a\nb", "wo\"rker", "wo'rker", "a`b"] {
            assert_eq!(
                plan_ssh_worker(host, "true", true).unwrap_err(),
                "host contains whitespace or quotes",
                "{host}"
            );
        }
        for host in ["-worker", "-oBatchMode=yes", "-"] {
            assert_eq!(
                plan_ssh_worker(host, "true", true).unwrap_err(),
                "host must not start with '-'",
                "{host}"
            );
        }
    }

    #[test]
    fn moved_revision_does_not_execute_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let (_program, log) = install_recorder(dir.path(), "ssh");
        let remote_command = "echo secret-marker";
        let error = plan_ssh_worker("build.example", remote_command, false).unwrap_err();
        assert_eq!(error, "base revision moved");
        assert!(!error.contains(remote_command));
        assert!(!log.exists(), "ssh must not run when the base revision moved");
    }

    #[test]
    fn ssh_records_batch_mode_host_and_one_remote_command() {
        let dir = tempfile::tempdir().unwrap();
        let (program, log) = install_recorder(dir.path(), "ssh");
        let remote_command = "echo hello world";
        let plan = plan_ssh_worker("build.example", remote_command, true).unwrap();
        assert!(!log.exists(), "planning must not execute ssh");
        assert_eq!(plan.host, "build.example");
        assert_eq!(plan.remote_command, remote_command);

        let code = run_ssh_worker(program.to_str().unwrap(), &plan).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            recorded_args(&log),
            vec![
                "-o".to_string(),
                "BatchMode=yes".to_string(),
                "build.example".to_string(),
                remote_command.to_string(),
            ]
        );
        assert_eq!(classify_ssh_result(code, true), "succeeded");
        assert_eq!(classify_ssh_result(code, false), "rejected");
    }

    #[test]
    fn moved_revision_after_a_successful_exit_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (program, log) = install_recorder(dir.path(), "ssh");
        let plan = plan_ssh_worker("worker-1.example", "uname -a", true).unwrap();
        let code = run_ssh_worker(program.to_str().unwrap(), &plan).unwrap();
        assert_eq!(code, 0);
        assert!(log.exists());
        assert_eq!(classify_ssh_result(code, false), "rejected");
    }

    #[test]
    fn non_ssh_program_does_not_pass_batch_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (program, log) = install_recorder(dir.path(), "runner");
        let plan = plan_ssh_worker("build.example", "echo hello world", true).unwrap();
        let code = run_ssh_worker(program.to_str().unwrap(), &plan).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            recorded_args(&log),
            vec!["build.example".to_string(), "echo hello world".to_string()]
        );
    }

    #[test]
    fn nonzero_exit_is_failed_only_while_the_revision_matches() {
        assert_eq!(classify_ssh_result(1, true), "failed");
        assert_eq!(classify_ssh_result(255, true), "failed");
        assert_eq!(classify_ssh_result(1, false), "rejected");
    }
}
