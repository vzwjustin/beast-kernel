//! SSH commands with a base-revision lease.
//!
//! This plans and runs remote commands one at a time, at most four in a call.
//! It is not a worker fleet and it is not Kubernetes. A plan is produced only
//! when the host is safe to pass as one argument, neither the host nor the
//! remote command contains `ProxyCommand`, `LocalForward`, `IdentityFile`,
//! `ProxyJump`, `-W`, `ForwardAgent`, `LocalCommand`, `PKCS11Provider`,
//! `DynamicForward`, `RemoteForward`, `ClearAllForwardings`,
//! `StreamLocalBindUnlink`, `PermitLocalCommand`, `GatewayPorts`, or a newline,
//! and `revision_matches` is still true. `run_ssh_worker` starts `program` with
//! [`std::process::Command`] and never invokes `sh -c`.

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
/// starts with `-` are rejected. A host or remote command that contains
/// `ProxyCommand`, `LocalForward`, `IdentityFile`, `ProxyJump`, `-W`,
/// `ForwardAgent`, `LocalCommand`, `PKCS11Provider`, `DynamicForward`,
/// `RemoteForward`, `ClearAllForwardings`, `StreamLocalBindUnlink`,
/// `PermitLocalCommand`, `GatewayPorts`, or a newline is refused and no plan
/// is returned. When `revision_matches` is false the error contains
/// `base revision moved` and no plan is returned.
pub fn plan_ssh_worker(
    host: &str,
    remote_command: &str,
    revision_matches: bool,
) -> Result<SshPlan, String> {
    if !revision_matches {
        return Err("base revision moved".to_string());
    }
    refuse_ssh_text(host)?;
    refuse_ssh_text(remote_command)?;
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
    // A program written a moment ago can still be open for writing in a
    // process another thread just forked. The kernel then refuses to run it
    // with "text file busy" for a few milliseconds, so that one error is
    // retried for up to a second.
    let mut tries = 0;
    let status = loop {
        match command.status() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => break other,
        }
    }
    .map_err(|error| format!("ssh worker failed to start: {error}"))?;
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

/// Upper bound for one `supervise_ssh_workers` call.
///
/// Four sequential commands are the whole capacity. This is not a fleet.
#[allow(dead_code, reason = "named by supervise_ssh_workers, which lib.rs does not re-export")]
const MAX_SSH_JOBS: usize = 4;

/// One remote command submitted for supervision.
///
/// `revision_matches` is the base-revision lease. A false lease is refused
/// before `program` starts.
#[allow(
    dead_code,
    reason = "constructed by supervise_ssh_workers, which lib.rs does not re-export"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshJob {
    pub host: String,
    pub remote_command: String,
    pub revision_matches: bool,
}

/// One supervised job, or a refusal of the whole call.
///
/// `status` is `succeeded`, `failed`, `rejected`, or `error`. `detail` is the
/// lease or plan error, or the process result. `host` is empty when more than
/// four jobs are refused together.
#[allow(dead_code, reason = "returned by supervise_ssh_workers, which lib.rs does not re-export")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshOutcome {
    pub host: String,
    pub status: String,
    pub detail: String,
}

/// Supervise at most four SSH jobs.
///
/// A job whose revision still matches is planned with [`plan_ssh_worker`] and
/// run with [`run_ssh_worker`]. Its exit code is classified with
/// [`classify_ssh_result`]. A job whose revision does not match is `rejected`
/// with a detail containing `base revision moved`, and `program` is not
/// started. A host or remote command [`plan_ssh_worker`] rejects is not started.
/// More than four jobs returns one `error` outcome and starts nothing. This is
/// not a worker fleet and it is not Kubernetes.
#[allow(dead_code, reason = "library root does not re-export this; tests cover it")]
#[must_use]
pub fn supervise_ssh_workers(program: &str, jobs: &[SshJob]) -> Vec<SshOutcome> {
    if jobs.len() > MAX_SSH_JOBS {
        let count = jobs.len();
        return vec![SshOutcome {
            host: String::new(),
            status: "error".to_string(),
            detail: format!(
                "{count} ssh jobs were submitted; at most {MAX_SSH_JOBS} are supervised"
            ),
        }];
    }
    jobs.iter().map(|job| supervise_one(program, job)).collect()
}

#[allow(dead_code, reason = "called by supervise_ssh_workers, which lib.rs does not re-export")]
fn supervise_one(program: &str, job: &SshJob) -> SshOutcome {
    let plan = match plan_ssh_worker(&job.host, &job.remote_command, job.revision_matches) {
        Ok(plan) => plan,
        Err(error) => {
            return SshOutcome {
                host: job.host.clone(),
                status: "rejected".to_string(),
                detail: error,
            };
        }
    };
    match run_ssh_worker(program, &plan) {
        Ok(code) => SshOutcome {
            host: job.host.clone(),
            status: classify_ssh_result(code, job.revision_matches).to_string(),
            detail: format!("exit {code}"),
        },
        Err(error) => {
            SshOutcome { host: job.host.clone(), status: "error".to_string(), detail: error }
        }
    }
}

fn refuse_ssh_text(value: &str) -> Result<(), String> {
    const REFUSED: &[&str] = &[
        "\n",
        "ProxyCommand",
        "LocalForward",
        "IdentityFile",
        "ProxyJump",
        "-W",
        "ForwardAgent",
        "LocalCommand",
        "PKCS11Provider",
        "DynamicForward",
        "RemoteForward",
        "ClearAllForwardings",
        "StreamLocalBindUnlink",
        "PermitLocalCommand",
        "GatewayPorts",
    ];
    if REFUSED.iter().any(|needle| value.contains(needle)) {
        return Err("ssh option refused".to_string());
    }
    Ok(())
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

    use super::{
        classify_ssh_result, plan_ssh_worker, run_ssh_worker, supervise_ssh_workers, SshJob,
    };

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

    fn install_marker_ssh(dir: &Path, exit_code: i32) -> PathBuf {
        let program = dir.join("ssh");
        let script = format!(
            r#"#!/bin/sh
found=0
prev=
marker=
for arg in "$@"; do
if [ "$prev" = "-o" ] && [ "$arg" = "BatchMode=yes" ]; then
found=1
fi
prev=$arg
marker=$arg
done
if [ "$found" -ne 1 ]; then
exit 2
fi
: > "$marker"
exit {exit_code}
"#
        );
        let mut file =
            OpenOptions::new().write(true).create_new(true).mode(0o755).open(&program).unwrap();
        file.write_all(script.as_bytes()).unwrap();
        program
    }

    /// Fake `ssh` that creates `marker` whenever it is executed.
    fn install_marking_ssh(dir: &Path, marker: &Path) -> PathBuf {
        let program = dir.join("ssh");
        let script = format!("#!/bin/sh\n: > {}\nexit 0\n", shell_quote(marker));
        let mut file =
            OpenOptions::new().write(true).create_new(true).mode(0o755).open(&program).unwrap();
        file.write_all(script.as_bytes()).unwrap();
        program
    }

    fn marker_job(host: &str, marker: &Path, revision_matches: bool) -> SshJob {
        SshJob {
            host: host.to_string(),
            remote_command: marker.to_str().unwrap().to_string(),
            revision_matches,
        }
    }

    #[test]
    fn empty_whitespace_quoted_and_dashed_hosts_do_not_build_a_plan() {
        assert_eq!(plan_ssh_worker("", "true", true).unwrap_err(), "host is empty");
        for host in ["worker host", "worker\thost", "wo\"rker", "wo'rker", "a`b"] {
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

    #[test]
    fn moved_revision_is_rejected_without_creating_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        let marker = dir.path().join("rejected.marker");
        let remote_command = marker.to_str().unwrap();
        let expected = plan_ssh_worker("build.example", remote_command, false).unwrap_err();
        let outcomes = supervise_ssh_workers(
            program.to_str().unwrap(),
            &[marker_job("build.example", &marker, false)],
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].host, "build.example");
        assert_eq!(outcomes[0].status, "rejected");
        assert_eq!(outcomes[0].detail, expected);
        assert!(outcomes[0].detail.contains("base revision moved"), "{}", outcomes[0].detail);
        assert!(!outcomes[0].detail.contains(remote_command));
        assert!(!marker.exists(), "rejected job must not run ssh");
    }

    #[test]
    fn matching_revision_runs_ssh_and_classifies_success() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        let marker = dir.path().join("ran.marker");
        let outcomes = supervise_ssh_workers(
            program.to_str().unwrap(),
            &[marker_job("build.example", &marker, true)],
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].host, "build.example");
        assert_eq!(outcomes[0].status, classify_ssh_result(0, true));
        assert_eq!(outcomes[0].detail, "exit 0");
        assert!(marker.exists(), "matching job must run ssh");
    }

    #[test]
    fn nonzero_exit_is_classified_failed_after_the_marker_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 9);
        let marker = dir.path().join("failed.marker");
        let outcomes = supervise_ssh_workers(
            program.to_str().unwrap(),
            &[marker_job("build.example", &marker, true)],
        );
        assert_eq!(outcomes[0].status, classify_ssh_result(9, true));
        assert_eq!(outcomes[0].detail, "exit 9");
        assert!(marker.exists());
    }

    #[test]
    fn two_jobs_run_only_the_revision_that_matches() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        let kept = dir.path().join("kept.marker");
        let dropped = dir.path().join("dropped.marker");
        let outcomes = supervise_ssh_workers(
            program.to_str().unwrap(),
            &[
                marker_job("build.example", &kept, true),
                marker_job("other.example", &dropped, false),
            ],
        );
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].status, classify_ssh_result(0, true));
        assert_eq!(outcomes[0].detail, "exit 0");
        assert_eq!(outcomes[1].status, "rejected");
        assert!(outcomes[1].detail.contains("base revision moved"), "{}", outcomes[1].detail);
        assert!(kept.exists(), "the matching job must run ssh");
        assert!(!dropped.exists(), "the moved revision must not create a marker");
    }

    #[test]
    fn a_later_match_still_runs_when_the_first_revision_moved() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        let dropped = dir.path().join("first-dropped.marker");
        let kept = dir.path().join("second-kept.marker");
        let outcomes = supervise_ssh_workers(
            program.to_str().unwrap(),
            &[
                marker_job("first.example", &dropped, false),
                marker_job("second.example", &kept, true),
            ],
        );
        assert_eq!(outcomes[0].status, "rejected");
        assert!(outcomes[0].detail.contains("base revision moved"));
        assert_eq!(outcomes[1].status, classify_ssh_result(0, true));
        assert!(!dropped.exists());
        assert!(kept.exists());
    }

    #[test]
    fn proxy_command_local_forward_and_newline_are_refused_without_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("ProxyCommand", "true"),
            ("LocalForward", "true"),
            ("worker\nhost", "true"),
            ("build.ProxyCommand.example", "uname -a"),
            ("build.example", "echo ProxyCommand"),
            ("build.example", "echo LocalForward"),
            ("build.example", "echo\ntrue"),
            ("build.example", "LocalForward 127.0.0.1:22"),
        ];
        for (index, (host, remote_command)) in cases.into_iter().enumerate() {
            let case_dir = dir.path().join(format!("case-{index}"));
            std::fs::create_dir(&case_dir).unwrap();
            let marker = case_dir.join("ran.marker");
            let program = install_marking_ssh(&case_dir, &marker);
            let error = plan_ssh_worker(host, remote_command, true).unwrap_err();
            assert!(error.contains("refused"), "{host:?} {remote_command:?}: {error}");
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[SshJob {
                    host: host.to_string(),
                    remote_command: remote_command.to_string(),
                    revision_matches: true,
                }],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].host, host, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert!(outcomes[0].detail.contains("refused"), "{}", outcomes[0].detail);
            assert!(!marker.exists(), "refused plan must not spawn ssh for {host:?}");
        }
    }

    #[test]
    fn identity_file_proxy_jump_and_stdio_forward_are_refused_without_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("IdentityFile", "true"),
            ("ProxyJump", "true"),
            ("-W", "true"),
            ("build.IdentityFile.example", "uname -a"),
            ("build.ProxyJump.example", "uname -a"),
            ("db.-W.example", "uname -a"),
            ("build.example", "echo IdentityFile"),
            ("build.example", "echo ProxyJump"),
            ("build.example", "-W"),
            ("build.example", "-oIdentityFile=/tmp/id_ed25519"),
            ("build.example", "-oProxyJump=bastion.example"),
            ("build.example", "nc -W 1 bastion.example 22"),
        ];
        for (index, (host, remote_command)) in cases.into_iter().enumerate() {
            let case_dir = dir.path().join(format!("case-{index}"));
            std::fs::create_dir(&case_dir).unwrap();
            let marker = case_dir.join("ran.marker");
            let program = install_marking_ssh(&case_dir, &marker);
            let error = plan_ssh_worker(host, remote_command, true).unwrap_err();
            assert!(error.contains("refused"), "{host:?} {remote_command:?}: {error}");
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[SshJob {
                    host: host.to_string(),
                    remote_command: remote_command.to_string(),
                    revision_matches: true,
                }],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].host, host, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert!(outcomes[0].detail.contains("refused"), "{}", outcomes[0].detail);
            assert!(!marker.exists(), "refused plan must not spawn ssh for {host:?}");
        }
    }

    #[test]
    fn forward_agent_local_command_and_pkcs11_are_refused_without_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("ForwardAgent", "true"),
            ("LocalCommand", "true"),
            ("PKCS11Provider", "true"),
            ("build.ForwardAgent.example", "uname -a"),
            ("build.LocalCommand.example", "uname -a"),
            ("db.PKCS11Provider.example", "uname -a"),
            ("build.example", "echo ForwardAgent"),
            ("build.example", "echo LocalCommand"),
            ("build.example", "echo PKCS11Provider"),
            ("build.example", "-oForwardAgent=yes"),
            ("build.example", "-oLocalCommand=/tmp/local-command"),
            ("build.example", "-oPKCS11Provider=/usr/lib/opensc-pkcs11.so"),
        ];
        for (index, (host, remote_command)) in cases.into_iter().enumerate() {
            let case_dir = dir.path().join(format!("case-{index}"));
            std::fs::create_dir(&case_dir).unwrap();
            let marker = case_dir.join("ran.marker");
            let program = install_marking_ssh(&case_dir, &marker);
            let error = plan_ssh_worker(host, remote_command, true).unwrap_err();
            assert!(error.contains("refused"), "{host:?} {remote_command:?}: {error}");
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[SshJob {
                    host: host.to_string(),
                    remote_command: remote_command.to_string(),
                    revision_matches: true,
                }],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].host, host, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert!(outcomes[0].detail.contains("refused"), "{}", outcomes[0].detail);
            assert!(!marker.exists(), "refused plan must not spawn ssh for {host:?}");
        }
    }

    #[test]
    fn dynamic_remote_and_clear_forwardings_are_refused_without_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("DynamicForward", "true"),
            ("RemoteForward", "true"),
            ("ClearAllForwardings", "true"),
            ("build.DynamicForward.example", "uname -a"),
            ("build.RemoteForward.example", "uname -a"),
            ("db.ClearAllForwardings.example", "uname -a"),
            ("build.example", "echo DynamicForward"),
            ("build.example", "echo RemoteForward"),
            ("build.example", "echo ClearAllForwardings"),
            ("build.example", "-oDynamicForward=1080"),
            ("build.example", "-oRemoteForward=8080:localhost:80"),
            ("build.example", "-oClearAllForwardings=yes"),
        ];
        for (index, (host, remote_command)) in cases.into_iter().enumerate() {
            let case_dir = dir.path().join(format!("case-{index}"));
            std::fs::create_dir(&case_dir).unwrap();
            let marker = case_dir.join("ran.marker");
            let program = install_marking_ssh(&case_dir, &marker);
            let error = plan_ssh_worker(host, remote_command, true).unwrap_err();
            assert!(error.contains("refused"), "{host:?} {remote_command:?}: {error}");
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[SshJob {
                    host: host.to_string(),
                    remote_command: remote_command.to_string(),
                    revision_matches: true,
                }],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].host, host, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert!(outcomes[0].detail.contains("refused"), "{}", outcomes[0].detail);
            assert!(!marker.exists(), "refused plan must not spawn ssh for {host:?}");
        }
    }

    #[test]
    fn stream_local_permit_and_gateway_ports_are_refused_without_a_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("StreamLocalBindUnlink", "true"),
            ("PermitLocalCommand", "true"),
            ("GatewayPorts", "true"),
            ("build.StreamLocalBindUnlink.example", "uname -a"),
            ("build.PermitLocalCommand.example", "uname -a"),
            ("db.GatewayPorts.example", "uname -a"),
            ("build.example", "echo StreamLocalBindUnlink"),
            ("build.example", "echo PermitLocalCommand"),
            ("build.example", "echo GatewayPorts"),
            ("build.example", "-oStreamLocalBindUnlink=yes"),
            ("build.example", "-oPermitLocalCommand=yes"),
            ("build.example", "-oGatewayPorts=clientspecified"),
        ];
        for (index, (host, remote_command)) in cases.into_iter().enumerate() {
            let case_dir = dir.path().join(format!("case-{index}"));
            std::fs::create_dir(&case_dir).unwrap();
            let marker = case_dir.join("ran.marker");
            let program = install_marking_ssh(&case_dir, &marker);
            let error = plan_ssh_worker(host, remote_command, true).unwrap_err();
            assert!(error.contains("refused"), "{host:?} {remote_command:?}: {error}");
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[SshJob {
                    host: host.to_string(),
                    remote_command: remote_command.to_string(),
                    revision_matches: true,
                }],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].host, host, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert!(outcomes[0].detail.contains("refused"), "{}", outcomes[0].detail);
            assert!(!marker.exists(), "refused plan must not spawn ssh for {host:?}");
        }
    }

    #[test]
    fn hosts_plan_rejects_are_not_spawned() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        for (index, host) in ["", "worker host", "-worker", "wo\"rker"].into_iter().enumerate() {
            let marker = dir.path().join(format!("host-{index}.marker"));
            let remote_command = marker.to_str().unwrap();
            let expected = plan_ssh_worker(host, remote_command, true).unwrap_err();
            let outcomes = supervise_ssh_workers(
                program.to_str().unwrap(),
                &[marker_job(host, &marker, true)],
            );
            assert_eq!(outcomes.len(), 1, "{host}");
            assert_eq!(outcomes[0].status, "rejected", "{host}");
            assert_eq!(outcomes[0].detail, expected, "{host}");
            assert!(!marker.exists(), "rejected host {host} must not run ssh");
        }
    }

    #[test]
    fn four_jobs_all_run_and_a_fifth_submission_spawns_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let program = install_marker_ssh(dir.path(), 0);
        let markers: Vec<PathBuf> =
            (0..4).map(|index| dir.path().join(format!("within-{index}.marker"))).collect();
        let jobs: Vec<SshJob> = markers
            .iter()
            .enumerate()
            .map(|(index, marker)| marker_job(&format!("worker-{index}.example"), marker, true))
            .collect();
        let outcomes = supervise_ssh_workers(program.to_str().unwrap(), &jobs);
        assert_eq!(outcomes.len(), 4);
        for (outcome, marker) in outcomes.iter().zip(&markers) {
            assert_eq!(outcome.status, classify_ssh_result(0, true));
            assert!(marker.exists(), "{}", marker.display());
        }

        let extra: Vec<PathBuf> =
            (0..5).map(|index| dir.path().join(format!("extra-{index}.marker"))).collect();
        let extra_jobs: Vec<SshJob> = extra
            .iter()
            .enumerate()
            .map(|(index, marker)| marker_job(&format!("extra-{index}.example"), marker, true))
            .collect();
        let refused = supervise_ssh_workers(program.to_str().unwrap(), &extra_jobs);
        assert_eq!(refused.len(), 1);
        assert!(refused[0].host.is_empty());
        assert_eq!(refused[0].status, "error");
        assert!(refused[0].detail.contains("at most 4"), "{}", refused[0].detail);
        for marker in &extra {
            assert!(!marker.exists(), "{}", marker.display());
        }
    }

    #[test]
    fn a_missing_program_is_an_error_outcome_for_that_job() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("missing-program.marker");
        let outcomes = supervise_ssh_workers(
            dir.path().join("missing-ssh").to_str().unwrap(),
            &[marker_job("build.example", &marker, true)],
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].status, "error");
        assert!(
            outcomes[0].detail.contains("ssh worker failed to start"),
            "{}",
            outcomes[0].detail
        );
        assert!(!marker.exists());
    }
}
