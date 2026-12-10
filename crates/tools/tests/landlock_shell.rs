//! The shell tool's Landlock confinement, with real processes: the guarded
//! shell starts `beast-landlock-exec` under `unshare --net`, and a command that
//! writes outside the workspace is refused by the kernel.
//!
//! Each test says why and stops when this kernel or this machine cannot run
//! it (no Landlock, no network namespace, helper not built).

use std::collections::HashMap;
use std::fs;
use std::process::Command;
use std::time::Duration;

use beast_kernel::Policy;
use beast_tools::{
    probe_landlock_sandbox, run_guarded_shell, SandboxBackend, SandboxSettings, ShellLimits,
    ToolContext, EXEC_HELPER_NAME,
};

fn context(workspace: &std::path::Path, backend: SandboxBackend) -> ToolContext {
    ToolContext {
        policy: Policy::workspace_default(workspace.to_path_buf()),
        session_id: "landlock-test".into(),
        claims: HashMap::new(),
        network_isolation: beast_tools::network_isolation_available(),
        filesystem_sandbox: true,
        sandbox: SandboxSettings { backend, toolchains: false },
        shell_limits: ShellLimits::default(),
        stop: None,
    }
}

/// `true` when Landlock can confine a command here; otherwise prints why.
fn landlock_here() -> bool {
    let probe = probe_landlock_sandbox();
    if !probe.available {
        println!("skipped: {}", probe.detail);
    }
    probe.available
}

#[test]
fn a_write_outside_the_workspace_is_refused_and_a_write_inside_works() {
    if !landlock_here() {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ctx = context(workspace.path(), SandboxBackend::Landlock);
    let target = outside.path().join("escaped.txt");
    let command = format!(
        "echo inside > inside.txt; mkdir sub && echo nested > sub/n.txt; \
         echo escaped > '{t}' || echo outside-write-refused; \
         echo quiet > /dev/null; cat inside.txt",
        t = target.display()
    );
    let out = run_guarded_shell(&ctx, &command, Duration::from_secs(20), None).expect("ran");
    assert!(out.content.contains("outside-write-refused"), "{}", out.content);
    assert!(out.content.contains("Permission denied"), "{}", out.content);
    assert!(out.content.contains("inside"), "{}", out.content);
    assert!(!target.exists(), "the write outside the workspace went through");
    assert_eq!(fs::read_to_string(workspace.path().join("inside.txt")).unwrap(), "inside\n");
    assert_eq!(fs::read_to_string(workspace.path().join("sub/n.txt")).unwrap(), "nested\n");
    assert_eq!(out.exit_code, Some(0), "{}", out.content);

    // Deleting and replacing a file outside is refused as well, not only creating one.
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "keep").unwrap();
    let command = format!(
        "rm -f '{v}'; echo changed > '{v}'; mv '{v}' '{v}.moved'; echo \"done $?\"",
        v = victim.display()
    );
    let out = run_guarded_shell(&ctx, &command, Duration::from_secs(20), None).expect("ran");
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep", "{}", out.content);
    assert!(!outside.path().join("victim.txt.moved").exists());
}

#[test]
fn reads_elsewhere_work_a_private_tmpdir_is_writable_and_the_network_is_cut() {
    if !landlock_here() {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let ctx = context(workspace.path(), SandboxBackend::Landlock);
    let command = "head -c 4 /etc/passwd > /dev/null && echo read-ok; ls /usr/bin > /dev/null && echo usr-ok; \
                   echo t > \"$TMPDIR/scratch\" && cat \"$TMPDIR/scratch\"; echo \"$TMPDIR\"; \
                   tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\\n' ','";
    let out = run_guarded_shell(&ctx, command, Duration::from_secs(20), None).expect("ran");
    assert!(out.content.contains("read-ok"), "{}", out.content);
    assert!(out.content.contains("usr-ok"), "{}", out.content);
    let lines: Vec<&str> = out.content.lines().collect();
    let tmp = lines.iter().find(|line| line.contains("beast-landlock-")).expect("TMPDIR");
    // Only the loopback device is left in the new network namespace.
    assert_eq!(lines.last().copied(), Some("lo,"), "{}", out.content);
    // The private directory is gone once the call returned.
    assert!(!std::path::Path::new(tmp).exists(), "{tmp} was not removed");
}

#[test]
fn a_command_past_its_time_limit_is_killed() {
    if !landlock_here() {
        return;
    }
    let workspace = tempfile::tempdir().unwrap();
    let ctx = context(workspace.path(), SandboxBackend::Landlock);
    let began = std::time::Instant::now();
    let out = run_guarded_shell(&ctx, "sleep 30", Duration::from_secs(1), None).expect("ran");
    assert_eq!(out.exit_code, Some(124), "{}", out.content);
    assert!(began.elapsed() < Duration::from_secs(15));
}

#[test]
fn the_helper_runs_nothing_for_a_bad_command_line() {
    // A writable path that is not a directory is refused before anything runs.
    let output = Command::new(env!("CARGO_BIN_EXE_beast-landlock-exec"))
        .args(["--write", "/definitely/not/a/directory", "--", "sh", "-c", "echo ran"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("ran"));
    // A bad command line is a usage error, not a confined run.
    let output =
        Command::new(env!("CARGO_BIN_EXE_beast-landlock-exec")).args(["--bogus"]).output().unwrap();
    assert_eq!(output.status.code(), Some(64), "{output:?}");
    assert_eq!(EXEC_HELPER_NAME, "beast-landlock-exec");
}

#[test]
fn a_program_that_does_not_exist_is_reported_after_confinement() {
    if !landlock_here() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_beast-landlock-exec"))
        .arg("--write")
        .arg(dir.path())
        .args(["--", "beast-no-such-program-4f2a"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(127), "{output:?}");
}
