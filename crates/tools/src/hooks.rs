//! Commands declared in TOML.
//!
//! A hook program is one file name, looked up on `PATH` when it runs. It is
//! never a shell string. Declaring a hook does not grant `Capability::Exec`,
//! and `sh`, `bash`, and `bwrap` are refused so a hook cannot become a shell
//! escape.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use beast_kernel::{Capability, Policy};
use serde::Deserialize;

/// One command declared under `[[hook]]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Hook {
    /// Caller-facing label from the TOML file.
    pub name: String,
    /// Single file name. Not a path and not a shell command line.
    pub program: String,
    /// Arguments passed as separate `Command` args.
    pub args: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HookFile {
    hook: Vec<Hook>,
}

/// Parse hook declarations.
///
/// `program` must be a single file name. A value that contains `/`, `..`, or
/// whitespace is rejected.
pub fn load_hooks(text: &str) -> Result<Vec<Hook>, String> {
    let document: HookFile = toml::from_str(text).map_err(|error| error.to_string())?;
    for hook in &document.hook {
        validate_program(&hook.name, &hook.program)?;
    }
    Ok(document.hook)
}

/// Run `hook` in `marker_dir` when `policy` grants `Capability::Exec`.
///
/// The process is `Command::new(hook.program)` with `hook.args`. No shell is
/// inserted. When Exec is withheld, this returns an error containing
/// `Exec is not granted` and does not spawn. `sh`, `bash`, and `bwrap` are
/// refused even when Exec is granted.
///
/// With `isolate_net` the program runs under `unshare --net`, the same
/// isolation the shell tool uses. The process group is killed after
/// `HOOK_TIMEOUT`, and the exit code is then 124. `env` is added to the
/// program's environment.
pub fn run_hook(
    policy: &Policy,
    hook: &Hook,
    marker_dir: &Path,
    isolate_net: bool,
    env: &[(&str, &str)],
) -> Result<i32, String> {
    if !policy.allows(&Capability::Exec) {
        return Err("Exec is not granted".to_string());
    }
    validate_program(&hook.name, &hook.program)?;
    if matches!(hook.program.as_str(), "sh" | "bash" | "bwrap") {
        let program = hook.program.as_str();
        return Err(format!("hook program '{program}' is refused; hooks are not a shell escape"));
    }
    let line = format!("{} {}", hook.program, hook.args.join(" "));
    if let Some(reason) = crate::shell_policy::shell_refused(&line) {
        return Err(format!("hook '{}': {reason}", hook.name));
    }
    let mut command = if isolate_net {
        let mut wrapped = Command::new("unshare");
        wrapped.args(["--net", "--map-root-user", "--"]).arg(&hook.program);
        wrapped
    } else {
        Command::new(&hook.program)
    };
    command.args(&hook.args).envs(env.iter().copied());
    crate::run_command(command, marker_dir, HOOK_TIMEOUT).map(|(code, _)| code)
}

/// Longest a hook may run before its process group is killed.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(20);

fn validate_program(name: &str, program: &str) -> Result<(), String> {
    if program.is_empty()
        || program.contains('/')
        || program.contains("..")
        || program.chars().any(char::is_whitespace)
    {
        Err(format!(
            "hook '{name}' program must be a single file name without '/', '..', or whitespace"
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{load_hooks, run_hook, Hook};
    use beast_kernel::{Capability, Policy};

    fn allowing_exec(workspace: &std::path::Path) -> Policy {
        let mut policy = Policy::workspace_default(workspace.to_path_buf());
        if !policy.allows(&Capability::Exec) {
            policy.deny.retain(|capability| *capability != Capability::Exec);
            if !policy.allow.contains(&Capability::Exec) {
                policy.allow.push(Capability::Exec);
            }
        }
        assert!(policy.allows(&Capability::Exec));
        policy
    }

    #[test]
    fn load_hooks_reads_declared_commands() {
        let hooks = load_hooks(
            r#"
[[hook]]
name = "format"
program = "true"
args = []

[[hook]]
name = "check"
program = "cargo"
args = ["test", "-p", "beast-tools"]
"#,
        )
        .unwrap();
        assert_eq!(
            hooks,
            vec![
                Hook { name: "format".into(), program: "true".into(), args: vec![] },
                Hook {
                    name: "check".into(),
                    program: "cargo".into(),
                    args: vec!["test".into(), "-p".into(), "beast-tools".into()],
                },
            ]
        );
    }

    #[test]
    fn load_hooks_rejects_paths_parents_and_whitespace() {
        for program in ["/bin/true", "a/b", "..", "../true", "foo..bar", "true thing", "has\tspace"]
        {
            let text = format!("[[hook]]\nname = \"format\"\nprogram = {program:?}\nargs = []\n");
            let error = load_hooks(&text).unwrap_err();
            assert!(error.contains("single file name"), "{program}: {error}");
        }
    }

    #[test]
    fn granted_exec_runs_true_in_the_marker_dir() {
        let marker_dir = tempfile::tempdir().unwrap();
        let policy = allowing_exec(marker_dir.path());
        let hooks = load_hooks(
            r#"
[[hook]]
name = "format"
program = "true"
args = []
"#,
        )
        .unwrap();
        let code = run_hook(&policy, &hooks[0], marker_dir.path(), false, &[]).unwrap();
        assert_eq!(code, 0);
    }

    #[test]
    fn granted_exec_returns_the_program_status() {
        let marker_dir = tempfile::tempdir().unwrap();
        let policy = allowing_exec(marker_dir.path());
        let hook = Hook { name: "fail".into(), program: "false".into(), args: vec![] };
        let code = run_hook(&policy, &hook, marker_dir.path(), false, &[]).unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn denied_exec_does_not_spawn_touch() {
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("ran");
        let default = Policy::workspace_default(marker_dir.path().to_path_buf());
        let default_allows_exec = default.allows(&Capability::Exec);
        let mut policy = default;
        if default_allows_exec {
            policy.allow.retain(|capability| *capability != Capability::Exec);
            policy.deny.push(Capability::Exec);
        }
        assert!(!policy.allows(&Capability::Exec));
        let hook = Hook {
            name: "mark".into(),
            program: "touch".into(),
            args: vec![marker.to_string_lossy().into_owned()],
        };
        let error = run_hook(&policy, &hook, marker_dir.path(), false, &[]).unwrap_err();
        assert!(error.contains("Exec is not granted"), "{error}");
        assert!(!marker.exists(), "refused hook created {}", marker.display());
    }

    #[test]
    fn shell_names_are_refused_before_spawn() {
        let marker_dir = tempfile::tempdir().unwrap();
        let marker = marker_dir.path().join("ran");
        let policy = allowing_exec(marker_dir.path());
        for program in ["sh", "bash", "bwrap"] {
            let hook = Hook {
                name: "escape".into(),
                program: program.into(),
                args: vec!["-c".into(), format!("touch {}", marker.display())],
            };
            let error = run_hook(&policy, &hook, marker_dir.path(), false, &[]).unwrap_err();
            assert!(error.contains(program), "{error}");
            assert!(error.contains("shell escape"), "{error}");
            assert!(!marker.exists(), "{program} spawned");
        }
    }

    #[test]
    fn run_hook_rejects_a_path_program_without_spawning() {
        let marker_dir = tempfile::tempdir().unwrap();
        let policy = allowing_exec(marker_dir.path());
        let hook = Hook { name: "abs".into(), program: "/bin/true".into(), args: vec![] };
        let error = run_hook(&policy, &hook, marker_dir.path(), false, &[]).unwrap_err();
        assert!(error.contains("single file name"), "{error}");
    }
}
