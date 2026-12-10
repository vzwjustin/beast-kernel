//! `beast debug-script FILE`: drive the `debug` tool from a script, with no
//! model. Every line is one call of the tool the model would use, under the
//! workspace policy and confinement, so a script cannot do what a model could
//! not. The language is described in `beast_tools::run_debug_script`.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use beast_kernel::BeastError;
use beast_tools::{network_isolation_available, run_debug_script, ScriptStep, ToolContext};

pub(crate) struct DebugScriptArgs {
    pub file: PathBuf,
    pub json: bool,
}

pub(crate) async fn debug_script_command(
    workspace: &Path,
    args: DebugScriptArgs,
) -> beast_kernel::Result<u8> {
    let workspace = workspace.to_path_buf();
    tokio::task::spawn_blocking(move || run(&workspace, &args))
        .await
        .map_err(|error| BeastError::Other(format!("debug script stopped: {error}")))?
}

fn run(workspace: &Path, args: &DebugScriptArgs) -> beast_kernel::Result<u8> {
    let script = std::fs::read_to_string(&args.file).map_err(|error| {
        BeastError::Invalid(format!("cannot read {}: {error}", args.file.display()))
    })?;
    let config = beast_runtime::BeastConfig::load(workspace)?;
    let context = ToolContext {
        policy: config.policy_for(workspace),
        session_id: "debug-script".into(),
        claims: std::collections::HashMap::new(),
        network_isolation: network_isolation_available(),
        filesystem_sandbox: config.sandbox_enabled(),
        sandbox: config.sandbox_settings(),
        shell_limits: config.shell_limits(),
        stop: None,
    };
    let steps = run_debug_script(&context, &script).map_err(BeastError::Invalid)?;
    let passed = steps.iter().all(|step| step.ran && step.ok);
    let mut out = std::io::stdout().lock();
    if args.json {
        let steps: Vec<_> = steps.iter().map(step_json).collect();
        let _ = writeln!(out, "{}", serde_json::json!({"passed": passed, "steps": steps}));
    } else {
        for step in &steps {
            let _ = writeln!(out, "{}", render(step));
        }
        let _ =
            writeln!(out, "{}", if passed { "debug script passed" } else { "debug script failed" });
    }
    Ok(u8::from(!passed))
}

fn step_json(step: &ScriptStep) -> serde_json::Value {
    serde_json::json!({
        "line": step.line,
        "command": step.command,
        "ran": step.ran,
        "ok": step.ok,
        "output": step.output,
    })
}

fn render(step: &ScriptStep) -> String {
    let mark = match (step.ran, step.ok) {
        (false, _) => "skipped",
        (true, true) => "ok",
        (true, false) => "FAILED",
    };
    let mut text = format!("[{mark}] line {}: {}", step.line, step.command);
    for line in step.output.lines() {
        text.push_str("\n    ");
        text.push_str(line);
    }
    text
}
