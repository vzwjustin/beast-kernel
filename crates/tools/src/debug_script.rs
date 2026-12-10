//! A debug script: the `debug` tool driven from a file, with no model.
//!
//! One command per line; blank lines and lines starting with `#` are skipped.
//! Every command becomes one call of the `debug` tool, so the policy, the
//! confinement and the output limits are the ones the model gets.
//!
//! ```text
//! launch PROGRAM [ARG...]        start under gdb, stopped at main (args split on spaces)
//! break FILE:LINE [if COND]      breakpoint, optionally conditional
//! break FUNCTION [if COND]
//! watch EXPR                     stop when the value changes (rwatch: read, awatch: either)
//! continue | next | step | finish
//! stack | locals [FRAME] | print EXPR
//! expect TEXT                    fail unless the last output contains TEXT
//! stop
//! ```
//!
//! The first failing line ends the run; the debugger is always ended last.

use serde_json::{json, Value};

use crate::{execute_tool, ToolContext};

/// One line of the script, after it ran (or, past a failure, did not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptStep {
    /// 1-based line number in the script.
    pub line: usize,
    pub command: String,
    pub ran: bool,
    pub ok: bool,
    pub output: String,
}

enum Command {
    Call(Value),
    Expect(String),
}

fn parse_line(text: &str) -> Result<Command, String> {
    let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let rest = rest.trim();
    let need = |what: &str| {
        if rest.is_empty() {
            Err(format!("{word} needs {what}"))
        } else {
            Ok(rest)
        }
    };
    let call = |arguments: Value| Ok(Command::Call(arguments));
    match word {
        "launch" => {
            let mut parts = need("a program")?.split_whitespace();
            let program = parts.next().unwrap_or_default();
            call(json!({"action": "start", "program": program, "args": parts.collect::<Vec<_>>()}))
        }
        "break" => {
            let (place, condition) = match need("a place")?.split_once(" if ") {
                Some((place, condition)) => (place.trim(), Some(condition.trim())),
                None => (rest, None),
            };
            let mut arguments = json!({"action": "set_breakpoint"});
            match place.rsplit_once(':').map(|(file, line)| (file, line.parse::<i64>())) {
                Some((file, Ok(line))) => {
                    arguments["file"] = json!(file);
                    arguments["line"] = json!(line);
                }
                _ => arguments["function"] = json!(place),
            }
            if let Some(condition) = condition {
                arguments["condition"] = json!(condition);
            }
            call(arguments)
        }
        "watch" | "rwatch" | "awatch" => {
            let access = match word {
                "watch" => "write",
                "rwatch" => "read",
                _ => "access",
            };
            call(json!({"action": "watch", "expression": need("an expression")?, "access": access}))
        }
        "continue" => call(json!({"action": "continue"})),
        "next" => call(json!({"action": "step_over"})),
        "step" => call(json!({"action": "step_into"})),
        "finish" => call(json!({"action": "step_out"})),
        "stack" => call(json!({"action": "stack"})),
        "locals" => {
            let mut arguments = json!({"action": "locals"});
            if !rest.is_empty() {
                let frame: i64 = rest.parse().map_err(|_| "locals takes a frame number")?;
                arguments["frame"] = json!(frame);
            }
            call(arguments)
        }
        "print" => call(json!({"action": "evaluate", "expression": need("an expression")?})),
        "stop" => call(json!({"action": "stop"})),
        "expect" => Ok(Command::Expect(need("text")?.to_string())),
        other => Err(format!("unknown command {other}")),
    }
}

/// The commands of `script` with their line numbers, or the first syntax error.
fn parse(script: &str) -> Result<Vec<(usize, String, Command)>, String> {
    let mut commands = Vec::new();
    for (index, raw) in script.lines().enumerate() {
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let command = parse_line(text).map_err(|error| format!("line {}: {error}", index + 1))?;
        commands.push((index + 1, text.to_string(), command));
    }
    if commands.is_empty() {
        return Err("the script holds no command".into());
    }
    Ok(commands)
}

/// Run `script` in `context`. A syntax error is returned before anything runs.
/// Steps after the first failure are listed with `ran` false.
pub fn run_debug_script(context: &ToolContext, script: &str) -> Result<Vec<ScriptStep>, String> {
    let commands = parse(script)?;
    let mut steps = Vec::new();
    let mut failed = false;
    let mut last = String::new();
    for (line, command, parsed) in commands {
        if failed {
            steps.push(ScriptStep { line, command, ran: false, ok: false, output: String::new() });
            continue;
        }
        let (ok, output) = match parsed {
            Command::Call(arguments) => {
                let result = execute_tool(context, "debug", &arguments);
                last.clone_from(&result.content);
                (!result.is_error, result.content)
            }
            Command::Expect(text) if last.contains(&text) => (true, String::new()),
            Command::Expect(text) => {
                (false, format!("the last output does not contain {text:?}:\n{last}"))
            }
        };
        failed = !ok;
        steps.push(ScriptStep { line, command, ran: true, ok, output });
    }
    // Whatever the script left running is killed with the program under it.
    crate::end_debug_sessions(&context.session_id);
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::{parse, run_debug_script};

    #[test]
    fn syntax_errors_name_the_line_and_run_nothing() {
        let error = |script: &str| parse(script).err().unwrap();
        assert_eq!(error("launch"), "line 1: launch needs a program");
        assert_eq!(error("# c\n\nfly now"), "line 3: unknown command fly");
        assert_eq!(error("locals x"), "line 1: locals takes a frame number");
        assert_eq!(error("# only a comment\n"), "the script holds no command");
    }

    #[test]
    fn break_reads_a_line_a_function_and_a_condition() {
        let arguments = |text: &str| match super::parse_line(text).ok().unwrap() {
            super::Command::Call(arguments) => arguments,
            super::Command::Expect(_) => unreachable!(),
        };
        let line = arguments("break src/a.c:12 if i == 3");
        assert_eq!(line["file"], "src/a.c");
        assert_eq!(line["line"], 12);
        assert_eq!(line["condition"], "i == 3");
        let function = arguments("break krate::module::run");
        assert_eq!(function["function"], "krate::module::run");
        assert!(function.get("condition").is_none());
    }

    #[test]
    fn a_script_without_a_program_fails_its_first_step_and_skips_the_rest() {
        let root = tempfile::tempdir().unwrap();
        let context = crate::ToolContext {
            policy: beast_kernel::Policy::workspace_default(root.path().to_path_buf()),
            session_id: "tools-script-fail".into(),
            claims: std::collections::HashMap::new(),
            network_isolation: false,
            filesystem_sandbox: false,
            sandbox: Default::default(),
            shell_limits: crate::ShellLimits::default(),
            stop: None,
        };
        let steps = run_debug_script(&context, "launch missing\ncontinue").unwrap();
        assert_eq!(steps.len(), 2);
        assert!(steps[0].ran && !steps[0].ok && steps[0].output.contains("is not a file"));
        assert!(!steps[1].ran);
    }
}
