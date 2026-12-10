//! Everything the window shows and does, without drawing it.
//!
//! The window calls [`Model::tick`] each frame and draws the fields. Connect
//! and Run only spawn `beast`; nothing here opens a credential file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use beast_store::SessionRow;
use beast_tui::WatchState;

use crate::git::{self, Failure, Git};
use crate::locate::Located;
use crate::picker::{Pick, Picker};
use crate::process::{Job, Output};
use crate::remember;
use crate::sessions::{self, Watch};
use crate::subscriptions::{self, Record, Row, CATALOG, MOCK, UNAVAILABLE_STATUS};
use crate::tools::{self, Command, Mode, Open};

/// Characters kept in a text view. A longer output is cut and says so.
const OUTPUT_LIMIT: usize = 512 * 1024;
/// How often the session list is read again.
const SESSION_REFRESH: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Run,
    Session,
    Connect,
}

/// How a status sentence should look. The window maps each to a colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Working,
    Good,
    Caution,
    Problem,
}

/// A status in plain words: a short sentence and, where there is one, the next step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Human {
    pub tone: Tone,
    pub headline: String,
    pub hint: Option<String>,
}

impl Human {
    fn new(tone: Tone, headline: &str, hint: Option<&str>) -> Self {
        Self { tone, headline: headline.into(), hint: hint.map(Into::into) }
    }
}

/// What a session means for the person, from the state folded out of its real
/// events. The raw status, verdict and stop text stay available in the window
/// under "Show details".
#[must_use]
pub fn describe_session(state: &WatchState) -> Human {
    if !state.ended {
        let hint = state.current_tool().map_or_else(
            || "You can leave this open. It updates by itself.".to_string(),
            |tool| format!("Now: {tool}"),
        );
        return Human::new(Tone::Working, "Working…", Some(&hint));
    }
    if state.status == "verified" {
        return Human::new(Tone::Good, "Finished — all checks passed", None);
    }
    let stop = state.stop.as_deref().unwrap_or("");
    if state.status == "budget_exhausted" || stop.starts_with("budget exhausted") {
        let cause = if stop.contains("loop turn") {
            "It took too many steps"
        } else if stop.contains("request limit") {
            "It asked the model too many times"
        } else if stop.contains("tool call limit") {
            "It used too many tools"
        } else if stop.contains("cost") {
            "It reached the cost limit"
        } else if stop.contains("wall clock") {
            "It ran out of time"
        } else if stop.contains("token") {
            "It used too much text"
        } else {
            "It reached a limit"
        };
        return Human::new(
            Tone::Problem,
            "Stopped: the budget ran out",
            Some(&format!(
                "{cause}. Raise the budget in the config, or ask for something smaller."
            )),
        );
    }
    if stop.starts_with("provider failure") {
        return Human::new(
            Tone::Problem,
            "Stopped: the AI provider failed",
            Some("Check the subscription in the sidebar, then run it again."),
        );
    }
    if stop.starts_with("stagnation") {
        return Human::new(
            Tone::Problem,
            "Stopped: it kept repeating itself",
            Some("Reword the task, or split it into smaller steps."),
        );
    }
    if stop.starts_with("delegation denied") {
        return Human::new(
            Tone::Problem,
            "Stopped: it tried to start another agent",
            Some("That is off by default, so nothing was started. Ask for the work directly."),
        );
    }
    match state.status.as_str() {
        "unverified" => Human::new(
            Tone::Caution,
            "Finished — but nothing was checked",
            Some("No check proved the result. Add a check to the task, then run it again."),
        ),
        "rejected" => Human::new(
            Tone::Problem,
            "Finished — a check failed",
            Some("Show details names the check. Fix it and run again."),
        ),
        "blocked" => Human::new(
            Tone::Problem,
            "Stopped: a safety rule blocked it",
            Some("BEAST is not allowed to do that here. Show details says what was refused."),
        ),
        "failed" => Human::new(
            Tone::Problem,
            "Stopped: something went wrong",
            Some("Show details has the error."),
        ),
        "interrupted" => Human::new(
            Tone::Caution,
            "Stopped before it finished",
            Some("Run the task again to pick it up."),
        ),
        other => Human::new(Tone::Caution, &format!("Ended ({other})"), None),
    }
}

/// What a finished `beast` process means, or `None` when its exit is ordinary:
/// 0, or 1 for a run that did not verify, which the session already explains.
#[must_use]
pub fn describe_exit(output: &Output) -> Option<Human> {
    if output.launch_error.is_some() {
        return Some(Human::new(
            Tone::Problem,
            "Couldn't start beast",
            Some("Show details has the reason. Check that the file still exists and can run."),
        ));
    }
    if output.cancelled() {
        return Some(Human::new(Tone::Caution, "Stopped: you cancelled the run", None));
    }
    match (output.status, output.signal) {
        (Some(0 | 1), None) => None,
        _ => Some(Human::new(
            Tone::Problem,
            "beast stopped unexpectedly",
            Some("Show details has what it printed."),
        )),
    }
}

/// The sentence for a machine with no `beast` binary.
#[must_use]
pub fn describe_missing_beast() -> Human {
    Human::new(
        Tone::Problem,
        "Couldn't find beast — set BEAST_BIN or install it",
        Some("Then choose Check again."),
    )
}

/// `text` without terminal colour codes, which `beast`'s log lines carry on stderr.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        }
    }
    out
}

/// The message `beast` printed for a failure: its last `beast: ...` line, or the
/// last line there is.
fn first_error(err: &str) -> Option<String> {
    let line = err
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("beast: "))
        .or_else(|| err.lines().rev().find(|line| !line.trim().is_empty()))?;
    let line = ["invalid input: ", "permission denied: ", "conflict: "]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        .unwrap_or(line);
    Some(line.chars().take(240).collect())
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn json_of(out: &str) -> Option<serde_json::Value> {
    serde_json::from_str(out.trim()).ok()
}

/// The length of the JSON array `out` is, or of `key` inside the JSON object it is.
fn json_len(out: &str, key: Option<&str>) -> Option<usize> {
    let value = json_of(out)?;
    let value = match key {
        Some(key) => value.get(key)?.clone(),
        None => value,
    };
    value.as_array().map(Vec::len)
}

fn line_with<'a>(out: &'a str, start: &str) -> Option<&'a str> {
    out.lines().find_map(|line| line.strip_prefix(start))
}

/// How a `beast` process that ran a tool ended, in a sentence for the person.
/// `key` is the id of the mode that ran (see `tools`), or `more:<command>` for a
/// command without a page. The exit code is what decides: 0 is the command's
/// good answer, 1 is its "not clean" answer where it has one, and anything else
/// is a refusal whose message is quoted. The raw output stays under Show details.
#[must_use]
pub fn describe_tool(key: &str, output: &Output) -> Human {
    if output.launch_error.is_some() {
        return Human::new(
            Tone::Problem,
            "Couldn't start beast",
            Some("Show details has the reason. Check that the file still exists and can run."),
        );
    }
    if output.cancelled() {
        return Human::new(
            Tone::Caution,
            "Stopped: you cancelled it",
            Some("Nothing more will happen. Run it again when you are ready."),
        );
    }
    let (out, err) = (strip_ansi(&output.stdout), strip_ansi(&output.stderr));
    let (out, err) = (out.trim(), err.trim());
    match (output.status, output.signal) {
        (Some(0), None) => tool_done(key, out),
        (Some(1), None) => tool_exit_one(key, out, err),
        (Some(code), None) => tool_refused(key, code, err),
        _ => Human::new(
            Tone::Problem,
            "beast stopped unexpectedly",
            Some("Show details has what it printed."),
        ),
    }
}

fn good(headline: &str, hint: Option<&str>) -> Human {
    Human::new(Tone::Good, headline, hint)
}

fn caution(headline: &str, hint: Option<&str>) -> Human {
    Human::new(Tone::Caution, headline, hint)
}

fn problem(headline: &str, hint: Option<&str>) -> Human {
    Human::new(Tone::Problem, headline, hint)
}

/// A list that was printed as lines, with `skip` marking the lines that are notes.
fn listed(out: &str, skip: impl Fn(&str) -> bool) -> Vec<&str> {
    out.lines().map(str::trim).filter(|line| !line.is_empty() && !skip(line)).collect()
}

/// Exit 0.
fn tool_done(key: &str, out: &str) -> Human {
    let first = |line: &str| line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    match key {
        "code-search" => {
            // A result starts with `path:line`; the line above them explains the ranking.
            let hits = listed(out, |line| {
                !line
                    .split_whitespace()
                    .next()
                    .and_then(|place| place.rsplit_once(':'))
                    .is_some_and(|(_, number)| number.parse::<u32>().is_ok())
            });
            match hits.first() {
                None => caution(
                    "Nothing matched those words",
                    Some("Try other words from names or comments."),
                ),
                Some(best) => good(
                    &format!("Found {}", count(hits.len(), "likely place", "likely places")),
                    Some(&format!("Best match: {}", first(best))),
                ),
            }
        }
        "impact" => match json_len(out, None) {
            Some(0) => good(
                "No other file is affected",
                Some("Nothing imports that file, as far as the index can tell."),
            ),
            Some(n) => {
                good(&format!("A change there can affect {}", count(n, "file", "files")), None)
            }
            None => unreadable(),
        },
        "importers" => match json_len(out, None) {
            Some(0) => good("No file imports it", None),
            Some(n) => good(&format!("{} import it", count(n, "file", "files")), None),
            None => unreadable(),
        },
        "definitions" => match json_len(out, None) {
            Some(0) => caution("No definition has that name", Some("Names are matched exactly.")),
            Some(n) => good(&format!("Defined in {}", count(n, "place", "places")), None),
            None => unreadable(),
        },
        "cycles" => match json_len(out, None) {
            Some(0) => good("No import cycles", None),
            Some(n) => {
                caution(&format!("Found {}", count(n, "import cycle", "import cycles")), None)
            }
            None => unreadable(),
        },
        "tests-for" => {
            let tests = listed(out, |line| line.starts_with("note:"));
            if tests.is_empty() {
                caution(
                    "No test is known to be affected",
                    Some("The index goes by names. Run the whole suite to be sure."),
                )
            } else {
                good(&format!("{} may be affected", count(tests.len(), "test", "tests")), None)
            }
        }
        "callers" => {
            let calls = listed(out, |_| false);
            if calls.is_empty() {
                caution("No call to that name is recorded", Some("The match is by name only."))
            } else {
                good(&format!("Called from {}", count(calls.len(), "place", "places")), None)
            }
        }
        "genome-snapshot" => {
            let value = json_of(out).unwrap_or_default();
            let number =
                |key: &str| value.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0);
            good(
                &format!(
                    "Baseline saved: {}, {}",
                    count(number("crates") as usize, "crate", "crates"),
                    count(number("edges") as usize, "dependency", "dependencies")
                ),
                Some("Written to .beast/genome.json. Check for drift to compare against it later."),
            )
        }
        "genome-drift" => good("No drift: the crates depend on each other as before", None),
        "merge" if out.contains("clean and verified") => {
            good("Clean merge, and the merged files passed the check", Some(MERGE_NOTE))
        }
        "merge" => good("Clean merge: no conflicts", Some(MERGE_NOTE)),
        "conflicts" => {
            let applied = out.lines().filter(|line| line.contains(": applies")).count();
            good(
                &format!("The {} apply together", count(applied, "diff", "diffs")),
                Some("They touch different code. Applying cleanly is a text check, not a build."),
            )
        }
        "intent" => {
            let value = json_of(out).unwrap_or_default();
            let versions = value.get("versions").and_then(|v| v.as_array()).map_or(0, Vec::len);
            let outside = value
                .pointer("/drift/outside_the_instructions")
                .and_then(|v| v.as_array())
                .map_or(0, Vec::len);
            let headline = format!(
                "The task has {}",
                count(versions, "requirement version", "requirement versions")
            );
            if outside > 0 {
                caution(
                    &format!(
                        "{headline}; {} no instruction points at",
                        count(outside, "changed file", "changed files")
                    ),
                    Some("Show details lists them. This is advice, not a check."),
                )
            } else {
                good(&headline, Some("No changed file lies outside what the instructions name."))
            }
        }
        "intent-diff" => {
            good("Compared the two versions", Some("Show details lists what was added or removed."))
        }
        "review" => {
            let value = json_of(out).unwrap_or_default();
            let files = value.get("files").and_then(|v| v.as_array()).map_or(0, Vec::len);
            if files == 0 {
                good("Nothing to review", Some("There is no change to look at."))
            } else {
                good(
                    &format!(
                        "No problem found in {}",
                        count(files, "changed file", "changed files")
                    ),
                    None,
                )
            }
        }
        "compete" => {
            let verified = out.lines().filter(|line| line.contains(": verified")).count();
            let total = out.lines().filter(|line| line.starts_with("- ")).count();
            match line_with(out, "winner: ") {
                Some(name) => good(
                    &format!("{name} came out on top"),
                    Some(&format!("{verified} of {total} passed the test command. Nothing was applied to your files.")),
                ),
                None => caution("Finished, with no winner", Some("Show details has each candidate.")),
            }
        }
        "bisect" => match line_with(out, "first bad commit: ") {
            Some(commit) => good(
                &format!("The first bad commit is {commit}"),
                Some("Show details lists every commit that was tested."),
            ),
            None => caution(
                "Finished, with no single commit named",
                Some("Show details has what was tested."),
            ),
        },
        "tasks-plan" => {
            let summary = out.lines().next().unwrap_or("The graph is valid");
            match line_with(out, "cannot run here: ") {
                Some(reason) => caution(
                    "The graph is valid but cannot run here",
                    Some(&reason.chars().take(200).collect::<String>()),
                ),
                None => good("The graph is valid", Some(summary)),
            }
        }
        "tasks-run" => good("Every task ended done", None),
        "tasks-status" => good("Read the task graph's status", out.lines().next()),
        "tasks-list" => match json_len(out, None) {
            Some(0) => good("No tasks recorded yet", None),
            Some(n) => good(&format!("{} recorded", count(n, "task", "tasks")), None),
            None => unreadable(),
        },
        "workers-list" => match json_len(out, Some("workers")) {
            Some(0) => {
                good("No workers registered", Some("Register one on the Register a worker tab."))
            }
            Some(n) => good(&format!("{} registered", count(n, "worker", "workers")), None),
            None => unreadable(),
        },
        "workers-jobs" => match json_len(out, Some("jobs")) {
            Some(0) => good("No jobs were sent to workers", None),
            Some(n) => good(&format!("{} sent to workers", count(n, "job was", "jobs were")), None),
            None => unreadable(),
        },
        "workers-serve" => good("The worker stopped", None),
        "workers-register" => {
            let value = json_of(out).unwrap_or_default();
            let text = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or("?");
            good("Worker registered", Some(&format!("{} at {}", text("id"), text("addr"))))
        }
        "workers-cancel" => {
            let value = json_of(out).unwrap_or_default();
            let text = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or("?");
            good(
                &format!("Job {} was cancelled", text("id")),
                Some(&format!(
                    "{} stopped it and killed the process group of its command. A descendant that left the group survives.",
                    text("worker_id")
                )),
            )
        }
        "workers-apply" => {
            let value = json_of(out).unwrap_or_default();
            let files: Vec<&str> = value
                .get("files")
                .and_then(|v| v.as_array())
                .map(|files| files.iter().filter_map(|file| file.as_str()).collect())
                .unwrap_or_default();
            good(
                &format!("Applied the diff to {}", count(files.len(), "file", "files")),
                Some(&format!(
                    "Changed in your workspace: {}. Hooks were not run.",
                    files.iter().take(5).copied().collect::<Vec<_>>().join(", ")
                )),
            )
        }
        "workers-remove" => good(
            "Worker forgotten",
            Some("It is out of this workspace's registry. The worker itself keeps running."),
        ),
        "workers-submit" => {
            let value = json_of(out).unwrap_or_default();
            let place = value.get("result_dir").and_then(|v| v.as_str());
            good(
                "The worker's verdict is verified",
                Some(&place.map_or_else(
                    || "The result is under .beast/dist/results/.".to_string(),
                    |dir| {
                        format!("The result is in {dir}. The diff was not applied to your files.")
                    },
                )),
            )
        }
        "bench-run" | "bench-compare" => {
            match out.lines().find(|line| line.starts_with("pass rate")) {
                Some(rate) => {
                    let failed = key == "bench-run" && !rate.contains(" 0 failed");
                    let headline = rate.split(';').next().unwrap_or(rate);
                    let headline = format!("P{}", &headline[1..]);
                    if failed {
                        caution(&headline, Some("A suite can include a task that is meant to fail. Show details has each task."))
                    } else {
                        good(
                            &headline,
                            Some("Local suites only: this is not an outside benchmark score."),
                        )
                    }
                }
                None => caution(
                    "Finished, with no pass rate printed",
                    Some("Show details has the output."),
                ),
            }
        }
        "debug-script" => good("The script ran to the end", None),
        "debug" => {
            let value = json_of(out).unwrap_or_default();
            let length = |key: &str| value.get(key).and_then(|v| v.as_array()).map_or(0, Vec::len);
            let (unmet, errors) = (length("unmet_checks"), length("last_tool_errors"));
            let verdict = value.get("verdict").and_then(|v| v.as_str()).unwrap_or("unknown");
            let headline = format!("The session ended with the verdict {verdict}");
            let hint = format!(
                "{}, {}.",
                count(unmet, "check was not met", "checks were not met"),
                count(errors, "tool error", "tool errors")
            );
            if unmet + errors > 0 {
                caution(&headline, Some(&hint))
            } else {
                good(&headline, Some(&hint))
            }
        }
        "sbom" => match json_len(out, Some("components")) {
            Some(n) => good(
                &format!("The bill of materials lists {}", count(n, "package", "packages")),
                None,
            ),
            None => unreadable(),
        },
        "package" => {
            let value = json_of(out).unwrap_or_default();
            let files = value.get("files").and_then(|v| v.as_array()).map_or(0, Vec::len);
            let hint = value.get("directory").and_then(|v| v.as_str()).map(|d| format!("In {d}"));
            good(&format!("Wrote {}", count(files, "file", "files")), hint.as_deref())
        }
        "package-verify" => match json_len(out, Some("verified")) {
            Some(n) => {
                good(&format!("All {} match their checksums", count(n, "file", "files")), None)
            }
            None => unreadable(),
        },
        "ext-list" => {
            let manifests = json_len(out, Some("manifests")).unwrap_or(0);
            let keys = json_len(out, Some("trusted_keys")).unwrap_or(0);
            good(
                &format!(
                    "{}, {}",
                    count(manifests, "manifest", "manifests"),
                    count(keys, "trusted key", "trusted keys")
                ),
                None,
            )
        }
        "ext-verify" => good("The signature is good and trusted", None),
        "lessons-list" | "lessons-find" => match json_len(out, None) {
            Some(0) => good("No lessons", None),
            Some(n) => good(&count(n, "lesson", "lessons"), None),
            None => unreadable(),
        },
        "lessons-add" => {
            let value = json_of(out).unwrap_or_default();
            let word = value.get("signature").and_then(|v| v.as_str()).unwrap_or("its key word");
            good(
                "Lesson saved",
                Some(&format!("Tasks that mention \"{word}\" will get it in their context.")),
            )
        }
        other => {
            let command = other.strip_prefix("more:").unwrap_or(other);
            good(&format!("beast {command} finished"), Some("Show details has what it printed."))
        }
    }
}

const MERGE_NOTE: &str =
    "Your checkout was not touched. The diff to apply is under Show details. A clean merge is not proof the code builds.";

fn unreadable() -> Human {
    caution(
        "Finished, but the answer was not in the form expected",
        Some("Show details has what beast printed."),
    )
}

/// Exit 1: for these commands it is an answer, not a crash.
fn tool_exit_one(key: &str, out: &str, err: &str) -> Human {
    match key {
        "merge" => {
            if let Some(conflicts) = out.lines().find_map(|line| {
                line.split_once(" conflict(s)")
                    .and_then(|(head, _)| head.rsplit(' ').next())
                    .filter(|n| n.parse::<u32>().is_ok())
            }) {
                problem(
                    &format!("{conflicts} conflict(s): both sides changed the same code"),
                    Some("Show details names each file and function. Nothing was changed in your checkout."),
                )
            } else if out.contains("merged tree check: failed") {
                problem(
                    "No conflicts, but the merged files failed the check",
                    Some("Show details has the command's output."),
                )
            } else if out.contains("merged tree check: unchecked") {
                caution(
                    "No conflicts, but nothing could check the merged files",
                    Some("Give a test command, or add contracts under contracts/protected."),
                )
            } else {
                problem(
                    "The merge did not finish clean",
                    Some("Show details has what beast printed."),
                )
            }
        }
        "conflicts" => {
            if let Some(line) = out.lines().find(|line| line.contains("does not apply")) {
                problem(
                    "A diff does not apply after the earlier ones",
                    Some(line.trim_start_matches("- ")),
                )
            } else if let Some(line) = line_with(out, "overlap: ") {
                problem("Two diffs change the same code", Some(line))
            } else {
                problem("The diffs do not combine cleanly", Some("Show details says why."))
            }
        }
        "review" => {
            let value = json_of(out).unwrap_or_default();
            let found: Vec<&str> = [
                ("protected_paths", "protected paths"),
                ("weakened_tests", "weakened tests"),
                ("boundary_violations", "crate boundaries"),
                ("added_stubs", "stubs"),
                ("hardcoded_test_values", "hard-coded test values"),
            ]
            .iter()
            .filter(|(key, _)| {
                value.get(key).and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty())
            })
            .map(|(_, name)| *name)
            .collect();
            problem(
                "The change has a blocking problem",
                Some(&if found.is_empty() {
                    "Show details says which.".to_string()
                } else {
                    format!("It touches: {}.", found.join(", "))
                }),
            )
        }
        "compete" => problem(
            "No candidate passed the test command",
            Some("Show details has each candidate's result. Nothing was applied to your files."),
        ),
        "bisect" => caution(
            "No single breaking commit was found",
            Some(
                out.lines()
                    .find(|line| line.starts_with("the "))
                    .unwrap_or("Show details says why."),
            ),
        ),
        "genome-drift" => problem(
            &format!(
                "Drift: {}",
                line_with(out, "genome: drift, ").unwrap_or("the crate graph changed")
            ),
            Some("Show details lists each added or removed dependency."),
        ),
        "tasks-run" => {
            problem("Not every task ended done", Some("Show details has each task's state."))
        }
        "debug-script" => problem(
            "The script stopped at a failing line",
            Some(
                out.lines()
                    .find(|line| line.starts_with("[FAILED]"))
                    .unwrap_or("Show details says which."),
            ),
        ),
        "ext-verify" => {
            let state = json_of(out)
                .and_then(|v| v.get("state").and_then(|s| s.as_str().map(String::from)));
            problem(
                &format!(
                    "Not trusted: the manifest is {}",
                    state.as_deref().unwrap_or("not verified")
                ),
                Some("A manifest needs a good signature from a key in the trust list."),
            )
        }
        "package-verify" => {
            problem("A file does not match its checksum", Some("Show details names it."))
        }
        "bench-run" => {
            caution("A run failed, as you asked to be told", Some("Show details has each task."))
        }
        "workers-submit" => {
            let value = json_of(out).unwrap_or_default();
            if value.get("timed_out").and_then(serde_json::Value::as_bool) == Some(true) {
                return problem(
                    "The worker stopped the job at its time limit",
                    Some("A command ran past its max_seconds and was killed. Show details has the report. Nothing was applied to your files."),
                );
            }
            let verdict = value.get("verdict").and_then(|s| s.as_str().map(String::from));
            problem(
                &format!(
                    "The worker's verdict is {}",
                    verdict.as_deref().unwrap_or("not verified")
                ),
                Some("Show details has the report. Nothing was applied to your files."),
            )
        }
        _ => problem(
            "beast reported a problem",
            Some(&first_error(err).unwrap_or_else(|| "Show details has what it printed.".into())),
        ),
    }
}

/// Exit 2 and up: beast refused or could not do it. Its own message is the hint.
fn tool_refused(key: &str, code: i32, err: &str) -> Human {
    let message = first_error(err);
    if key == "genome-snapshot" && err.contains("already holds a baseline") {
        return caution(
            "A baseline already exists",
            Some("Tick \"Replace the existing baseline\" to overwrite it, or check for drift instead."),
        );
    }
    let headline = match code {
        2 => "beast could not use what was entered".to_string(),
        3 => "A safety rule refused it".to_string(),
        _ => format!("beast stopped with exit {code}"),
    };
    problem(&headline, Some(&message.unwrap_or_else(|| "Show details has what it printed.".into())))
}

/// One or two words for a session's stored status, for the list.
#[must_use]
pub fn status_word(status: &str) -> &str {
    match status {
        "running" | "pending" => "Working",
        "verified" => "Passed",
        "unverified" => "Not checked",
        "rejected" => "Check failed",
        "blocked" => "Blocked",
        "failed" => "Failed",
        "budget_exhausted" => "Out of budget",
        "interrupted" => "Stopped",
        other => other,
    }
}

/// What the window shows in place of an empty page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Welcome {
    /// No folder has been chosen yet.
    ChooseFolder,
    /// A folder is open, and nothing has run in it.
    FirstTask,
}

/// The WCAG contrast ratio of two sRGB colours, from 1 (identical) to 21.
#[must_use]
pub fn contrast_ratio(a: [u8; 3], b: [u8; 3]) -> f64 {
    fn luminance([r, g, b]: [u8; 3]) -> f64 {
        let linear = |value: u8| {
            let c = f64::from(value) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// The files a session changed, and the diff of the one that is selected.
#[derive(Clone, Debug, Default)]
pub struct Changes {
    pub files: Vec<Changed>,
    pub selected: Option<String>,
    pub diff: Option<Diff>,
    /// The diff as git printed it, for Copy diff.
    pub raw: String,
    /// Why there is no diff to show, when there is not.
    pub note: Option<String>,
}

/// What one run of a tool shows: the command, its output so far, and, once it
/// ended, the sentence for it.
#[derive(Clone, Debug)]
pub struct ToolRun {
    /// The mode id, or `more:<command>`.
    pub key: String,
    /// What the top bar calls it while it runs: the tool's title, or `beast <command>`.
    pub label: String,
    /// The command line, for the details.
    pub command: String,
    pub text: String,
    pub human: Option<Human>,
}

impl ToolRun {
    #[must_use]
    pub fn running(&self) -> bool {
        self.human.is_none()
    }
}

/// What the Changes panel asks `git` for. It runs on its own thread.
enum GitWork {
    /// The branch, `git status`, and the diff of `wanted` (or of the first changed file).
    Refresh { edited: Vec<String>, wanted: Option<String> },
    /// The diff of one file of the list.
    Diff { path: String, state: ChangeState },
}

/// A diff as the panel shows it, or why there is none.
struct Shown {
    diff: Option<Diff>,
    raw: String,
    note: Option<String>,
}

enum GitBody {
    Refresh {
        branch: Option<String>,
        files: Vec<Changed>,
        note: Option<String>,
        picked: Option<(String, Shown)>,
    },
    Diff {
        path: String,
        shown: Shown,
    },
}

/// A thread's answer. It is used only when `generation` and `workspace` are still the model's.
struct GitReply {
    generation: u64,
    workspace: PathBuf,
    body: GitBody,
}

/// The diff of `path`, read with `git`.
fn read_diff(git: &Git, workspace: &Path, path: &str, state: ChangeState) -> Shown {
    let mut shown = Shown { diff: None, raw: String::new(), note: None };
    match state {
        ChangeState::Unknown => {}
        ChangeState::Unchanged => {
            shown.note = Some("Git sees no difference from the last commit.".into());
        }
        state => match git.diff(workspace, path, state == ChangeState::Untracked) {
            Ok(text) if !text.trim().is_empty() => {
                shown.diff = Some(parse_diff(&text));
                shown.raw = text;
            }
            Ok(_) => shown.note = Some("Git printed no difference.".into()),
            Err(error) => shown.note = Some(format!("git diff failed: {error}")),
        },
    }
    shown
}

/// Everything the Changes panel needs from `git`. Runs on a thread, never on the window's.
fn run_git(git: &Git, workspace: &Path, work: GitWork) -> GitBody {
    match work {
        GitWork::Diff { path, state } => {
            let shown = read_diff(git, workspace, &path, state);
            GitBody::Diff { path, shown }
        }
        GitWork::Refresh { edited, wanted } => {
            let branch = git.branch(workspace);
            let status =
                git.status(workspace).map(|text| parse_status(&text, &git.prefix(workspace)));
            let files = changed_files(&edited, status.as_deref().ok());
            let note = status.err().map(|failure| match failure {
                Failure::Other(_) => {
                    "This folder is not a git repository, so there is no diff to show.".to_string()
                }
                stopped => format!("There is no diff to show: {stopped}."),
            });
            let kept = wanted.filter(|path| files.iter().any(|file| &file.path == path));
            // With nothing picked, show the first file git sees a difference in.
            let first = files
                .iter()
                .find(|file| !matches!(file.state, ChangeState::Unchanged | ChangeState::Unknown))
                .map(|file| file.path.clone());
            let picked = kept.or(first).and_then(|path| {
                let state = files.iter().find(|file| file.path == path)?.state;
                let shown = read_diff(git, workspace, &path, state);
                Some((path, shown))
            });
            GitBody::Refresh { branch, files, note, picked }
        }
    }
}

pub struct Model {
    pub workspace: PathBuf,
    /// The text box; it becomes `workspace` when applied.
    pub workspace_text: String,
    pub located: Located,
    pub records: Vec<Record>,
    pub subscription_status: String,
    pub subscriptions_unavailable: bool,
    pub subscription_output: String,
    pub task_text: String,
    pub provider: String,
    pub run_output: String,
    pub connect_output: String,
    pub tab: Tab,
    pub sessions: Vec<SessionRow>,
    pub sessions_note: Option<String>,
    pub selected_session: Option<String>,
    pub watch: Option<Watch>,
    pub watch_note: Option<String>,
    /// What the folder picker or the remembered workspace last had to say.
    pub workspace_message: Option<String>,
    /// The first line of each session's task, by session id, for the sidebar.
    pub titles: HashMap<String, String>,
    /// The git branch of the workspace, when it is a repository.
    pub branch: Option<String>,
    pub changes: Changes,
    /// The task just sent, shown as the user's message until its session exists.
    pub pending_task: Option<String>,
    /// What the last finished run's process says in plain words, when its exit was not ordinary.
    pub run_status: Option<Human>,
    /// The tool page that replaces the conversation, when one is open.
    pub open: Option<Open>,
    /// Which mode of the open tool is selected.
    pub tool_mode: usize,
    /// Why the last Run was refused, or what the file dialog said.
    pub tool_note: Option<String>,
    /// The free-text arguments line of a command from More commands.
    pub more_args: String,
    /// `beast <command> --help`, by command, once read.
    pub more_help: HashMap<String, String>,
    /// Every command `beast --help` lists, once read.
    pub commands: Vec<Command>,
    pub commands_note: Option<String>,
    /// The latest tool run, shown on the page of the tool that ran it.
    pub tool_run: Option<ToolRun>,
    /// The tool's own process. A task (`job`) and a tool run side by side, and
    /// each is stopped on its own.
    tool_job: Option<Job>,
    /// The shared secret of the running tool, kept only to cut it out of any
    /// output that echoes it. Never written anywhere.
    tool_secret: Option<String>,
    /// The latest run of a tool that runs until it is stopped (`workers serve`).
    pub serve_run: Option<ToolRun>,
    /// Its own process slot, beside the tool's: a worker that is listening does
    /// not stop a register or a send from running in the window.
    serve_job: Option<Job>,
    /// [`Self::tool_secret`] for the serve slot.
    serve_secret: Option<String>,
    /// False while the folder is only the current directory, which nobody picked.
    folder_chosen: bool,
    /// Whether a task has been run from this window.
    ran: bool,
    /// How many events the Changes panel last looked at, or `usize::MAX` to look again.
    git_seen: usize,
    git_checked: Option<Instant>,
    git_tx: Sender<GitReply>,
    git_rx: Receiver<GitReply>,
    /// Bumped when what `git` was asked is no longer what is on screen; an older answer is dropped.
    git_generation: u64,
    /// Raised, with the generation, when the `git` calls in flight are no longer
    /// wanted: they are killed instead of running on. Each call holds the flag
    /// that was current when it was asked.
    git_cancel: Arc<AtomicBool>,
    /// Where a test puts a stand-in `git` first on the commands' `PATH`.
    #[cfg(test)]
    git_path: Option<PathBuf>,
    git_inflight: usize,
    git_refreshing: bool,
    /// A refresh was asked for while one ran: run it when that one is back.
    git_pending: bool,
    /// What was typed into each tool form, by mode id.
    forms: HashMap<&'static str, Vec<String>>,
    /// The field a file dialog was opened for: its mode id and index.
    field_target: Option<(&'static str, usize)>,
    commands_job: Option<Job>,
    help_job: Option<(String, Job)>,
    picker: Picker,
    /// Where the last workspace is kept, or `None` to remember nothing.
    config_dir: Option<PathBuf>,
    /// The task (`beast run`). Stop ends it and nothing else but the subscriptions read.
    job: Option<Job>,
    /// `beast connect`, in a slot of its own beside the task, with the id it signs in.
    connect_job: Option<(String, Job)>,
    /// The subscriptions read, in a slot of its own: a workspace change starts a
    /// new read and must not stop the task that is running.
    subscriptions_job: Option<Job>,
    /// The folder the running task was started in.
    task_workspace: Option<PathBuf>,
    /// Session ids that existed when a run started, so the run's own session can be found.
    before_run: Option<Vec<String>>,
    auto_selected: bool,
    last_refresh: Option<Instant>,
    started: bool,
}

impl Model {
    #[must_use]
    pub fn new(workspace: PathBuf, located: Located) -> Self {
        let (git_tx, git_rx) = channel();
        Self {
            workspace_text: workspace.display().to_string(),
            workspace,
            located,
            records: Vec::new(),
            subscription_status: "Subscriptions have not been read yet.".into(),
            subscriptions_unavailable: false,
            subscription_output: String::new(),
            task_text: String::new(),
            provider: MOCK.into(),
            run_output: "No run yet. The JSON from beast run --json will show here.".into(),
            connect_output: "No connect yet. stdout and stderr from beast connect will show here."
                .into(),
            tab: Tab::Run,
            sessions: Vec::new(),
            sessions_note: None,
            selected_session: None,
            watch: None,
            watch_note: None,
            workspace_message: None,
            titles: HashMap::new(),
            branch: None,
            changes: Changes::default(),
            pending_task: None,
            git_seen: usize::MAX,
            git_checked: None,
            git_tx,
            git_rx,
            git_generation: 0,
            git_cancel: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            git_path: None,
            git_inflight: 0,
            git_refreshing: false,
            git_pending: false,
            run_status: None,
            open: None,
            tool_mode: 0,
            tool_note: None,
            more_args: String::new(),
            more_help: HashMap::new(),
            commands: Vec::new(),
            commands_note: None,
            tool_run: None,
            tool_job: None,
            tool_secret: None,
            serve_run: None,
            serve_job: None,
            serve_secret: None,
            forms: HashMap::new(),
            field_target: None,
            commands_job: None,
            help_job: None,
            folder_chosen: true,
            ran: false,
            picker: Picker::default(),
            config_dir: None,
            job: None,
            connect_job: None,
            before_run: None,
            subscriptions_job: None,
            task_workspace: None,
            auto_selected: false,
            last_refresh: None,
            started: false,
        }
    }

    /// Mark the starting folder as nobody's choice (the current directory), so
    /// the window welcomes the person and does not remember it.
    #[must_use]
    pub fn folder_unchosen(mut self) -> Self {
        self.folder_chosen = false;
        self
    }

    /// What to show in place of an empty page, if anything.
    #[must_use]
    pub fn welcome(&self) -> Option<Welcome> {
        if !self.folder_chosen {
            Some(Welcome::ChooseFolder)
        } else if self.sessions.is_empty() && !self.ran {
            Some(Welcome::FirstTask)
        } else {
            None
        }
    }

    /// Remember each workspace that is opened in `dir` (see [`remember`]).
    #[must_use]
    pub fn remembering(mut self, dir: Option<PathBuf>) -> Self {
        self.config_dir = dir;
        self
    }

    #[must_use]
    pub fn beast(&self) -> Option<&std::path::Path> {
        self.located.path.as_deref()
    }

    /// Read subscriptions once when `beast` is there. Later calls do nothing.
    pub fn start(&mut self) {
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        if self.beast().is_some() {
            self.load_subscriptions();
            self.load_commands();
        }
        self.refresh_sessions();
        if self.folder_chosen {
            self.remember();
        }
        self.git_stale();
    }

    /// Keep the current workspace for the next launch, when it is a directory.
    fn remember(&mut self) {
        let Some(dir) = &self.config_dir else { return };
        let Ok(workspace) = self.workspace.canonicalize() else { return };
        if !workspace.is_dir() {
            return;
        }
        if let Err(error) = remember::save(dir, &workspace) {
            self.workspace_message = Some(format!("The workspace was not remembered: {error}"));
        }
    }

    /// Look for `beast` again. Reads the filesystem and `PATH` the app was started with.
    pub fn check_again(&mut self) {
        self.located = crate::locate::locate();
        if self.beast().is_none() {
            self.records.clear();
            self.subscriptions_unavailable = false;
            self.subscription_status = "beast is still not on this machine.".into();
            self.subscription_output.clear();
        } else {
            self.load_subscriptions();
            self.load_commands();
        }
    }

    /// Use the text in `workspace_text` as the workspace.
    pub fn apply_workspace(&mut self) {
        let path = PathBuf::from(self.workspace_text.trim());
        let was_chosen = std::mem::replace(&mut self.folder_chosen, true);
        if path == self.workspace {
            if !was_chosen {
                self.remember();
            }
            return;
        }
        self.workspace = path;
        self.selected_session = None;
        self.watch = None;
        self.watch_note = None;
        self.auto_selected = false;
        self.sessions.clear();
        self.titles.clear();
        self.pending_task = None;
        // A task that goes on runs in the old folder: its session is not looked for here.
        self.before_run = None;
        self.tool_run = None;
        self.changes = Changes::default();
        self.git_stale();
        self.refresh_sessions();
        self.remember();
        if self.beast().is_some() {
            self.load_subscriptions();
        } else {
            self.subscription_status =
                "Workspace set. Subscriptions wait until the beast binary is available.".into();
        }
    }

    /// Open the folder dialog, starting in the current workspace.
    pub fn browse(&mut self) {
        self.workspace_message = None;
        self.picker.open(&self.workspace);
    }

    #[must_use]
    pub fn browsing(&self) -> bool {
        self.picker.is_open()
    }

    /// Show a tool's page in place of the conversation.
    pub fn open_tool(&mut self, open: Open) {
        self.tool_mode = 0;
        self.tool_note = None;
        if let Open::More(name) = &open {
            self.load_help(name);
        }
        self.open = Some(open);
    }

    /// Read `beast --help` for the list of commands. The reads of `--help` run
    /// beside the main job, so a task that is running is not stopped by them.
    pub fn load_commands(&mut self) {
        let Some(binary) = self.located.path.clone() else { return };
        self.commands_note = None;
        self.commands_job = Some(Job::spawn(&binary, &["--help".to_string()], &self.workspace));
    }

    /// Read `beast <command> --help` unless it is read already.
    fn load_help(&mut self, name: &str) {
        let Some(binary) = self.located.path.clone() else { return };
        if self.more_help.contains_key(name) {
            return;
        }
        let args = [name.to_string(), "--help".to_string()];
        self.help_job = Some((name.to_string(), Job::spawn(&binary, &args, &self.workspace)));
    }

    fn poll_probes(&mut self) {
        if self.commands_job.as_ref().is_some_and(Job::is_finished) {
            if let Some(job) = self.commands_job.take() {
                let output = job.snapshot();
                self.commands = tools::parse_commands(&output.stdout);
                if self.commands.is_empty() {
                    self.commands_note = Some(
                        "beast --help did not list any commands, so More commands is empty.".into(),
                    );
                }
            }
        }
        if self.help_job.as_ref().is_some_and(|(_, job)| job.is_finished()) {
            if let Some((name, job)) = self.help_job.take() {
                let output = job.snapshot();
                let text = strip_ansi(&format!("{}\n{}", output.stdout, output.stderr));
                self.more_help.insert(name, text.trim().to_string());
            }
        }
    }

    /// The commands with no curated page, for the More commands group.
    #[must_use]
    pub fn more_commands(&self) -> Vec<Command> {
        tools::fallback_commands(&self.commands)
    }

    /// What is typed into the form of `mode`, created with its defaults.
    pub fn form(&mut self, mode: &'static Mode) -> &mut Vec<String> {
        let open_session = self.selected_session.clone();
        self.forms.entry(mode.id).or_insert_with(|| tools::defaults(mode, open_session.as_deref()))
    }

    /// Why Run is off for a tool, or `None` when it may run.
    #[must_use]
    pub fn tool_block_reason(&self) -> Option<String> {
        self.slot_block_reason(false)
    }

    /// Why Run is off for a tool in the tool slot (`long` false) or in the slot of
    /// a tool that runs until stopped (`long` true), or `None` when it may run.
    #[must_use]
    pub fn slot_block_reason(&self, long: bool) -> Option<String> {
        if self.beast().is_none() {
            return Some("This needs the beast binary.".into());
        }
        let (busy, what) = if long {
            (self.serve_job.is_some(), "The worker is already running. Press Stop to end it.")
        } else {
            (
                self.tool_job.is_some(),
                "A tool is already running. Wait for it to finish, or press Stop.",
            )
        };
        busy.then(|| what.into())
    }

    /// Run the command a tool form builds. A form that is not filled in is not run.
    pub fn run_tool(&mut self, mode: &'static Mode) {
        if self.slot_block_reason(mode.long).is_some() {
            return;
        }
        let values = self.form(mode).clone();
        match tools::argv(&self.workspace, mode, &values) {
            Ok(args) => {
                let label = if mode.long {
                    mode.label
                } else {
                    tools::title_of(mode.id).unwrap_or(mode.label)
                };
                self.start_tool(
                    mode.long,
                    mode.id.to_string(),
                    label.to_string(),
                    &args,
                    tools::secret_env(mode, &values),
                );
            }
            Err(note) => self.tool_note = Some(note),
        }
    }

    /// The command a tool form would run now, or `None` while the form is not complete.
    pub fn tool_command(&mut self, mode: &'static Mode) -> Option<String> {
        let values = self.form(mode).clone();
        let args = tools::argv(&self.workspace, mode, &values).ok()?;
        Some(preview(&self.located, &args))
    }

    /// The command the open More commands page would run now.
    #[must_use]
    pub fn more_command(&self) -> Option<String> {
        let Some(Open::More(name)) = &self.open else { return None };
        let words = tools::split_words(&self.more_args).ok()?;
        let mut args = self.global();
        args.push(name.clone());
        args.extend(words);
        Some(preview(&self.located, &args))
    }

    /// Run the open More commands page: the command, then the arguments line.
    pub fn run_more(&mut self) {
        let Some(Open::More(name)) = self.open.clone() else { return };
        if self.tool_block_reason().is_some() {
            return;
        }
        match tools::split_words(&self.more_args) {
            Ok(words) => {
                let mut args = self.global();
                args.push(name.clone());
                args.extend(words);
                self.start_tool(
                    false,
                    format!("more:{name}"),
                    format!("beast {name}"),
                    &args,
                    Vec::new(),
                );
            }
            Err(note) => self.tool_note = Some(note),
        }
    }

    /// Start a tool in its own slot, beside a task that may be running: the serve
    /// slot when `long`, else the tool slot. `env` is given to the child only: it
    /// is not in `args`, so not in the preview or the card.
    fn start_tool(
        &mut self,
        long: bool,
        key: String,
        label: String,
        args: &[String],
        env: Vec<(String, String)>,
    ) {
        let Some(binary) = self.located.path.clone() else { return };
        self.tool_note = None;
        let run = ToolRun {
            key,
            label,
            command: preview(&self.located, args),
            text: "Waiting for beast output…".into(),
            human: None,
        };
        let secret = env.first().map(|(_, value)| value.clone());
        let job = Job::spawn_with_env(&binary, args, &self.workspace, &env);
        if long {
            (self.serve_run, self.serve_secret, self.serve_job) = (Some(run), secret, Some(job));
        } else {
            (self.tool_run, self.tool_secret, self.tool_job) = (Some(run), secret, Some(job));
        }
    }

    /// The name of the tool that is running now, for the top bar.
    #[must_use]
    pub fn running_tool(&self) -> Option<&str> {
        let run = self.tool_run.as_ref().filter(|run| run.running())?;
        self.tool_job.is_some().then_some(run.label.as_str())
    }

    /// The name of the tool that runs until stopped, while it runs, for the top bar.
    #[must_use]
    pub fn running_serve(&self) -> Option<&str> {
        let run = self.serve_run.as_ref().filter(|run| run.running())?;
        self.serve_job.is_some().then_some(run.label.as_str())
    }

    /// Ask the running tool to stop. A task that is running is left alone.
    pub fn cancel_tool(&self) {
        if let Some(job) = &self.tool_job {
            job.cancel();
        }
    }

    /// Ask the running worker to stop. The tool and a task that are running are left alone.
    pub fn cancel_serve(&self) {
        if let Some(job) = &self.serve_job {
            job.cancel();
        }
    }

    /// The latest run of the page with this mode id, whichever slot it ran in.
    #[must_use]
    pub fn run_of(&self, key: &str) -> Option<&ToolRun> {
        [&self.tool_run, &self.serve_run].into_iter().flatten().find(|run| run.key == key)
    }

    /// Open a dialog for a field of a form. Its answer is written into the field.
    pub fn browse_field(&mut self, mode: &'static Mode, index: usize) {
        if self.picker.is_open() {
            return;
        }
        self.tool_note = None;
        self.field_target = Some((mode.id, index));
        match mode.fields.get(index).map(|field| field.kind) {
            Some(tools::Kind::Dir) => self.picker.open(&self.workspace),
            _ => self.picker.open_file(&self.workspace),
        }
    }

    fn fill_field(&mut self, path: &std::path::Path) {
        let Some((id, index)) = self.field_target.take() else { return };
        let Some(mode) = tools::mode_by_id(id) else { return };
        let shown = tools::display_path(&self.workspace, path);
        let kind = mode.fields.get(index).map(|field| field.kind);
        let values = self.form(mode);
        if let Some(value) = values.get_mut(index) {
            if matches!(kind, Some(tools::Kind::Files(_))) && !value.trim().is_empty() {
                value.truncate(value.trim_end().len());
                value.push('\n');
                value.push_str(&shown);
            } else {
                *value = shown;
            }
        }
    }

    fn poll_picker(&mut self) {
        match self.picker.poll() {
            Pick::Waiting => {}
            Pick::Nothing if self.field_target.is_some() => {
                self.tool_note = Some(
                    "No file was chosen. Either the dialog was cancelled, or this desktop has no \
                     file-chooser portal and no zenity to show it. Type the path instead."
                        .into(),
                );
            }
            Pick::Nothing => {
                self.workspace_message = Some(
                    "No folder was chosen. Either the dialog was cancelled, or this desktop has \
                     no file-chooser portal and no zenity to show it. Type the path instead."
                        .into(),
                );
            }
            Pick::File(path) | Pick::Folder(path) if self.field_target.is_some() => {
                self.fill_field(&path);
            }
            Pick::Folder(path) => self.use_folder(path),
            Pick::File(_) => {}
        }
        // A dialog that answered nothing for a form field says so on the form.
        if self.field_target.is_some() && !self.picker.is_open() {
            self.field_target = None;
        }
    }

    /// Make `path` the workspace, as if it had been typed and applied.
    pub fn use_folder(&mut self, path: PathBuf) {
        self.workspace_text = path.display().to_string();
        self.apply_workspace();
    }

    /// The text that says what the process is doing, or `None` when idle.
    #[must_use]
    pub fn activity(&self) -> Option<&'static str> {
        self.job
            .as_ref()
            .map(|_| "Running beast run…")
            .or_else(|| self.connect_job.as_ref().map(|_| "Running beast connect…"))
            .or_else(|| self.subscriptions_job.as_ref().map(|_| "Reading subscriptions…"))
    }

    /// The provider `beast connect` is signing in, while it runs, for the top bar.
    #[must_use]
    pub fn running_connect(&self) -> Option<&str> {
        self.connect_job.as_ref().map(|(id, _)| id.as_str())
    }

    /// Ask the running `beast connect` to stop. The task and a tool that are running are left alone.
    pub fn cancel_connect(&self) {
        if let Some((_, job)) = &self.connect_job {
            job.cancel();
        }
    }

    /// The folder a running task works in, when that is no longer the workspace shown.
    #[must_use]
    pub fn task_elsewhere(&self) -> Option<&Path> {
        self.task_workspace
            .as_deref()
            .filter(|folder| self.running() && *folder != self.workspace.as_path())
    }

    fn global(&self) -> Vec<String> {
        vec!["--workspace".into(), self.workspace.display().to_string()]
    }

    pub fn load_subscriptions(&mut self) {
        if self.beast().is_none() {
            return;
        }
        self.records.clear();
        self.subscriptions_unavailable = false;
        self.subscription_output.clear();
        self.subscription_status = "Reading subscriptions…".into();
        let mut args = self.global();
        args.extend(["subscriptions".into(), "--json".into()]);
        let Some(binary) = self.located.path.clone() else { return };
        if let Some(old) = self.subscriptions_job.take() {
            old.cancel();
        }
        self.subscriptions_job = Some(Job::spawn(&binary, &args, &self.workspace));
    }

    #[must_use]
    pub fn can_connect(&self, id: &str) -> bool {
        self.beast().is_some()
            && self.connect_job.is_none()
            && subscriptions::can_connect(&self.records, id)
    }

    /// Run `beast connect <id>` in its own slot, beside a task that may be
    /// running. Only when beast reports the CLI installed with a login command,
    /// and one connect at a time.
    pub fn connect(&mut self, id: &str) {
        if self.connect_job.is_some() {
            return;
        }
        if !self.can_connect(id) {
            self.connect_output = format!(
                "Connect stays off for {id}. It runs only when beast reports the CLI installed \
                 and a non-empty login_command. This app does not read credential files."
            );
            return;
        }
        self.connect_output = "Waiting for beast output…".into();
        self.tab = Tab::Connect;
        let Some(binary) = self.located.path.clone() else { return };
        let cli_id = self.cli_id(id);
        let mut args = self.global();
        args.extend(["connect".into(), cli_id.clone()]);
        let job = Job::spawn(&binary, &args, &self.workspace);
        self.connect_job = Some((cli_id, job));
    }

    /// Why Run is off, or `None` when it may run.
    #[must_use]
    pub fn run_block_reason(&self) -> Option<String> {
        if self.beast().is_none() {
            return Some("Run needs the beast binary.".into());
        }
        if self.job.is_some() {
            return Some("A task is running. Wait for it to finish, or press Stop.".into());
        }
        if self.task_text.trim().is_empty() {
            return Some("Enter a task to send it.".into());
        }
        subscriptions::run_block_reason(
            &self.records,
            &self.provider,
            self.subscriptions_unavailable,
        )
    }

    fn cli_id(&self, id: &str) -> String {
        if id == MOCK {
            return id.to_string();
        }
        subscriptions::find(&self.records, id).map_or_else(|| id.to_string(), |r| r.id.clone())
    }

    fn run_args(&self) -> Vec<String> {
        let mut args = self.global();
        args.extend([
            "run".into(),
            "--task".into(),
            self.task_text.trim().to_string(),
            "--provider".into(),
            self.cli_id(&self.provider),
            "--json".into(),
        ]);
        args
    }

    /// `beast run --task <task> --provider <id> --json`, followed live in the Session tab.
    pub fn run_task(&mut self) {
        if self.run_block_reason().is_some() {
            return;
        }
        self.before_run = Some(self.sessions.iter().map(|row| row.id.clone()).collect());
        self.task_workspace = Some(self.workspace.clone());
        self.ran = true;
        self.run_status = None;
        let args = self.run_args();
        self.pending_task = Some(self.task_text.trim().to_string());
        self.task_text.clear();
        self.selected_session = None;
        self.watch = None;
        self.run_output = "Waiting for beast output…".into();
        self.tab = Tab::Run;
        if let Some(binary) = self.located.path.clone() {
            self.job = Some(Job::spawn(&binary, &args, &self.workspace));
        }
    }

    /// Whether a task has been sent from this window.
    #[must_use]
    pub fn ran(&self) -> bool {
        self.ran
    }

    /// Whether a `beast run` is going, so the composer shows Stop.
    #[must_use]
    pub fn running(&self) -> bool {
        self.job.is_some()
    }

    /// Start from an empty reply_items. The sessions stay in the list.
    pub fn new_task(&mut self) {
        self.open = None;
        self.selected_session = None;
        self.watch = None;
        self.watch_note = None;
        self.pending_task = None;
        self.run_status = None;
        self.ran = false;
        self.auto_selected = true;
        self.changes = Changes::default();
        self.git_stale();
    }

    /// What is on screen no longer matches what `git` was asked: drop any answer
    /// still on its way, and read again at the next tick.
    fn git_stale(&mut self) {
        self.drop_git_calls();
        self.git_seen = usize::MAX;
    }

    /// The `git` calls in flight are no longer wanted. Their answers are dropped
    /// and the commands they run are killed, so a slow one on a huge repository
    /// does not keep the next call waiting. Calls asked after this are not touched.
    fn drop_git_calls(&mut self) {
        self.git_generation += 1;
        let old = std::mem::replace(&mut self.git_cancel, Arc::new(AtomicBool::new(false)));
        old.store(true, Ordering::SeqCst);
    }

    /// Ask for the branch, `git status` and the selected diff. `git` runs on its
    /// own thread; [`Model::tick`] applies the answer when it arrives. A second
    /// request while one is running waits for it instead of starting another.
    pub fn refresh_git(&mut self) {
        self.git_checked = Some(Instant::now());
        if self.git_refreshing {
            self.git_pending = true;
            return;
        }
        let edited = self.watch.as_ref().map(|w| edited_paths(&w.events)).unwrap_or_default();
        let wanted = self.changes.selected.clone();
        self.spawn_git(GitWork::Refresh { edited, wanted });
    }

    fn spawn_git(&mut self, work: GitWork) {
        if matches!(work, GitWork::Refresh { .. }) {
            self.git_refreshing = true;
        }
        self.git_inflight += 1;
        let (workspace, generation) = (self.workspace.clone(), self.git_generation);
        // One deadline for all the commands of this call, and the flag that ends it early.
        let git = Git::new(Arc::clone(&self.git_cancel), git::TIMEOUT);
        #[cfg(test)]
        let git = match &self.git_path {
            Some(dir) => git.first_on_path(dir),
            None => git,
        };
        let tx = self.git_tx.clone();
        std::thread::spawn(move || {
            let body = run_git(&git, &workspace, work);
            // The model may be gone by now; then nobody wants the answer.
            let _ = tx.send(GitReply { generation, workspace, body });
        });
    }

    /// Whether `git` is still working for the Changes panel.
    #[must_use]
    pub fn git_busy(&self) -> bool {
        self.git_inflight > 0 || self.git_pending
    }

    /// Take the answers that arrived. One that was asked before the workspace,
    /// the session or the selection changed is dropped, and a dropped refresh is asked again.
    fn poll_git(&mut self) {
        while let Ok(reply) = self.git_rx.try_recv() {
            self.git_inflight = self.git_inflight.saturating_sub(1);
            let refresh = matches!(reply.body, GitBody::Refresh { .. });
            if refresh {
                self.git_refreshing = false;
            }
            if reply.generation != self.git_generation || reply.workspace != self.workspace {
                self.git_pending |= refresh;
                continue;
            }
            match reply.body {
                GitBody::Refresh { branch, files, note, picked } => {
                    self.branch = branch;
                    self.changes.files = files;
                    self.changes.note = note;
                    match picked {
                        Some((path, shown)) => {
                            self.changes.selected = Some(path);
                            self.show(shown);
                        }
                        None => {
                            self.changes.selected = None;
                            self.changes.diff = None;
                            self.changes.raw.clear();
                        }
                    }
                }
                GitBody::Diff { path, shown } => {
                    if self.changes.selected.as_deref() == Some(path.as_str()) {
                        self.show(shown);
                    }
                }
            }
        }
        if self.git_pending && !self.git_refreshing {
            self.git_pending = false;
            self.refresh_git();
        }
    }

    fn show(&mut self, shown: Shown) {
        self.changes.diff = shown.diff;
        self.changes.raw = shown.raw;
        if shown.note.is_some() || self.changes.diff.is_some() {
            self.changes.note = shown.note;
        }
    }

    /// Show the diff of `path`, which is one of the changed files. The diff is
    /// read on a thread; until it arrives the panel says so.
    pub fn select_change(&mut self, path: &str) {
        self.changes.selected = Some(path.to_string());
        let state = self.changes.files.iter().find(|file| file.path == path).map(|f| f.state);
        self.changes.diff = None;
        self.changes.raw.clear();
        // An answer for the file shown before is no longer wanted.
        self.drop_git_calls();
        match state {
            Some(ChangeState::Unknown) | None => {}
            Some(state) => {
                self.changes.note = Some("Reading the diff…".into());
                self.spawn_git(GitWork::Diff { path: path.to_string(), state });
            }
        }
    }

    /// Ask the running task (or subscriptions read) to stop. A tool and a connect
    /// are left alone; see [`Model::cancel_tool`] and [`Model::cancel_connect`].
    pub fn cancel(&self) {
        if let Some(job) = &self.job {
            job.cancel();
        }
        if let Some(job) = &self.subscriptions_job {
            job.cancel();
        }
    }

    /// The command Run would send, for the preview line.
    #[must_use]
    pub fn run_command_preview(&self) -> String {
        let mut args = self.run_args();
        if self.task_text.trim().is_empty() {
            args[4] = "<task>".into();
        }
        preview(&self.located, &args)
    }

    /// The command Connect would send for the provider selected in the form.
    #[must_use]
    pub fn connect_command_preview(&self) -> String {
        if !CATALOG.iter().any(|(id, _)| *id == self.provider) {
            return "Connect is for Claude, Codex, Cursor, and Gemini. mock has no login.".into();
        }
        let mut args = self.global();
        args.extend(["connect".into(), self.cli_id(&self.provider)]);
        preview(&self.located, &args)
    }

    /// What beast reported for the selected provider, and what the app will not do.
    #[must_use]
    pub fn provider_notes(&self) -> String {
        if self.provider == MOCK {
            return "mock is the local scripted provider. Run passes --provider mock. It is not a \
                    subscription login, and it does not read subscription tokens."
                .into();
        }
        let Some(record) = subscriptions::find(&self.records, &self.provider) else {
            return format!(
                "No subscription record for {}. Run stays off until beast reports can_run. \
                 Connect stays off until beast reports the CLI installed and a non-empty login_command.",
                self.provider
            );
        };
        let mut lines = vec![format!("can_run is {}.", record.can_run)];
        if record.login_command.is_empty() {
            lines.push("login_command is empty, so Connect stays off.".into());
        } else {
            lines.push(format!(
                "login_command: {}",
                record.login_command.iter().map(|a| shell_quote(a)).collect::<Vec<_>>().join(" ")
            ));
            lines.push(
                "Connect runs beast connect. It does not run login_command itself and it does not read credential files."
                    .into(),
            );
        }
        lines.push(if record.reads_token_files {
            "beast says the official CLI reads token files. This app does not open them.".into()
        } else {
            "beast says the official CLI does not read token files. This app does not either."
                .into()
        });
        if let Some(binary) = &record.binary {
            lines.push(format!("binary: {binary}"));
        }
        if let Some(docs) = &record.docs_url {
            lines.push(format!("docs_url: {docs}"));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = subscriptions::rows(&self.records);
        for row in &mut rows {
            row.connect_enabled = self.can_connect(&row.id);
        }
        rows
    }

    /// A note when the workspace path is not a directory.
    #[must_use]
    pub fn workspace_note(&self) -> Option<&'static str> {
        (!self.workspace.is_dir()).then_some(
            "This workspace path is not a directory on disk. beast is still started with --workspace set to it, and the error shows in the result.",
        )
    }

    /// Read the session list now.
    pub fn refresh_sessions(&mut self) {
        self.last_refresh = Some(Instant::now());
        match sessions::list(&self.workspace) {
            Ok(rows) => {
                self.sessions = rows;
                self.sessions_note = None;
            }
            Err(error) => self.sessions_note = Some(error),
        }
        let missing: Vec<String> = self
            .sessions
            .iter()
            .filter(|row| !self.titles.contains_key(&row.id))
            .take(40)
            .map(|row| row.id.clone())
            .collect();
        if !missing.is_empty() {
            for (id, task) in sessions::instructions(&self.workspace, &missing) {
                self.titles.insert(id, title_from_task(&task));
            }
        }
        // A run started here: follow the session it created.
        if let Some(known) = &self.before_run {
            let created =
                self.sessions.iter().find(|row| !known.contains(&row.id)).map(|r| r.id.clone());
            if let Some(id) = created {
                self.before_run = None;
                self.pending_task = None;
                self.select_session(&id);
                self.tab = Tab::Session;
                self.auto_selected = true;
            }
        } else if !self.auto_selected {
            // Opening the app shows the newest session.
            self.auto_selected = true;
            if let Some(id) = self.sessions.first().map(|row| row.id.clone()) {
                self.select_session(&id);
                self.tab = Tab::Session;
            }
        }
    }

    /// Follow `id` read-only. A session that has ended shows all its events at once.
    pub fn select_session(&mut self, id: &str) {
        self.open = None;
        self.selected_session = Some(id.to_string());
        self.watch_note = None;
        self.pending_task = None;
        self.git_stale();
        match Watch::open(&self.workspace, id) {
            Ok(mut watch) => {
                if let Err(error) = watch.poll() {
                    self.watch_note = Some(error);
                }
                self.watch = Some(watch);
            }
            Err(error) => {
                self.watch = None;
                self.watch_note = Some(error);
            }
        }
    }

    /// Advance the model: read process output, the session list, and the followed session.
    /// Returns whether anything is still changing, so the window knows to repaint soon.
    pub fn tick(&mut self) -> bool {
        self.poll_picker();
        self.poll_job();
        self.poll_subscriptions();
        self.poll_tool();
        self.poll_git();
        if self.last_refresh.is_none_or(|at| at.elapsed() >= SESSION_REFRESH) {
            self.refresh_sessions();
        }
        self.poll_probes();
        let mut live = self.job.is_some()
            || self.connect_job.is_some()
            || self.subscriptions_job.is_some()
            || self.tool_job.is_some()
            || self.serve_job.is_some()
            || self.git_busy()
            || self.picker.is_open()
            || self.commands_job.is_some()
            || self.help_job.is_some();
        if let Some(watch) = &mut self.watch {
            if !watch.state.ended {
                match watch.poll() {
                    Ok(ended) => live |= !ended,
                    Err(error) => self.watch_note = Some(error),
                }
            }
        }
        let seen = self.watch.as_ref().map_or(0, |watch| watch.events.len());
        let due = self.git_checked.is_none_or(|at| at.elapsed() >= Duration::from_millis(400));
        if self.git_seen == usize::MAX || (seen != self.git_seen && due) {
            self.git_seen = seen;
            self.refresh_git();
        }
        live
    }

    /// Read the task's output so far, or its end, and the connect's, each from its own slot.
    fn poll_job(&mut self) {
        if let Some((_, job)) = &self.connect_job {
            let output = job.snapshot();
            let finished = job.is_finished();
            self.connect_output = if finished {
                bound(&format!(
                    "{}\n\nConnect does not read credential files.",
                    final_text(&output)
                ))
            } else {
                live_text(&output)
            };
            if finished {
                self.connect_job = None;
            }
        }
        let Some(job) = &self.job else { return };
        let output = job.snapshot();
        let finished = job.is_finished();
        self.run_output = if finished { final_text(&output) } else { live_text(&output) };
        if finished {
            self.run_status = describe_exit(&output);
            self.job = None;
            // Read the list before forgetting the run, so a fast run's session is still found.
            self.refresh_sessions();
            self.before_run = None;
            self.git_stale();
        }
    }

    /// Apply the subscriptions read when it ends. It never touches the task.
    fn poll_subscriptions(&mut self) {
        let Some(job) = &self.subscriptions_job else { return };
        if !job.is_finished() {
            return;
        }
        let output = job.snapshot();
        self.subscriptions_job = None;
        self.apply_subscriptions(&output);
    }

    /// Read the tool's output so far, or its end. The secret, if the tool had one,
    /// is cut out of the text first, so a command that echoes it shows only dots.
    fn poll_tool(&mut self) {
        let tool = poll_slot(&mut self.tool_job, &mut self.tool_run, &mut self.tool_secret);
        let serve = poll_slot(&mut self.serve_job, &mut self.serve_run, &mut self.serve_secret);
        if tool || serve {
            self.refresh_sessions();
            self.git_stale();
        }
    }

    fn apply_subscriptions(&mut self, output: &Output) {
        self.subscriptions_unavailable = false;
        self.records.clear();
        if let Some(launch) = &output.launch_error {
            self.subscription_status = "beast did not start.".into();
            self.subscription_output.clone_from(launch);
        } else if output.cancelled() {
            self.subscription_status = "Cancelled before beast subscriptions finished.".into();
            self.subscription_output = format_streams(output);
        } else if subscriptions::is_missing_command(output) {
            self.subscriptions_unavailable = true;
            self.subscription_status = UNAVAILABLE_STATUS.into();
            self.subscription_output = format_streams(output);
        } else {
            match subscriptions::parse(&output.stdout) {
                Ok(records) => {
                    let ids = records.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", ");
                    let code = output.status.unwrap_or(0);
                    if records.is_empty() {
                        self.subscription_status =
                            "beast subscriptions returned no records.".into();
                        self.subscription_output = format_streams(output);
                    } else if code == 0 {
                        self.subscription_status = format!(
                            "beast subscriptions returned {} records ({ids}).",
                            records.len()
                        );
                        self.subscription_output.clear();
                    } else {
                        self.subscription_status = format!(
                            "beast subscriptions exited {code} and returned {} records ({ids}).",
                            records.len()
                        );
                        self.subscription_output =
                            format_streams(&Output { stdout: String::new(), ..output.clone() });
                    }
                    self.records = records;
                }
                Err(error) => {
                    self.subscription_status = error;
                    self.subscription_output = format_streams(output);
                }
            }
        }
    }
}

/// Read one tool slot's output so far, or its end, into its run. Returns whether
/// the process ended just now, which frees the slot. The secret, if the tool had
/// one, is cut out of the text first, so a command that echoes it shows only dots.
fn poll_slot(
    job: &mut Option<Job>,
    run: &mut Option<ToolRun>,
    secret: &mut Option<String>,
) -> bool {
    let Some(process) = job else { return false };
    let (output, finished) = (process.snapshot(), process.is_finished());
    if let Some(run) = run {
        let clean = |text: &str| redact(&strip_ansi(text), secret.as_deref());
        let clean = Output {
            stdout: clean(&output.stdout),
            stderr: clean(&output.stderr),
            launch_error: output
                .launch_error
                .as_deref()
                .map(|text| redact(text, secret.as_deref())),
            ..output
        };
        if finished {
            run.text = final_text(&clean);
            run.human = Some(describe_tool(&run.key, &clean));
        } else {
            run.text = live_text(&clean);
        }
    }
    if finished {
        *job = None;
        *secret = None;
    }
    finished
}

// ---- OpenSession: what the reply shows, from the stored events -------------

/// What a tool call was, for its label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKind {
    Shell,
    Tests,
    Read,
    Edit,
    Other,
}

impl CardKind {
    /// The word on the card.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Shell => "Shell",
            Self::Tests => "Tests",
            Self::Read => "Read",
            Self::Edit => "Edit",
            Self::Other => "Tool",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardStatus {
    Running,
    Ok,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TestCounts {
    pub passed: u32,
    pub failed: u32,
}

/// One tool call and, once there is one, its result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: String,
    pub kind: CardKind,
    /// The command, the path, or the query.
    pub title: String,
    pub status: CardStatus,
    pub exit_code: Option<i32>,
    pub output: String,
    /// For an edit: how many lines the file was written with.
    pub lines_written: Option<usize>,
    pub tests: Option<TestCounts>,
}

/// One block of the reply_items, in the order it happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    User(String),
    Assistant(String),
    Tool(Card),
}

/// Output kept on a card. A longer one is cut and says so.
const CARD_OUTPUT_LIMIT: usize = 20_000;

const TEST_COMMANDS: [&str; 12] = [
    "cargo test",
    "cargo nextest",
    "pytest",
    "npm test",
    "npm run test",
    "yarn test",
    "pnpm test",
    "go test",
    "make test",
    "ctest",
    "rspec",
    "mvn test",
];

fn text_of<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value.get(key).and_then(serde_json::Value::as_str).unwrap_or("")
}

/// The passed and failed counts a test runner printed, or `None` when it
/// printed no summary line. Reads `cargo test` ("3 passed; 1 failed") and
/// `pytest` ("1 failed, 3 passed"), and adds up one line per test binary.
#[must_use]
pub fn parse_test_counts(output: &str) -> Option<TestCounts> {
    let mut counts = TestCounts::default();
    let mut seen = false;
    for line in output.lines() {
        if !(line.starts_with("test result:") || line.starts_with('=') || line.contains(" in ")) {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            let Ok(number) = pair[0].trim_matches(|c: char| !c.is_ascii_digit()).parse::<u32>()
            else {
                continue;
            };
            match pair[1].trim_matches(|c: char| !c.is_ascii_alphabetic()) {
                "passed" => {
                    counts.passed += number;
                    seen = true;
                }
                "failed" => {
                    counts.failed += number;
                    seen = true;
                }
                _ => {}
            }
        }
    }
    seen.then_some(counts)
}

fn card_from_call(id: &str, name: &str, arguments: &serde_json::Value) -> Card {
    let (kind, title, lines_written) = match name {
        "shell" => {
            let command = text_of(arguments, "command").to_string();
            let kind = if TEST_COMMANDS.iter().any(|runner| command.contains(runner)) {
                CardKind::Tests
            } else {
                CardKind::Shell
            };
            (kind, command, None)
        }
        "read_file" => (CardKind::Read, text_of(arguments, "path").to_string(), None),
        "write_file" => (
            CardKind::Edit,
            text_of(arguments, "path").to_string(),
            Some(text_of(arguments, "content").lines().count()),
        ),
        "search" => (CardKind::Other, format!("search {}", text_of(arguments, "query")), None),
        "list_dir" => (CardKind::Other, format!("list {}", text_of(arguments, "path")), None),
        "git" => (CardKind::Other, format!("git {}", text_of(arguments, "subcommand")), None),
        other => (CardKind::Other, other.to_string(), None),
    };
    Card {
        id: id.to_string(),
        kind,
        title,
        status: CardStatus::Running,
        exit_code: None,
        output: String::new(),
        lines_written,
        tests: None,
    }
}

/// The reply_items the stored events tell: the task, what the assistant said,
/// and each tool call with its result.
#[must_use]
pub fn reply_items(events: &[beast_kernel::Event]) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    for event in events {
        let payload = &event.payload;
        match event.kind.as_str() {
            "user_instruction" => items.push(Item::User(text_of(payload, "text").to_string())),
            "model_response" => {
                let reply = text_of(payload, "text").trim();
                if !reply.is_empty() {
                    items.push(Item::Assistant(reply.to_string()));
                }
                let blocks =
                    payload.pointer("/message/blocks").and_then(serde_json::Value::as_array);
                for block in blocks.into_iter().flatten() {
                    if text_of(block, "type") != "tool_call" {
                        continue;
                    }
                    let arguments = block.get("arguments").cloned().unwrap_or_default();
                    let card =
                        card_from_call(text_of(block, "id"), text_of(block, "name"), &arguments);
                    items.push(Item::Tool(card));
                }
            }
            "tool_result" => {
                let id = text_of(payload, "id");
                let found = items.iter_mut().rev().find_map(|item| match item {
                    Item::Tool(card) if card.id == id => Some(card),
                    _ => None,
                });
                let Some(card) = found else { continue };
                let failed =
                    payload.get("is_error").and_then(serde_json::Value::as_bool) == Some(true);
                let code = payload
                    .get("exit_code")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok());
                card.output = text_of(payload, "output").chars().take(CARD_OUTPUT_LIMIT).collect();
                card.exit_code = matches!(card.kind, CardKind::Shell | CardKind::Tests)
                    .then_some(code)
                    .flatten();
                if card.kind == CardKind::Tests {
                    card.tests = parse_test_counts(&card.output);
                }
                let tests_failed = card.tests.is_some_and(|counts| counts.failed > 0);
                let bad_exit = card.exit_code.is_some_and(|code| code != 0);
                card.status = if failed || bad_exit || tests_failed {
                    CardStatus::Failed
                } else {
                    CardStatus::Ok
                };
            }
            _ => {}
        }
    }
    items
}

/// The contract result as a chip on the reply: the last `verification` event,
/// or `None` while there is none. The event records the verdict and how many
/// checks ran, not their names.
#[must_use]
pub fn contract_chip(events: &[beast_kernel::Event]) -> Option<Human> {
    let event = events.iter().rev().find(|event| event.kind == "verification")?;
    let checks = event.payload.get("checks").and_then(serde_json::Value::as_u64).unwrap_or(0);
    let plural = if checks == 1 { "check" } else { "checks" };
    let (tone, text) = match text_of(&event.payload, "verdict") {
        "verified" => (Tone::Good, format!("Verified — {checks} {plural} passed")),
        "rejected" => (Tone::Problem, "Not verified — a check failed".to_string()),
        "incomplete" if checks == 0 => (Tone::Caution, "Not verified — no check ran".to_string()),
        "incomplete" => (Tone::Caution, "Not verified — the checks are incomplete".to_string()),
        "budget_exhausted" => (Tone::Problem, "Not verified — stopped early".to_string()),
        "blocked" => (Tone::Problem, "Not verified — blocked".to_string()),
        other => (Tone::Caution, format!("Not verified ({other})")),
    };
    Some(Human { tone, headline: text, hint: None })
}

/// The usage of a session on one short line, for the top bar.
#[must_use]
pub fn meter_summary(state: &WatchState) -> String {
    // Micro-dollars as dollars, with integer arithmetic.
    let cost =
        format!("${}.{:04}", state.cost_micros / 1_000_000, (state.cost_micros % 1_000_000) / 100);
    format!(
        "{cost} · {} requests · {} tool calls · {} tokens in, {} out",
        state.requests, state.tool_calls, state.input_tokens, state.output_tokens
    )
}

/// The dot beside a session in the list.
#[must_use]
pub fn status_tone(status: &str) -> Tone {
    match status {
        "running" | "pending" => Tone::Working,
        "verified" => Tone::Good,
        "unverified" | "interrupted" => Tone::Caution,
        _ => Tone::Problem,
    }
}

/// A one-line title for the sidebar: the first line of the task, cut short.
#[must_use]
pub fn title_from_task(task: &str) -> String {
    const MAX: usize = 44;
    let first = task.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("");
    if first.chars().count() > MAX {
        let cut: String = first.chars().take(MAX).collect();
        format!("{}…", cut.trim_end())
    } else {
        first.to_string()
    }
}

// ---- The session list, grouped by day ---------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Day {
    Today,
    Yesterday,
    Earlier,
}

impl Day {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Today => "Today",
            Self::Yesterday => "Yesterday",
            Self::Earlier => "Earlier",
        }
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The day of an RFC 3339 timestamp such as `2026-12-10T08:30:00.000Z`, as
/// days since the epoch. The date part is read as written (UTC).
#[must_use]
pub fn day_number(timestamp: &str) -> Option<i64> {
    let mut parts = timestamp.get(..10)?.split('-');
    let year = parts.next()?.parse().ok()?;
    let month = parts.next()?.parse().ok()?;
    let day = parts.next()?.parse().ok()?;
    ((1..=12).contains(&month) && (1..=31).contains(&day))
        .then(|| days_from_civil(year, month, day))
}

/// Today as days since the epoch, UTC.
#[must_use]
pub fn today_number() -> i64 {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::try_from(seconds / 86_400).unwrap_or(0)
}

/// Which heading a session sits under. A timestamp that cannot be read is "Earlier".
#[must_use]
pub fn day_of(created_at: &str, today: i64) -> Day {
    match day_number(created_at) {
        Some(day) if day >= today => Day::Today,
        Some(day) if day == today - 1 => Day::Yesterday,
        _ => Day::Earlier,
    }
}

/// `rows` (newest first) as groups in the order Today, Yesterday, Earlier,
/// each holding indexes into `rows`. An empty group is left out.
#[must_use]
pub fn group_sessions(rows: &[SessionRow], today: i64) -> Vec<(Day, Vec<usize>)> {
    [Day::Today, Day::Yesterday, Day::Earlier]
        .into_iter()
        .filter_map(|day| {
            let indexes: Vec<usize> = rows
                .iter()
                .enumerate()
                .filter(|(_, row)| day_of(&row.created_at, today) == day)
                .map(|(index, _)| index)
                .collect();
            (!indexes.is_empty()).then_some((day, indexes))
        })
        .collect()
}

// ---- Changes: files and diffs from git --------------------------------------

/// What `git status` says about one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitFile {
    /// The two status letters, like `" M"`, `"A "` or `"??"`.
    pub code: String,
    pub path: String,
}

/// Read `git status --porcelain -z` output. `prefix` is the workspace's path
/// inside the repository (`git rev-parse --show-prefix`): paths outside it are
/// dropped and the rest are made relative to the workspace. A rename keeps its
/// new path.
#[must_use]
pub fn parse_status(porcelain_z: &str, prefix: &str) -> Vec<GitFile> {
    let mut files = Vec::new();
    let mut entries = porcelain_z.split('\0').filter(|entry| !entry.is_empty());
    while let Some(entry) = entries.next() {
        let (Some(code), Some(path)) = (entry.get(..2), entry.get(3..)) else { continue };
        if code.contains('R') || code.contains('C') {
            // The next entry is the old path.
            entries.next();
        }
        if let Some(relative) = path.strip_prefix(prefix) {
            files.push(GitFile { code: code.to_string(), path: relative.to_string() });
        }
    }
    files
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeState {
    Modified,
    Added,
    Deleted,
    Renamed,
    Untracked,
    /// The session wrote the file, and git sees no difference from the last commit.
    Unchanged,
    /// The workspace is not a git repository, so nothing can be compared.
    Unknown,
}

impl ChangeState {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Untracked => "new",
            Self::Unchanged => "same as last commit",
            Self::Unknown => "not compared",
        }
    }
}

/// A file the session changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changed {
    pub path: String,
    pub state: ChangeState,
}

/// The paths the session wrote, from its edit events: the `files` of each
/// successful `write_file` result, oldest first, each once.
#[must_use]
pub fn edited_paths(events: &[beast_kernel::Event]) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for event in events {
        let payload = &event.payload;
        if event.kind != "tool_result"
            || text_of(payload, "name") != "write_file"
            || payload.get("is_error").and_then(serde_json::Value::as_bool) == Some(true)
        {
            continue;
        }
        let files = payload.get("files").and_then(serde_json::Value::as_array);
        for file in files.into_iter().flatten().filter_map(serde_json::Value::as_str) {
            let file = file.strip_prefix("./").unwrap_or(file);
            if !paths.iter().any(|known| known == file) {
                paths.push(file.to_string());
            }
        }
    }
    paths
}

/// The session's edited files, each checked against `git status` (`None` when
/// the workspace is not a repository). Files git reports changed come first.
#[must_use]
pub fn changed_files(edited: &[String], git: Option<&[GitFile]>) -> Vec<Changed> {
    let mut files: Vec<Changed> = edited
        .iter()
        .map(|path| {
            let state = match git {
                None => ChangeState::Unknown,
                Some(status) => match status.iter().find(|file| &file.path == path) {
                    None => ChangeState::Unchanged,
                    Some(file) if file.code == "??" => ChangeState::Untracked,
                    Some(file) if file.code.contains('D') => ChangeState::Deleted,
                    Some(file) if file.code.contains('R') => ChangeState::Renamed,
                    Some(file) if file.code.contains('A') => ChangeState::Added,
                    Some(_) => ChangeState::Modified,
                },
            };
            Changed { path: path.clone(), state }
        })
        .collect();
    files.sort_by_key(|file| file.state == ChangeState::Unchanged);
    files
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    /// `diff --git`, `index`, `---`, `+++` and similar lines.
    Header,
    Hunk,
    Context,
    Added,
    Removed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub old: Option<u32>,
    pub new: Option<u32>,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub lines: Vec<DiffLine>,
    pub added: u32,
    pub removed: u32,
}

/// Read a unified diff (`git diff`) into numbered lines.
#[must_use]
pub fn parse_diff(text: &str) -> Diff {
    fn make(kind: DiffKind, old: Option<u32>, new: Option<u32>, text: &str) -> DiffLine {
        DiffLine { kind, old, new, text: text.to_string() }
    }
    let mut diff = Diff::default();
    let (mut old, mut new) = (0_u32, 0_u32);
    let mut in_hunk = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("@@ ") {
            // `-12,3 +14,4 @@ context`
            let number = |sign: char| -> u32 {
                rest.split_whitespace()
                    .find_map(|part| part.strip_prefix(sign))
                    .and_then(|part| part.split(',').next())
                    .and_then(|part| part.parse().ok())
                    .unwrap_or(1)
            };
            old = number('-');
            new = number('+');
            in_hunk = true;
            diff.lines.push(make(DiffKind::Hunk, None, None, line));
        } else if line.starts_with("diff --git") {
            in_hunk = false;
            diff.lines.push(make(DiffKind::Header, None, None, line));
        } else if !in_hunk {
            diff.lines.push(make(DiffKind::Header, None, None, line));
        } else if let Some(rest) = line.strip_prefix('+') {
            diff.lines.push(make(DiffKind::Added, None, Some(new), rest));
            new += 1;
            diff.added += 1;
        } else if let Some(rest) = line.strip_prefix('-') {
            diff.lines.push(make(DiffKind::Removed, Some(old), None, rest));
            old += 1;
            diff.removed += 1;
        } else if let Some(rest) = line.strip_prefix(' ') {
            diff.lines.push(make(DiffKind::Context, Some(old), Some(new), rest));
            old += 1;
            new += 1;
        } else {
            // "\ No newline at end of file", or an empty context line.
            diff.lines.push(make(DiffKind::Header, None, None, line));
        }
    }
    diff
}

fn preview(located: &Located, args: &[String]) -> String {
    let binary = located.path.as_ref().map_or_else(|| "beast".into(), |p| p.display().to_string());
    std::iter::once(binary.as_str())
        .chain(args.iter().map(String::as_str))
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

#[must_use]
pub fn shell_quote(value: &str) -> String {
    let plain = !value.is_empty()
        && value.chars().all(|c| c.is_ascii_alphanumeric() || "_./:@%=+-".contains(c));
    if plain {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// `text` with every copy of `secret` replaced by dots.
fn redact(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "••••••••"),
        _ => text.to_string(),
    }
}

fn bound(text: &str) -> String {
    if text.chars().count() <= OUTPUT_LIMIT {
        return text.to_string();
    }
    let cut: String = text.chars().take(OUTPUT_LIMIT).collect();
    format!("{cut}\n\nOutput truncated in the window after {OUTPUT_LIMIT} characters.")
}

/// `stderr:` first, then `stdout:` when there is any.
fn format_streams(output: &Output) -> String {
    let (err, out) = (output.stderr.trim(), output.stdout.trim());
    let mut parts = vec!["stderr:", if err.is_empty() { "(empty)" } else { err }];
    if !out.is_empty() {
        parts.extend(["stdout:", out]);
    }
    bound(&parts.join("\n"))
}

fn live_text(output: &Output) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !output.stdout.is_empty() {
        parts.push(&output.stdout);
    }
    if !output.stderr.is_empty() {
        parts.extend(["stderr", &output.stderr]);
    }
    if parts.is_empty() {
        return "Waiting for beast output…".into();
    }
    bound(&parts.join("\n"))
}

/// The end-of-process text: exit code, pretty JSON when stdout is JSON, then stderr.
fn final_text(output: &Output) -> String {
    if let Some(launch) = &output.launch_error {
        return bound(&format!("beast did not start.\n{launch}"));
    }
    if output.cancelled() {
        return bound(&format!("{}\n\nCancelled.", live_text(output)));
    }
    let stdout = output.stdout.trim();
    let body = serde_json::from_str::<serde_json::Value>(stdout)
        .ok()
        .and_then(|value| serde_json::to_string_pretty(&value).ok())
        .unwrap_or_else(|| if stdout.is_empty() { "(no stdout)".into() } else { stdout.into() });
    let mut text = format!("exit {}\n\n{body}", output.status.unwrap_or(1));
    let err = output.stderr.trim();
    if !err.is_empty() {
        text.push_str(&format!("\n\nstderr\n{err}"));
    }
    bound(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_leaves_plain_words_and_quotes_the_rest() {
        assert_eq!(shell_quote("--workspace"), "--workspace");
        assert_eq!(shell_quote("say hi"), "'say hi'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn final_text_pretty_prints_json_and_keeps_the_exit_code_and_stderr() {
        let output = Output {
            stdout: r#"{"b":1,"a":"x"}"#.into(),
            stderr: "note\n".into(),
            status: Some(1),
            ..Output::default()
        };
        let text = final_text(&output);
        assert!(text.starts_with("exit 1\n\n{\n"), "{text}");
        assert!(text.contains("\"a\": \"x\"") && text.ends_with("stderr\nnote"));
    }

    #[test]
    fn run_stays_off_without_a_binary_or_a_task() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        assert_eq!(model.run_block_reason().unwrap(), "Run needs the beast binary.");
        model.located.path = Some(PathBuf::from("/bin/true"));
        assert!(model.run_block_reason().unwrap().starts_with("Enter a task"));
        model.task_text = "do it".into();
        assert_eq!(model.run_block_reason(), None);
        model.provider = "claude".into();
        assert!(model.run_block_reason().unwrap().contains("can_run"));
    }

    #[test]
    fn an_opened_workspace_is_remembered_and_a_missing_one_is_not() {
        let config = tempfile::tempdir().unwrap();
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let mut model = Model::new(first.path().to_path_buf(), Located::default())
            .remembering(Some(config.path().to_path_buf()));
        assert_eq!(remember::load(config.path()), None);
        model.start();
        assert_eq!(remember::load(config.path()), first.path().canonicalize().ok());
        // A folder chosen in the picker is applied and remembered like a typed one.
        model.use_folder(second.path().to_path_buf());
        assert_eq!(model.workspace, second.path());
        assert_eq!(model.workspace_text, second.path().display().to_string());
        assert_eq!(remember::load(config.path()), second.path().canonicalize().ok());
        // A path that is not a directory is used (beast reports the error) but not remembered.
        model.workspace_text = "/no/such/dir".into();
        model.apply_workspace();
        assert_eq!(remember::load(config.path()), second.path().canonicalize().ok());
        assert!(model.workspace_note().is_some());
    }

    #[test]
    fn nothing_is_written_without_a_config_dir() {
        let mut model = Model::new(std::env::temp_dir(), Located::default());
        model.start();
        assert!(model.workspace_message.is_none());
    }

    #[test]
    fn a_cancelled_picker_says_what_may_be_missing() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        model.picker.open_with(|| None);
        for _ in 0..200 {
            model.tick();
            if model.workspace_message.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let message = model.workspace_message.unwrap();
        assert!(
            message.contains("No folder was chosen") && message.contains("zenity"),
            "{message}"
        );
    }

    /// A real session in a real store, followed the way the window follows it:
    /// `events` are `(kind, payload)` rows, and `status` is how the session ended.
    fn followed(status: &str, events: &[(&str, serde_json::Value)]) -> WatchState {
        let workspace = tempfile::tempdir().unwrap();
        let path = beast_store::db_path(workspace.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = beast_store::Store::open(&path).unwrap();
        let row = |status: &str| SessionRow {
            id: "s1".into(),
            created_at: "t".into(),
            updated_at: "t".into(),
            provider: "mock".into(),
            model: "m".into(),
            status: status.into(),
            workspace: "w".into(),
            parent_id: None,
        };
        store.create_session(&row("running")).unwrap();
        for (kind, payload) in events {
            store.append_event("s1", kind, payload.clone()).unwrap();
        }
        if status != "running" {
            store.update_session("s1", status, "m", "mock").unwrap();
        }
        let mut watch = sessions::Watch::open(workspace.path(), "s1").unwrap();
        watch.poll().unwrap();
        watch.state
    }

    fn said(status: &str, events: &[(&str, serde_json::Value)]) -> (Tone, String, String) {
        let human = describe_session(&followed(status, events));
        (human.tone, human.headline, human.hint.unwrap_or_default())
    }

    #[test]
    fn a_running_session_says_it_is_working_and_names_the_open_call() {
        let (tone, headline, hint) = said("running", &[]);
        assert_eq!((tone, headline.as_str()), (Tone::Working, "Working…"));
        assert!(hint.contains("leave this open"), "{hint}");
        let call = serde_json::json!({"message": {"blocks": [
            {"type": "tool_call", "id": "c1", "name": "read_file", "arguments": {"path": "a.rs"}}
        ]}});
        let (_, _, hint) = said("running", &[("model_response", call)]);
        assert!(hint.starts_with("Now: read_file"), "{hint}");
    }

    #[test]
    fn a_verified_session_says_all_checks_passed() {
        let verified = serde_json::json!({"verdict": "verified"});
        let (tone, headline, hint) = said("verified", &[("verification", verified)]);
        assert_eq!((tone, headline.as_str()), (Tone::Good, "Finished — all checks passed"));
        assert_eq!(hint, "");
    }

    #[test]
    fn a_session_with_no_check_is_not_called_a_success() {
        let incomplete = serde_json::json!({"verdict": "incomplete"});
        let (tone, headline, hint) = said("unverified", &[("verification", incomplete)]);
        assert_eq!(tone, Tone::Caution);
        assert_eq!(headline, "Finished — but nothing was checked");
        assert!(hint.contains("Add a check"), "{hint}");
    }

    #[test]
    fn a_failed_check_a_block_and_a_failure_each_have_their_own_sentence() {
        let (tone, headline, _) = said("rejected", &[]);
        assert_eq!((tone, headline.as_str()), (Tone::Problem, "Finished — a check failed"));
        let (_, headline, hint) = said("blocked", &[]);
        assert_eq!(headline, "Stopped: a safety rule blocked it");
        assert!(hint.contains("not allowed"), "{hint}");
        let (_, headline, _) = said("failed", &[]);
        assert_eq!(headline, "Stopped: something went wrong");
        let (tone, headline, _) = said("interrupted", &[]);
        assert_eq!((tone, headline.as_str()), (Tone::Caution, "Stopped before it finished"));
        let (_, headline, _) = said("surprise", &[]);
        assert_eq!(headline, "Ended (surprise)");
    }

    #[test]
    fn each_budget_reason_gets_its_own_hint_under_one_headline() {
        for (reason, cause) in [
            ("loop turn limit", "too many steps"),
            ("request limit 4 reached", "asked the model too many times"),
            ("tool call limit 3 reached", "too many tools"),
            ("estimated cost exceeded budget", "cost limit"),
            ("daily cost limit: this workspace", "cost limit"),
            ("wall clock budget exceeded", "ran out of time"),
            ("input token estimate exceeded budget", "too much text"),
            ("something new", "reached a limit"),
        ] {
            let event = serde_json::json!({"reason": reason});
            let (tone, headline, hint) = said("budget_exhausted", &[("budget_exhausted", event)]);
            assert_eq!((tone, headline.as_str()), (Tone::Problem, "Stopped: the budget ran out"));
            assert!(hint.contains(cause), "{reason}: {hint}");
        }
        // A session row alone, with no event, still reads as a budget stop.
        let (_, headline, _) = said("budget_exhausted", &[]);
        assert_eq!(headline, "Stopped: the budget ran out");
    }

    #[test]
    fn a_provider_failure_stagnation_and_a_refused_agent_are_named_plainly() {
        let failure = serde_json::json!({"error": "exit 1: not signed in"});
        let (_, headline, hint) = said("failed", &[("provider_failure", failure)]);
        assert_eq!(headline, "Stopped: the AI provider failed");
        assert!(hint.contains("subscription"), "{hint}");
        let (_, headline, _) = said("unverified", &[("stagnation", serde_json::json!({}))]);
        assert_eq!(headline, "Stopped: it kept repeating itself");
        let (_, headline, _) = said("blocked", &[("delegation_denied", serde_json::json!({}))]);
        assert_eq!(headline, "Stopped: it tried to start another agent");
    }

    #[test]
    fn a_process_that_did_not_start_was_cancelled_or_crashed_is_described() {
        let launch = Output { launch_error: Some("No such file".into()), ..Output::default() };
        assert_eq!(describe_exit(&launch).unwrap().headline, "Couldn't start beast");
        let cancelled = Output { signal: Some(15), ..Output::default() };
        let human = describe_exit(&cancelled).unwrap();
        assert_eq!(
            (human.tone, human.headline.as_str()),
            (Tone::Caution, "Stopped: you cancelled the run")
        );
        let crashed = Output { signal: Some(11), ..Output::default() };
        assert_eq!(describe_exit(&crashed).unwrap().headline, "beast stopped unexpectedly");
        let usage = Output { status: Some(2), ..Output::default() };
        assert_eq!(describe_exit(&usage).unwrap().headline, "beast stopped unexpectedly");
        // Exit 0 and exit 1 (unverified) are explained by the session, not here.
        for code in [0, 1] {
            assert_eq!(describe_exit(&Output { status: Some(code), ..Output::default() }), None);
        }
    }

    #[test]
    fn the_session_list_uses_words_not_state_names() {
        for (status, word) in [
            ("running", "Working"),
            ("pending", "Working"),
            ("verified", "Passed"),
            ("unverified", "Not checked"),
            ("rejected", "Check failed"),
            ("blocked", "Blocked"),
            ("failed", "Failed"),
            ("budget_exhausted", "Out of budget"),
            ("interrupted", "Stopped"),
            ("forked", "forked"),
        ] {
            assert_eq!(status_word(status), word);
        }
    }

    fn finished(status: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            stdout: stdout.into(),
            stderr: stderr.into(),
            status: Some(status),
            ..Output::default()
        }
    }

    /// Output as the real `beast` printed it on a small repository: one row per tool and outcome.
    #[allow(clippy::type_complexity)]
    fn tool_cases() -> Vec<(&'static str, i32, &'static str, &'static str, Tone, &'static str)> {
        const REFUSED: &str = "\u{1b}[2m2026-12-10T03:16Z\u{1b}[0m \u{1b}[31mERROR\u{1b}[0m beast: invalid input: nope\nbeast: invalid input: no such file\n";
        let ok = Tone::Good;
        let hmm = Tone::Caution;
        let bad = Tone::Problem;
        let mut rows = vec![
            ("code-search", 0, "lexical word match over symbol names (not semantic search); each line shows its score parts\nsrc/lib.rs:5 retry_with_backoff (fn) score 5.13 = name 5.13\nsrc/lib.rs:1 add (fn) score 0.7 = x\n", "", ok, "Found 2 likely places"),
            ("code-search", 0, "lexical word match over symbol names (not semantic search); each line shows its score parts\n", "", hmm, "Nothing matched"),
            ("code-search", 2, "", "beast: invalid input: empty task\n", bad, "could not use"),
            ("impact", 0, "[\n  \"a.rs\",\n  \"b.rs\"\n]", "", ok, "can affect 2 files"),
            ("impact", 0, "[]", "", ok, "No other file is affected"),
            ("impact", 2, "", REFUSED, bad, "could not use"),
            ("importers", 0, "[\"a.rs\"]", "", ok, "1 file import it"),
            ("importers", 0, "[]", "", ok, "No file imports it"),
            ("definitions", 0, "[\"src/lib.rs:1 add\"]", "", ok, "Defined in 1 place"),
            ("definitions", 0, "[]", "", hmm, "No definition"),
            ("cycles", 0, "[]", "", ok, "No import cycles"),
            ("cycles", 0, "[[\"a\",\"b\"]]", "", hmm, "Found 1 import cycle"),
            ("tests-for", 0, "note: static, name-based\nsrc/lib.rs:17 adds  [direct] in changed file src/lib.rs\n", "", ok, "1 test may be affected"),
            ("tests-for", 0, "note: static, name-based\n", "", hmm, "No test is known"),
            ("callers", 0, "src/lib.rs:6 add\nsrc/lib.rs:18 add\n", "", ok, "Called from 2 places"),
            ("callers", 0, "", "", hmm, "No call"),
            ("genome-snapshot", 0, "{\"crates\": 2, \"edges\": 1}", "", ok, "Baseline saved: 2 crates, 1 dependency"),
            ("genome-snapshot", 8, "", "beast: conflict: .beast/genome.json already holds a baseline; keep it, or pass --overwrite\n", hmm, "baseline already exists"),
            ("genome-snapshot", 2, "", "beast: invalid input: no crate with a [package] name\n", bad, "could not use"),
            ("genome-drift", 0, "genome: no drift\n", "", ok, "No drift"),
            ("genome-drift", 1, "genome: drift, 1 added edge(s) (0 forbidden), 0 removed edge(s)\nedge added: b -> a (normal)\n", "", bad, "Drift: 1 added edge(s)"),
            ("merge", 0, "- src/lib.rs: merged\nclean; merged tree abc\n", "", ok, "Clean merge: no conflicts"),
            ("merge", 0, "- src/lib.rs: merged\nmerged tree check: verified: ok\nclean and verified; merged tree abc\n", "", ok, "passed the check"),
            ("merge", 1, "- src/lib.rs: conflict\n1 conflict(s); files with a conflict are left as ours has them\n", "", bad, "1 conflict(s)"),
            ("merge", 1, "merged tree check: failed: exit 1\n", "", bad, "failed the check"),
            ("merge", 1, "merged tree check: unchecked: nothing to run\n", "", hmm, "nothing could check"),
            ("merge", 2, "", "beast: invalid input: bad revision 'nope'\n", bad, "could not use"),
            ("conflicts", 0, "- left: applies (src/lib.rs:sub)\n- right: applies (src/lib.rs:add)\nclean\n", "", ok, "2 diffs apply together"),
            ("conflicts", 1, "- right: applies\n- clash: does not apply after the earlier ones: hunk context\noverlap: right and clash both touch src/lib.rs:add\nnot clean\n", "", bad, "does not apply"),
            ("conflicts", 1, "- a: applies\n- b: applies\noverlap: a and b both touch x.rs:f\nnot clean\n", "", bad, "same code"),
            ("intent", 0, "{\"versions\": [{\"version\": 1}], \"drift\": {\"outside_the_instructions\": []}}", "", ok, "1 requirement version"),
            ("intent", 0, "{\"versions\": [{}, {}], \"drift\": {\"outside_the_instructions\": [\"a.rs\"]}}", "", hmm, "1 changed file no instruction"),
            ("intent", 2, "", "beast: invalid input: intent needs a session id\n", bad, "could not use"),
            ("intent-diff", 0, "{}", "", ok, "Compared the two versions"),
            ("review", 0, "{\"files\": [\"a.rs\"], \"blocking\": false}", "", ok, "No problem found in 1 changed file"),
            ("review", 0, "{\"files\": [], \"blocking\": false}", "", ok, "Nothing to review"),
            ("review", 1, "{\"files\": [\"a.rs\"], \"blocking\": true, \"weakened_tests\": [\"t\"]}", "", bad, "blocking problem"),
            ("compete", 0, "- left: verified (+1 -1)\n- right: verified (+1 -1)\nwinner: left\n", "", ok, "left came out on top"),
            ("compete", 1, "- left: exit Some(1)\nno candidate was verified\n", "", bad, "No candidate passed"),
            ("bisect", 0, "range: 5 commit(s)\nfirst bad commit: 12c251cdc3b0 breaks\n", "", ok, "first bad commit is 12c251cdc3b0 breaks"),
            ("bisect", 1, "range: 1 commit\nthe test command does not fail at the bad revision\n", "", hmm, "No single breaking commit"),
            ("tasks-plan", 0, "2 tasks on 2 levels\nlevel 0:\n", "", ok, "The graph is valid"),
            ("tasks-plan", 0, "2 tasks on 2 levels\ncannot run here: spawn_agent is not available\n", "", hmm, "cannot run here"),
            ("tasks-plan", 2, "", "beast: invalid input: task graph: TOML parse error\n", bad, "could not use"),
            ("tasks-run", 0, "done\n", "", ok, "Every task ended done"),
            ("tasks-run", 1, "a: failed\n", "", bad, "Not every task"),
            ("tasks-run", 3, "", "beast: permission denied: spawn_agent is not available\n", bad, "safety rule"),
            ("tasks-status", 0, "a: done\n", "", ok, "task graph's status"),
            ("tasks-list", 0, "[]", "", ok, "No tasks recorded"),
            ("tasks-list", 0, "[{}, {}]", "", ok, "2 tasks recorded"),
            ("workers-list", 0, "{\"workers\": []}", "", ok, "No workers registered"),
            ("workers-list", 0, "{\"workers\": [{}]}", "", ok, "1 worker registered"),
            ("workers-jobs", 0, "{\"jobs\": []}", "", ok, "No jobs"),
            ("workers-jobs", 0, "{\"jobs\": [{}, {}]}", "", ok, "2 jobs were sent"),
            ("workers-serve", 0, "{\"listening\": \"127.0.0.1:7878\"}\n", "", ok, "The worker stopped"),
            ("workers-register", 0, "{\"id\": \"w1\", \"addr\": \"127.0.0.1:7878\"}", "", ok, "Worker registered"),
            ("workers-submit", 0, "{\"verdict\": \"verified\", \"result_dir\": \"/w/.beast/dist/results/j1\"}", "", ok, "verdict is verified"),
            ("workers-submit", 1, "{\"verdict\": \"rejected\"}", "", bad, "verdict is rejected"),
            ("workers-submit", 1, "{\"verdict\": \"rejected\", \"timed_out\": true}", "", bad, "stopped the job at its time limit"),
            ("workers-submit", 1, "{\"verdict\": \"rejected\", \"timed_out\": false}", "", bad, "verdict is rejected"),
            ("workers-cancel", 0, "{\"id\": \"j1\", \"worker_id\": \"w1\", \"state\": \"cancelled\"}", "", ok, "Job j1 was cancelled"),
            ("workers-apply", 0, "{\"job_id\": \"j1\", \"files\": [\"a.txt\", \"b.txt\"]}", "", ok, "Applied the diff to 2 files"),
            ("workers-remove", 0, "{\"removed\": \"w1\"}", "", ok, "Worker forgotten"),
            ("bench-run", 0, "pass rate 100.0% (3 passed, 0 failed, 0 errored of 3); a pass is the verified verdict only\n", "", ok, "Pass rate 100.0% (3 passed, 0 failed"),
            ("bench-run", 0, "pass rate 66.7% (2 passed, 1 failed, 0 errored of 3); a pass is\n", "", hmm, "Pass rate 66.7%"),
            ("bench-run", 1, "pass rate 66.7%\n", "", hmm, "A run failed"),
            ("bench-compare", 0, "pass rate 66.7% -> 66.7% (+0.0 points)\n", "", ok, "Pass rate 66.7% -> 66.7%"),
            ("debug-script", 0, "debug script passed\n", "", ok, "ran to the end"),
            ("debug-script", 1, "[FAILED] line 1: launch ./nope\n    debug start: not a file\ndebug script failed\n", "", bad, "failing line"),
            ("debug", 0, "{\"verdict\": \"incomplete\", \"unmet_checks\": [], \"last_tool_errors\": []}", "", ok, "verdict incomplete"),
            ("debug", 0, "{\"verdict\": \"rejected\", \"unmet_checks\": [\"a\"], \"last_tool_errors\": []}", "", hmm, "verdict rejected"),
            ("sbom", 0, "{\"components\": [{}, {}, {}]}", "", ok, "lists 3 packages"),
            ("sbom", 2, "", "beast: invalid input: no Cargo.lock\n", bad, "could not use"),
            ("package", 0, "{\"directory\": \"/w/dist\", \"files\": [{}, {}, {}]}", "", ok, "Wrote 3 files"),
            ("package-verify", 0, "{\"verified\": [{}, {}]}", "", ok, "All 2 files match"),
            ("package-verify", 1, "mismatch", "", bad, "does not match"),
            ("ext-list", 0, "{\"manifests\": [], \"trusted_keys\": [{}]}", "", ok, "0 manifests, 1 trusted key"),
            ("ext-verify", 0, "{\"state\": \"trusted\"}", "", ok, "good and trusted"),
            ("ext-verify", 1, "{\"state\": \"unsigned\"}", "", bad, "manifest is unsigned"),
            ("lessons-list", 0, "[]", "", ok, "No lessons"),
            ("lessons-find", 0, "[{}]", "", ok, "1 lesson"),
            ("lessons-add", 0, "{\"signature\": \"backoff\"}", "", ok, "Lesson saved"),
            ("more:search", 0, "src/lib.rs:1:pub fn add\n", "", ok, "beast search finished"),
            ("more:search", 2, "", "beast: invalid input: an empty query is rejected\n", bad, "could not use"),
            ("more:graph", 9, "", "", bad, "exit 9"),
        ];
        // Every tool can also be refused with exit 2 and its own message.
        for key in [
            "importers",
            "definitions",
            "cycles",
            "tests-for",
            "callers",
            "genome-drift",
            "conflicts",
            "review",
            "compete",
            "bisect",
            "tasks-status",
            "tasks-list",
            "workers-list",
            "workers-jobs",
            "workers-serve",
            "workers-register",
            "workers-submit",
            "workers-cancel",
            "workers-apply",
            "workers-remove",
            "bench-run",
            "bench-compare",
            "debug-script",
            "debug",
            "package",
            "package-verify",
            "ext-list",
            "ext-verify",
            "lessons-list",
            "lessons-find",
            "lessons-add",
            "intent-diff",
            "tasks-run",
        ] {
            rows.push((key, 2, "", REFUSED, bad, "could not use"));
        }
        rows
    }

    #[test]
    fn every_tool_says_what_each_outcome_means() {
        for (key, status, out, err, tone, headline) in tool_cases() {
            let human = describe_tool(key, &finished(status, out, err));
            assert!(
                human.headline.contains(headline),
                "{key} exit {status}: wanted \"{headline}\", got \"{}\"",
                human.headline
            );
            assert_eq!(human.tone, tone, "{key} exit {status}: {}", human.headline);
        }
    }

    #[test]
    fn every_tool_mode_has_a_success_row_and_a_failure_row() {
        let cases = tool_cases();
        for tool in crate::tools::all_tools() {
            for mode in tool.modes {
                let rows: Vec<_> = cases.iter().filter(|case| case.0 == mode.id).collect();
                assert!(rows.iter().any(|c| c.1 == 0), "{} has no success row", mode.id);
                // A failure row is one that is not a plain good answer: exit 1 or more, or a caution.
                assert!(
                    rows.iter().any(|c| c.1 != 0 || c.4 != Tone::Good),
                    "{} has no failure row",
                    mode.id
                );
            }
        }
    }

    #[test]
    fn a_refusal_quotes_beasts_own_message_without_colour_codes() {
        let human = describe_tool(
            "sbom",
            &finished(
                2,
                "",
                "\u{1b}[2m2026\u{1b}[0m \u{1b}[31mERROR\u{1b}[0m beast: invalid input: x\nbeast: invalid input: no Cargo.lock in /w\n",
            ),
        );
        assert_eq!(human.hint.as_deref(), Some("no Cargo.lock in /w"));
        assert_eq!(strip_ansi("\u{1b}[2mdim\u{1b}[0m text"), "dim text");
    }

    #[test]
    fn a_tool_that_did_not_start_was_cancelled_or_crashed_is_not_read_as_an_answer() {
        let launch = Output { launch_error: Some("No such file".into()), ..Output::default() };
        assert_eq!(describe_tool("sbom", &launch).headline, "Couldn't start beast");
        let cancelled = Output { signal: Some(15), ..Output::default() };
        let human = describe_tool("sbom", &cancelled);
        assert_eq!(
            (human.tone, human.headline.as_str()),
            (Tone::Caution, "Stopped: you cancelled it")
        );
        let crashed = Output { signal: Some(11), ..Output::default() };
        assert_eq!(describe_tool("merge", &crashed).headline, "beast stopped unexpectedly");
        // A non-zero exit is never read as success, whatever the tool prints.
        let human = describe_tool("sbom", &finished(1, "{\"components\": []}", ""));
        assert_eq!(human.tone, Tone::Problem);
    }

    #[test]
    fn a_tool_streams_runs_and_stops_through_the_model() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("beast");
        std::fs::write(&script, "#!/bin/sh\necho started\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let located = Located { path: Some(script), ..Located::default() };
        let mut model = Model::new(dir.path().to_path_buf(), located);
        let mode = crate::tools::mode_by_id("sbom").unwrap();
        // A form that is not filled in is not run, and says what is missing.
        let callers = crate::tools::mode_by_id("callers").unwrap();
        model.run_tool(callers);
        assert_eq!(model.tool_note.as_deref(), Some("Name is needed."));
        assert!(model.tool_run.is_none());
        model.run_tool(mode);
        assert!(model.tool_block_reason().is_some(), "a second run waits for the first");
        let start = Instant::now();
        while !model.tool_run.as_ref().is_some_and(|run| run.text.contains("started")) {
            assert!(start.elapsed() < Duration::from_secs(20), "no output streamed");
            model.tick();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(model.tool_run.as_ref().unwrap().running());
        model.cancel_tool();
        while model.tool_run.as_ref().unwrap().running() {
            assert!(start.elapsed() < Duration::from_secs(20), "Stop did not end it");
            model.tick();
            std::thread::sleep(Duration::from_millis(10));
        }
        let run = model.tool_run.as_ref().unwrap();
        assert_eq!(run.human.as_ref().unwrap().headline, "Stopped: you cancelled it");
        assert!(run.command.contains("sbom"), "{}", run.command);
        assert!(model.tool_block_reason().is_none());
        // Opening a session or a new task leaves the tool page.
        model.open_tool(crate::tools::Open::Tool(&crate::tools::GROUPS[4].tools[0]));
        assert!(model.open.is_some());
        model.new_task();
        assert!(model.open.is_none());
    }

    #[test]
    fn a_missing_beast_says_how_to_fix_it() {
        let human = describe_missing_beast();
        assert_eq!(human.headline, "Couldn't find beast — set BEAST_BIN or install it");
        assert_eq!(human.tone, Tone::Problem);
        assert!(human.hint.unwrap().contains("Check again"));
    }

    #[test]
    fn a_run_that_ends_oddly_is_described_in_the_model() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        model.located.path = Some(PathBuf::from("/no/such/beast"));
        model.task_text = "do it".into();
        model.run_task();
        for _ in 0..400 {
            model.tick();
            if model.run_status.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(model.run_status.unwrap().headline, "Couldn't start beast");
    }

    #[test]
    fn contrast_ratio_matches_the_wcag_definition() {
        let (black, white) = ([0, 0, 0], [255, 255, 255]);
        assert!((contrast_ratio(black, white) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(white, white) - 1.0).abs() < 1e-9);
        // The order does not matter, and the published value for #777 on white is 4.48.
        let grey = [0x77, 0x77, 0x77];
        assert!((contrast_ratio(white, grey) - contrast_ratio(grey, white)).abs() < 1e-12);
        assert!((contrast_ratio(grey, white) - 4.48).abs() < 0.01);
    }

    #[test]
    fn the_welcome_follows_the_folder_and_the_sessions() {
        let config = tempfile::tempdir().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let mut model = Model::new(std::env::temp_dir(), Located::default())
            .folder_unchosen()
            .remembering(Some(config.path().to_path_buf()));
        assert_eq!(model.welcome(), Some(Welcome::ChooseFolder));
        // The current directory nobody picked is not remembered.
        model.start();
        assert_eq!(remember::load(config.path()), None);
        // Choosing a folder moves on to the first task, and remembers it.
        model.use_folder(folder.path().to_path_buf());
        assert_eq!(model.welcome(), Some(Welcome::FirstTask));
        assert_eq!(remember::load(config.path()), folder.path().canonicalize().ok());
        // Typing the folder that is already open counts as choosing it.
        let mut same =
            Model::new(folder.path().to_path_buf(), Located::default()).folder_unchosen();
        same.apply_workspace();
        assert_eq!(same.welcome(), Some(Welcome::FirstTask));
        // Once there is a session, or a task was run, there is nothing to welcome.
        model.sessions.push(SessionRow {
            id: "s1".into(),
            created_at: "t".into(),
            updated_at: "t".into(),
            provider: "mock".into(),
            model: "m".into(),
            status: "verified".into(),
            workspace: "w".into(),
            parent_id: None,
        });
        assert_eq!(model.welcome(), None);
        same.located.path = Some(PathBuf::from("/bin/true"));
        same.task_text = "x".into();
        same.run_task();
        assert_eq!(same.welcome(), None);
    }

    /// Events as the store returns them, so the pure functions see real rows.
    fn stored(events: &[(&str, serde_json::Value)]) -> Vec<beast_kernel::Event> {
        let workspace = tempfile::tempdir().unwrap();
        let path = beast_store::db_path(workspace.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let store = beast_store::Store::open(&path).unwrap();
        store
            .create_session(&SessionRow {
                id: "s1".into(),
                created_at: "t".into(),
                updated_at: "t".into(),
                provider: "mock".into(),
                model: "m".into(),
                status: "running".into(),
                workspace: "w".into(),
                parent_id: None,
            })
            .unwrap();
        for (kind, payload) in events {
            store.append_event("s1", kind, payload.clone()).unwrap();
        }
        store.events("s1").unwrap()
    }

    fn call(
        id: &str,
        name: &str,
        arguments: serde_json::Value,
    ) -> (&'static str, serde_json::Value) {
        (
            "model_response",
            serde_json::json!({"text": "", "message": {"blocks": [
                {"type": "tool_call", "id": id, "name": name, "arguments": arguments}
            ]}}),
        )
    }

    fn result(
        id: &str,
        name: &str,
        output: &str,
        exit_code: i32,
        files: &[&str],
    ) -> (&'static str, serde_json::Value) {
        (
            "tool_result",
            serde_json::json!({"id": id, "name": name, "output": output, "exit_code": exit_code,
                "is_error": exit_code != 0, "files": files}),
        )
    }

    #[test]
    fn test_counts_are_read_from_cargo_and_pytest_summaries() {
        let cargo = "running 2 tests\ntest a ... ok\ntest b ... FAILED\n\n\
                     test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured\n\n\
                     test result: ok. 4 passed; 0 failed; 0 ignored\n";
        assert_eq!(parse_test_counts(cargo), Some(TestCounts { passed: 5, failed: 1 }));
        let pytest = "collected 5 items\n\n=== 2 failed, 3 passed in 0.12s ===\n";
        assert_eq!(parse_test_counts(pytest), Some(TestCounts { passed: 3, failed: 2 }));
        assert_eq!(
            parse_test_counts("3 passed in 0.1s"),
            Some(TestCounts { passed: 3, failed: 0 })
        );
        assert_eq!(parse_test_counts("ok  \tpkg\t0.01s\n"), None);
    }

    #[test]
    fn the_conversation_turns_stored_events_into_a_task_a_reply_and_tool_cards() {
        let events = stored(&[
            ("user_instruction", serde_json::json!({"text": "fix the test"})),
            call("c1", "read_file", serde_json::json!({"path": "src/lib.rs"})),
            result("c1", "read_file", "fn a() {}", 0, &[]),
            call(
                "c2",
                "write_file",
                serde_json::json!({"path": "src/lib.rs", "content": "a\nb\nc\n"}),
            ),
            result("c2", "write_file", "wrote src/lib.rs", 0, &["src/lib.rs"]),
            call("c3", "shell", serde_json::json!({"command": "cargo test"})),
            result("c3", "shell", "test result: FAILED. 2 passed; 1 failed; 0 ignored", 101, &[]),
            call("c4", "shell", serde_json::json!({"command": "ls -la"})),
            result("c4", "shell", "total 0", 0, &[]),
            call("c5", "shell", serde_json::json!({"command": "sleep 9"})),
            ("model_response", serde_json::json!({"text": "I changed it, but one test fails."})),
        ]);
        let items = reply_items(&events);
        assert_eq!(items[0], Item::User("fix the test".into()));
        let cards: Vec<&Card> = items
            .iter()
            .filter_map(|item| if let Item::Tool(card) = item { Some(card) } else { None })
            .collect();
        assert_eq!(cards.len(), 5);
        assert_eq!((cards[0].kind, cards[0].status), (CardKind::Read, CardStatus::Ok));
        assert_eq!(cards[0].title, "src/lib.rs");
        assert_eq!((cards[1].kind, cards[1].lines_written), (CardKind::Edit, Some(3)));
        assert_eq!(cards[2].kind, CardKind::Tests);
        assert_eq!(cards[2].status, CardStatus::Failed);
        assert_eq!(cards[2].exit_code, Some(101));
        assert_eq!(cards[2].tests, Some(TestCounts { passed: 2, failed: 1 }));
        assert_eq!(
            (cards[3].kind, cards[3].status, cards[3].exit_code),
            (CardKind::Shell, CardStatus::Ok, Some(0))
        );
        assert_eq!(cards[3].output, "total 0");
        assert_eq!(cards[4].status, CardStatus::Running, "no result yet");
        assert_eq!(
            items.last(),
            Some(&Item::Assistant("I changed it, but one test fails.".into()))
        );
    }

    #[test]
    fn the_contract_chip_says_which_way_the_check_went() {
        let chip = |verdict: &str, checks: u32| {
            let events = stored(&[(
                "verification",
                serde_json::json!({"verdict": verdict, "checks": checks}),
            )]);
            let chip = contract_chip(&events).unwrap();
            (chip.tone, chip.headline)
        };
        assert_eq!(chip("verified", 2), (Tone::Good, "Verified — 2 checks passed".into()));
        assert_eq!(chip("verified", 1).1, "Verified — 1 check passed");
        assert_eq!(chip("rejected", 3), (Tone::Problem, "Not verified — a check failed".into()));
        assert_eq!(chip("incomplete", 0), (Tone::Caution, "Not verified — no check ran".into()));
        assert_eq!(chip("incomplete", 1).1, "Not verified — the checks are incomplete");
        assert_eq!(chip("budget_exhausted", 0).1, "Not verified — stopped early");
        assert_eq!(chip("blocked", 0).1, "Not verified — blocked");
        assert_eq!(contract_chip(&stored(&[])), None);
    }

    #[test]
    fn the_meters_fit_on_one_line() {
        let state = WatchState {
            cost_micros: 1_234_567,
            requests: 4,
            tool_calls: 3,
            input_tokens: 10,
            output_tokens: 2,
            ..WatchState::default()
        };
        assert_eq!(
            meter_summary(&state),
            "$1.2345 · 4 requests · 3 tool calls · 10 tokens in, 2 out"
        );
    }

    #[test]
    fn titles_and_dots_for_the_session_list() {
        assert_eq!(title_from_task("\n  fix the parser\nand more"), "fix the parser");
        let long = "x".repeat(60);
        let title = title_from_task(&long);
        assert_eq!(title.chars().count(), 45);
        assert!(title.ends_with('…'));
        assert_eq!(title_from_task(""), "");
        assert_eq!(status_tone("running"), Tone::Working);
        assert_eq!(status_tone("verified"), Tone::Good);
        assert_eq!(status_tone("unverified"), Tone::Caution);
        assert_eq!(status_tone("blocked"), Tone::Problem);
    }

    #[test]
    fn sessions_are_grouped_into_today_yesterday_and_earlier() {
        let today = day_number("2026-12-10T00:00:00Z").unwrap();
        assert_eq!(day_number("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            day_number("2000-03-01T00:00:00Z").unwrap()
                - day_number("2000-02-28T23:00:00Z").unwrap(),
            2
        );
        assert_eq!(day_number("garbage"), None);
        assert_eq!(day_of("2026-12-10T23:59:59.999Z", today), Day::Today);
        assert_eq!(day_of("2026-12-09T00:00:00.000Z", today), Day::Yesterday);
        assert_eq!(day_of("2026-12-08T12:00:00.000Z", today), Day::Earlier);
        assert_eq!(day_of("t", today), Day::Earlier);
        let row = |created: &str| SessionRow {
            id: created.into(),
            created_at: created.into(),
            updated_at: created.into(),
            provider: "mock".into(),
            model: "m".into(),
            status: "verified".into(),
            workspace: "w".into(),
            parent_id: None,
        };
        let rows =
            [row("2026-12-10T09:00:00Z"), row("2026-12-10T08:00:00Z"), row("2026-12-01T08:00:00Z")];
        assert_eq!(
            group_sessions(&rows, today),
            vec![(Day::Today, vec![0, 1]), (Day::Earlier, vec![2])]
        );
        assert!(today_number() > 20_000, "today is after 2024");
    }

    /// A repository in a temp dir, made with the real `git`.
    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-q", "-b", "main"]);
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.txt"), "one\ntwo\nthree\nfour\n").unwrap();
        std::fs::write(dir.path().join("sub/deep.txt"), "deep\n").unwrap();
        std::fs::write(dir.path().join("keep.txt"), "keep\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "first"]);
        std::fs::write(dir.path().join("a.txt"), "one\nTWO\nthree\nfour\nfive\n").unwrap();
        std::fs::write(dir.path().join("sub/deep.txt"), "deeper\n").unwrap();
        std::fs::write(dir.path().join("new.txt"), "x\ny\n").unwrap();
        dir
    }

    /// Real `git` with a deadline that does not matter to a test.
    fn patient_git() -> Git {
        Git::new(Arc::new(AtomicBool::new(false)), Duration::from_secs(60))
    }

    /// A folder with a stand-in `git` that records its pid, one line a call,
    /// in `git.pids` beside it, and then sleeps for 30 seconds.
    fn slow_git() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("git");
        std::fs::write(
            &script,
            "#!/bin/sh\necho $$ >> \"$(dirname \"$0\")/git.pids\"\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        dir
    }

    /// The pids the stand-in `git` in `dir` was started with.
    fn slow_git_pids(dir: &std::path::Path) -> Vec<i32> {
        std::fs::read_to_string(dir.join("git.pids"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect()
    }

    #[test]
    fn a_git_that_does_not_answer_is_killed_at_the_deadline_and_the_panel_says_so() {
        let repo = repo();
        let slow = slow_git();
        let limit = Duration::from_millis(300);
        let slow_one =
            || Git::new(Arc::new(AtomicBool::new(false)), limit).first_on_path(slow.path());
        let start = Instant::now();
        assert_eq!(slow_one().status(repo.path()), Err(Failure::TimedOut(limit)));
        assert!(start.elapsed() < Duration::from_secs(10), "the stand-in sleeps for 30 seconds");
        let pids = slow_git_pids(slow.path());
        assert_eq!(pids.len(), 1, "the stand-in ran");
        assert!(!alive(pids[0]), "the timed-out git was not killed");
        // A timeout is not retried as if `HEAD` were missing: one call, one process.
        assert_eq!(slow_one().diff(repo.path(), "a.txt", false), Err(Failure::TimedOut(limit)));
        assert_eq!(slow_git_pids(slow.path()).len(), 2);
        assert_eq!(slow_one().branch(repo.path()), None);
        // The panel's note names the timeout, not a missing repository.
        let GitBody::Refresh { note, files, .. } = run_git(
            &slow_one(),
            repo.path(),
            GitWork::Refresh { edited: Vec::new(), wanted: None },
        ) else {
            panic!("a refresh answers with a refresh");
        };
        let note = note.expect("a note");
        assert!(note.contains("git did not answer in 0.3s"), "{note}");
        assert!(!note.contains("not a git repository"), "{note}");
        assert!(files.is_empty());
        slow_git_pids(slow.path()).iter().for_each(|pid| assert!(!alive(*pid), "{pid}"));
        // The same repository with the real git answers.
        assert!(patient_git().status(repo.path()).is_ok());
    }

    #[test]
    fn a_raised_flag_kills_a_running_git_and_stops_one_not_yet_started() {
        let repo = repo();
        let slow = slow_git();
        let flag = Arc::new(AtomicBool::new(false));
        let git = Git::new(Arc::clone(&flag), Duration::from_secs(60)).first_on_path(slow.path());
        let raise = Arc::clone(&flag);
        let raiser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            raise.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        assert_eq!(git.status(repo.path()), Err(Failure::Cancelled));
        raiser.join().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the 60 second deadline was not the end"
        );
        let pids = slow_git_pids(slow.path());
        assert_eq!(pids.len(), 1);
        assert!(!alive(pids[0]), "the cancelled git was not killed");
        // With the flag up, no process starts at all.
        assert_eq!(git.diff(repo.path(), "a.txt", true), Err(Failure::Cancelled));
        assert_eq!(slow_git_pids(slow.path()).len(), 1);
    }

    #[test]
    fn a_stale_git_call_is_killed_when_a_newer_one_starts_and_the_newer_one_answers() {
        let repo = repo();
        let slow = slow_git();
        let mut model = Model::new(repo.path().to_path_buf(), Located::default());
        model.git_path = Some(slow.path().to_path_buf());
        model.refresh_git();
        let start = Instant::now();
        while slow_git_pids(slow.path()).is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "the slow git never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let older = slow_git_pids(slow.path())[0];
        assert!(alive(older) && model.git_busy());
        // The view changes: the old call is stale. The next one runs the real git.
        model.git_path = None;
        model.new_task();
        settle_git(&mut model);
        assert!(start.elapsed() < Duration::from_secs(15), "the new call waited for the old one");
        assert!(!alive(older), "the stale git was left running");
        assert_eq!(model.branch.as_deref(), Some("main"), "the newer call was answered");
        assert_eq!(slow_git_pids(slow.path()).len(), 1, "the real git did the second call");
        // A diff replaced by another choice is killed too, not only a refresh.
        model.git_path = Some(slow.path().to_path_buf());
        model.changes.files = vec![
            Changed { path: "a.txt".into(), state: ChangeState::Modified },
            Changed { path: "sub/deep.txt".into(), state: ChangeState::Modified },
        ];
        model.select_change("a.txt");
        while slow_git_pids(slow.path()).len() < 2 {
            assert!(start.elapsed() < Duration::from_secs(25), "the slow diff never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let slow_diff = slow_git_pids(slow.path())[1];
        model.git_path = None;
        model.select_change("sub/deep.txt");
        settle_git(&mut model);
        assert!(!alive(slow_diff), "the replaced diff was left running");
        let diff = model.changes.diff.as_ref().expect("the second file's diff");
        assert_eq!((diff.added, diff.removed), (1, 1));
    }

    #[test]
    fn git_status_and_a_diff_are_parsed_from_real_git_output() {
        let dir = repo();
        let root = dir.path();
        let git = patient_git();
        assert_eq!(git.branch(root), Some("main".to_string()));
        assert_eq!(git.prefix(root), "");
        let status = parse_status(&git.status(root).unwrap(), "");
        let code = |path: &str| status.iter().find(|f| f.path == path).map(|f| f.code.as_str());
        assert_eq!(code("a.txt"), Some(" M"));
        assert_eq!(code("new.txt"), Some("??"));
        assert_eq!(code("sub/deep.txt"), Some(" M"));
        assert_eq!(code("keep.txt"), None);

        // The session wrote a.txt, new.txt and keep.txt (which ended up as it was).
        let edited = vec!["a.txt".to_string(), "keep.txt".to_string(), "new.txt".to_string()];
        let files = changed_files(&edited, Some(&status));
        let seen: Vec<_> = files.iter().map(|f| (f.path.as_str(), f.state)).collect();
        assert_eq!(
            seen,
            [
                ("a.txt", ChangeState::Modified),
                ("new.txt", ChangeState::Untracked),
                ("keep.txt", ChangeState::Unchanged),
            ]
        );
        assert!(changed_files(&edited, None).iter().all(|f| f.state == ChangeState::Unknown));

        let text = git.diff(root, "a.txt", false).unwrap();
        let diff = parse_diff(&text);
        assert_eq!((diff.added, diff.removed), (2, 1));
        assert_eq!(diff.lines[0].kind, DiffKind::Header);
        assert!(diff
            .lines
            .iter()
            .any(|l| l.kind == DiffKind::Hunk && l.text.starts_with("@@ -1,4 +1,5 @@")));
        let find = |kind: DiffKind, text: &str| {
            diff.lines.iter().find(|l| l.kind == kind && l.text == text).unwrap().clone()
        };
        let removed = find(DiffKind::Removed, "two");
        assert_eq!((removed.old, removed.new), (Some(2), None));
        let added = find(DiffKind::Added, "TWO");
        assert_eq!((added.old, added.new), (None, Some(2)));
        let context = find(DiffKind::Context, "three");
        assert_eq!((context.old, context.new), (Some(3), Some(3)));
        let last = find(DiffKind::Added, "five");
        assert_eq!(last.new, Some(5));

        // A file git does not track yet is all new.
        let untracked = parse_diff(&git.diff(root, "new.txt", true).unwrap());
        assert_eq!((untracked.added, untracked.removed), (2, 0));
        assert!(untracked
            .lines
            .iter()
            .filter(|l| l.kind == DiffKind::Added)
            .all(|l| l.old.is_none()));
    }

    #[test]
    fn a_workspace_inside_a_repository_sees_paths_relative_to_itself() {
        let dir = repo();
        let sub = dir.path().join("sub");
        let git = patient_git();
        assert_eq!(git.prefix(&sub), "sub/");
        let status = parse_status(&git.status(&sub).unwrap(), "sub/");
        assert_eq!(status, vec![GitFile { code: " M".into(), path: "deep.txt".into() }]);
        let text = git.diff(&sub, "deep.txt", false).unwrap();
        assert_eq!(parse_diff(&text).added, 1);
    }

    #[test]
    fn a_folder_that_is_not_a_repository_has_no_status_and_no_branch() {
        let dir = tempfile::tempdir().unwrap();
        let git = patient_git();
        assert!(matches!(git.status(dir.path()), Err(Failure::Other(_))));
        assert_eq!(git.branch(dir.path()), None);
    }

    #[test]
    fn the_edited_files_come_from_successful_writes_only() {
        let events = stored(&[
            call("c1", "write_file", serde_json::json!({"path": "./a.rs", "content": "x"})),
            result("c1", "write_file", "ok", 0, &["./a.rs"]),
            call("c2", "write_file", serde_json::json!({"path": "b.rs", "content": "x"})),
            result("c2", "write_file", "refused", 1, &["b.rs"]),
            call("c3", "shell", serde_json::json!({"command": "touch c.rs"})),
            result("c3", "shell", "", 0, &["c.rs"]),
            call("c4", "write_file", serde_json::json!({"path": "a.rs", "content": "y"})),
            result("c4", "write_file", "ok", 0, &["a.rs"]),
        ]);
        assert_eq!(edited_paths(&events), vec!["a.rs".to_string()]);
    }

    #[test]
    fn the_model_lists_a_sessions_changes_and_selects_a_diff() {
        let dir = repo();
        let mut model = Model::new(dir.path().to_path_buf(), Located::default());
        model.refresh_git();
        settle_git(&mut model);
        assert_eq!(model.branch.as_deref(), Some("main"));
        assert!(model.changes.files.is_empty(), "no session, no session files");
        model.changes.files = vec![Changed { path: "a.txt".into(), state: ChangeState::Modified }];
        model.select_change("a.txt");
        assert_eq!(model.changes.note.as_deref(), Some("Reading the diff…"));
        settle_git(&mut model);
        assert_eq!(model.changes.diff.as_ref().map(|d| (d.added, d.removed)), Some((2, 1)));
        assert_eq!(model.changes.note, None, "the waiting note goes when the diff arrives");
        // With nothing picked, a refresh shows the first changed file.
        model.changes.selected = None;
        model.changes.diff = None;
        model.refresh_git();
        settle_git(&mut model);
        assert_eq!(model.changes.selected, None, "no session files, so nothing to pick");
        assert!(model.changes.raw.is_empty() && model.changes.diff.is_none());
        model.new_task();
        assert!(model.changes.files.is_empty() && model.changes.diff.is_none());
    }

    /// Tick until `git` has nothing left to report.
    fn settle_git(model: &mut Model) {
        model.tick();
        let start = Instant::now();
        while model.git_busy() {
            assert!(start.elapsed() < Duration::from_secs(20), "git did not answer");
            model.tick();
            std::thread::sleep(Duration::from_millis(5));
        }
        model.tick();
    }

    #[test]
    fn git_runs_off_the_window_thread_and_a_stale_answer_is_dropped() {
        let dir = repo();
        let mut model = Model::new(dir.path().to_path_buf(), Located::default());
        model.refresh_git();
        // The request returned at once, and nothing is applied except by a tick.
        assert_eq!(model.branch, None);
        assert!(model.git_busy());
        settle_git(&mut model);
        assert_eq!(model.branch.as_deref(), Some("main"));

        let reply = |generation: u64, workspace: PathBuf, branch: &str| GitReply {
            generation,
            workspace,
            body: GitBody::Refresh {
                branch: Some(branch.into()),
                files: Vec::new(),
                note: None,
                picked: None,
            },
        };
        // An answer asked before the selection or session changed is dropped, and asked again.
        let old = model.git_generation;
        model.git_stale();
        model.git_inflight += 1;
        model.git_refreshing = true;
        let stale = reply(old, model.workspace.clone(), "stale");
        model.git_tx.send(stale).unwrap();
        model.poll_git();
        assert_ne!(model.branch.as_deref(), Some("stale"));
        settle_git(&mut model);
        assert_eq!(model.branch.as_deref(), Some("main"), "the dropped refresh was run again");
        // So is an answer for another workspace.
        model.git_inflight += 1;
        let elsewhere = reply(model.git_generation, PathBuf::from("/elsewhere"), "other");
        model.git_tx.send(elsewhere).unwrap();
        model.poll_git();
        assert_eq!(model.branch.as_deref(), Some("main"));
        // A current one is applied.
        model.git_inflight += 1;
        let fresh = reply(model.git_generation, model.workspace.clone(), "fresh");
        model.git_tx.send(fresh).unwrap();
        model.poll_git();
        assert_eq!(model.branch.as_deref(), Some("fresh"));
    }

    #[test]
    fn a_diff_asked_for_and_then_replaced_by_another_choice_is_not_shown() {
        let dir = repo();
        let mut model = Model::new(dir.path().to_path_buf(), Located::default());
        // The first tick reads git once; let that finish before choosing files by hand.
        settle_git(&mut model);
        model.changes.files = vec![
            Changed { path: "a.txt".into(), state: ChangeState::Modified },
            Changed { path: "sub/deep.txt".into(), state: ChangeState::Modified },
        ];
        model.select_change("a.txt");
        model.select_change("sub/deep.txt");
        settle_git(&mut model);
        assert_eq!(model.changes.selected.as_deref(), Some("sub/deep.txt"));
        let diff = model.changes.diff.as_ref().expect("the second file's diff");
        assert_eq!((diff.added, diff.removed), (1, 1), "a.txt would be (2, 1)");
    }

    /// A stand-in for `beast` that records its pid under the name of the command
    /// it was given, prints a line, and sleeps. `exec` makes the pid the sleeper's.
    fn sleeping_beast(dir: &std::path::Path) -> Located {
        let script = dir.join("beast");
        std::fs::write(
            &script,
            "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in run|sbom|connect) name=$a;; esac; done\n\
             echo $$ > \"$(dirname \"$0\")/$name.pid\"\necho \"started $name\"\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        Located { path: Some(script), ..Located::default() }
    }

    fn alive(pid: i32) -> bool {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
    }

    fn pid_of(model: &mut Model, dir: &std::path::Path, name: &str) -> i32 {
        let start = Instant::now();
        let file = dir.join(format!("{name}.pid"));
        loop {
            model.tick();
            if let Some(pid) =
                std::fs::read_to_string(&file).ok().and_then(|text| text.trim().parse().ok())
            {
                return pid;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{name} never started");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn tick_until(model: &mut Model, what: &str, done: impl Fn(&Model) -> bool) {
        let start = Instant::now();
        while !done(model) {
            assert!(start.elapsed() < Duration::from_secs(20), "{what}");
            model.tick();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_task_and_a_tool_run_at_once_and_each_stop_ends_only_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let mut model = Model::new(dir.path().to_path_buf(), sleeping_beast(dir.path()));
        let sbom = crate::tools::mode_by_id("sbom").unwrap();
        model.task_text = "keep going".into();
        model.run_task();
        assert!(model.running());
        // A task does not block a tool, and a tool does not block the composer's reason.
        assert_eq!(model.tool_block_reason(), None);
        model.run_tool(sbom);
        assert_eq!(model.tool_note, None);
        assert_eq!(model.running_tool(), Some("Bill of materials"));
        let (task_pid, tool_pid) =
            (pid_of(&mut model, dir.path(), "run"), pid_of(&mut model, dir.path(), "sbom"));
        assert_ne!(task_pid, tool_pid);
        tick_until(&mut model, "no output from the tool", |m| {
            m.tool_run.as_ref().is_some_and(|run| run.text.contains("started sbom"))
        });
        assert!(alive(task_pid) && alive(tool_pid), "both run at the same time");
        assert!(model.running(), "starting the tool did not stop the task");
        // A second tool waits for the first: one tool at a time.
        assert!(model.tool_block_reason().is_some());

        // Stop the tool: the task goes on.
        model.cancel_tool();
        tick_until(&mut model, "the tool did not stop", |m| m.running_tool().is_none());
        assert!(!alive(tool_pid) && alive(task_pid), "Stop on the tool ended the task");
        assert!(model.running());
        let human = model.tool_run.as_ref().unwrap().human.clone().unwrap();
        assert_eq!(human.headline, "Stopped: you cancelled it");

        // Run the tool again, then stop the task: the tool goes on.
        std::fs::remove_file(dir.path().join("sbom.pid")).unwrap();
        model.run_tool(sbom);
        let tool_pid = pid_of(&mut model, dir.path(), "sbom");
        model.cancel();
        tick_until(&mut model, "the task did not stop", |m| !m.running());
        assert!(!alive(task_pid) && alive(tool_pid), "Stop on the task ended the tool");
        assert_eq!(model.running_tool(), Some("Bill of materials"));
        assert_eq!(model.run_status.as_ref().unwrap().headline, "Stopped: you cancelled the run");
        model.cancel_tool();
        tick_until(&mut model, "the tool did not stop", |m| m.running_tool().is_none());
        assert!(!alive(tool_pid));
    }

    /// What `beast subscriptions --json` reports for a CLI that is installed and can sign in.
    fn claude_can_sign_in() -> Record {
        Record {
            id: "claude".into(),
            name: "Claude".into(),
            installed: true,
            signed_in: None,
            detail: String::new(),
            login_command: vec!["claude".into(), "login".into()],
            can_run: true,
            reads_token_files: false,
            docs_url: None,
            binary: None,
        }
    }

    #[test]
    fn a_connect_runs_in_its_own_slot_beside_a_task_and_each_stop_ends_only_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let mut model = Model::new(dir.path().to_path_buf(), sleeping_beast(dir.path()));
        model.records = vec![claude_can_sign_in()];
        model.task_text = "keep going".into();
        model.run_task();
        let task_pid = pid_of(&mut model, dir.path(), "run");
        // A task does not turn Connect off, and Connect starts beside it.
        assert!(model.can_connect("claude"));
        model.connect("claude");
        assert_eq!(model.running_connect(), Some("claude"));
        let connect_pid = pid_of(&mut model, dir.path(), "connect");
        assert_ne!(task_pid, connect_pid);
        tick_until(&mut model, "no output from the connect", |m| {
            m.connect_output.contains("started connect")
        });
        assert!(alive(task_pid) && alive(connect_pid), "both run at the same time");
        assert!(model.running(), "starting the connect did not stop the task");
        assert_eq!(model.activity(), Some("Running beast run…"));
        // One connect at a time, and the running task still blocks a second task.
        assert!(!model.can_connect("claude"));
        assert!(model.run_block_reason().is_some_and(|reason| reason.contains("task is running")));
        model.connect("claude");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(pid_of(&mut model, dir.path(), "connect"), connect_pid, "a second connect ran");

        // Stop the connect: the task goes on, and the connect's output is final.
        model.cancel_connect();
        tick_until(&mut model, "the connect did not stop", |m| m.running_connect().is_none());
        assert!(!alive(connect_pid) && alive(task_pid), "Stop on the connect ended the task");
        assert!(model.running());
        assert!(
            model.connect_output.ends_with("Connect does not read credential files."),
            "{}",
            model.connect_output
        );
        assert!(model.can_connect("claude"), "the slot is free again");

        // Connect again, then Stop the task: the connect goes on.
        std::fs::remove_file(dir.path().join("connect.pid")).unwrap();
        model.connect("claude");
        let connect_pid = pid_of(&mut model, dir.path(), "connect");
        model.cancel();
        tick_until(&mut model, "the task did not stop", |m| !m.running());
        assert!(!alive(task_pid) && alive(connect_pid), "Stop on the task ended the connect");
        assert_eq!(model.running_connect(), Some("claude"));
        assert_eq!(model.activity(), Some("Running beast connect…"));
        assert_eq!(model.run_status.as_ref().unwrap().headline, "Stopped: you cancelled the run");

        // A new task starts beside the connect, and a workspace change stops neither.
        std::fs::remove_file(dir.path().join("run.pid")).unwrap();
        model.task_text = "again".into();
        assert_eq!(model.run_block_reason(), None, "a connect does not block a task");
        model.run_task();
        let task_pid = pid_of(&mut model, dir.path(), "run");
        model.workspace_text = other.path().display().to_string();
        model.apply_workspace();
        assert!(alive(task_pid) && alive(connect_pid), "the workspace change stopped something");
        assert!(model.running() && model.running_connect().is_some());
        assert_eq!(model.task_elsewhere(), Some(dir.path()));

        // Stop ends the task and the subscriptions read of the new folder, not the connect.
        model.cancel();
        tick_until(&mut model, "the task did not stop", |m| !m.running());
        tick_until(&mut model, "the read did not stop", |m| m.subscriptions_job.is_none());
        assert!(!alive(task_pid) && alive(connect_pid));
        model.cancel_connect();
        tick_until(&mut model, "the connect did not stop", |m| m.activity().is_none());
        assert!(!alive(connect_pid));
    }

    #[test]
    fn a_worker_that_is_serving_does_not_hold_the_tool_slot_and_each_stop_ends_only_its_own() {
        const SECRET: &str = "never-show-0123456789-abcdef";
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("beast");
        // Records its pid under the command it was given, echoes the secret it
        // was handed (as a careless worker might) and stays up.
        std::fs::write(
            &script,
            "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in serve|register) name=$a;; esac; done\n\
             echo $$ > \"$(dirname \"$0\")/$name.pid\"\n\
             echo \"started $name leak: $BEAST_GUI_SHARED_SECRET\"\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let located = Located { path: Some(script), ..Located::default() };
        let mut model = Model::new(dir.path().to_path_buf(), located);
        let fill = |model: &mut Model, id: &str, secret: &str| {
            let mode = crate::tools::mode_by_id(id).unwrap();
            let mut values = crate::tools::defaults(mode, None);
            let index = |field: &str| mode.fields.iter().position(|f| f.id == field).unwrap();
            values[index("secret")] = secret.into();
            if id == "workers-register" {
                values[index("addr")] = "127.0.0.1:7878".into();
            }
            *model.form(mode) = values;
            mode
        };

        let serve = fill(&mut model, "workers-serve", SECRET);
        assert!(serve.long);
        model.run_tool(serve);
        assert_eq!(model.tool_note, None);
        assert_eq!(model.running_serve(), Some("Start a worker"));
        // The worker listens in its own slot: the tool slot is free, so a register runs.
        assert_eq!(model.tool_block_reason(), None);
        assert_eq!(model.running_tool(), None);
        let register = fill(&mut model, "workers-register", SECRET);
        model.run_tool(register);
        assert_eq!(model.tool_note, None);
        assert_eq!(model.running_tool(), Some("Workers"));
        let (serve_pid, register_pid) =
            (pid_of(&mut model, dir.path(), "serve"), pid_of(&mut model, dir.path(), "register"));
        assert_ne!(serve_pid, register_pid);
        tick_until(&mut model, "no output from both", |m| {
            m.serve_run.as_ref().is_some_and(|run| run.text.contains("started serve"))
                && m.tool_run.as_ref().is_some_and(|run| run.text.contains("started register"))
        });
        assert!(alive(serve_pid) && alive(register_pid), "both run at the same time");
        // Each slot takes one run at a time, and each page finds its own card.
        assert!(model.slot_block_reason(true).is_some());
        assert!(model.tool_block_reason().is_some());
        assert_eq!(model.run_of("workers-serve").unwrap().key, "workers-serve");
        assert_eq!(model.run_of("workers-register").unwrap().key, "workers-register");
        // The secret reached the children, and is in no preview, command, card or output.
        for run in [model.serve_run.as_ref().unwrap(), model.tool_run.as_ref().unwrap()] {
            assert!(run.text.contains("leak: ••••••••"), "{}", run.text);
            assert!(!format!("{run:?}").contains(SECRET), "{run:?}");
            assert!(run.command.contains("--secret-env BEAST_GUI_SHARED_SECRET"), "{run:?}");
        }
        assert!(!model.tool_command(serve).unwrap().contains(SECRET));

        // Stop the worker: the register goes on.
        model.cancel_serve();
        tick_until(&mut model, "the worker did not stop", |m| m.running_serve().is_none());
        assert!(!alive(serve_pid) && alive(register_pid), "Stop on the worker ended the tool");
        assert_eq!(model.running_tool(), Some("Workers"));
        assert_eq!(model.slot_block_reason(true), None);
        let human = model.serve_run.as_ref().unwrap().human.clone().unwrap();
        assert_eq!(human.headline, "Stopped: you cancelled it");
        assert!(model.serve_secret.is_none(), "the secret is forgotten when the worker ends");
        assert!(!format!("{:?}", model.serve_run).contains(SECRET));

        // Start it again, then stop the tool: the worker goes on.
        std::fs::remove_file(dir.path().join("serve.pid")).unwrap();
        model.run_tool(serve);
        let serve_pid = pid_of(&mut model, dir.path(), "serve");
        model.cancel_tool();
        tick_until(&mut model, "the tool did not stop", |m| m.running_tool().is_none());
        assert!(!alive(register_pid) && alive(serve_pid), "Stop on the tool ended the worker");
        assert_eq!(model.running_serve(), Some("Start a worker"));
        model.cancel_serve();
        tick_until(&mut model, "the worker did not stop", |m| m.running_serve().is_none());
        assert!(!alive(serve_pid));
    }

    #[test]
    fn a_workspace_change_reads_subscriptions_without_stopping_the_running_task() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let mut model = Model::new(dir.path().to_path_buf(), sleeping_beast(dir.path()));
        model.task_text = "keep going".into();
        model.run_task();
        let run_pid = pid_of(&mut model, dir.path(), "run");
        assert_eq!(model.task_elsewhere(), None, "the task runs in the workspace shown");

        // Switching folder starts a subscriptions read for the new one, in its own slot.
        model.workspace_text = other.path().display().to_string();
        model.apply_workspace();
        assert!(model.subscriptions_job.is_some(), "the read started");
        assert!(alive(run_pid), "the workspace change stopped the task");
        assert!(model.running());
        assert_eq!(model.activity(), Some("Running beast run…"));
        assert_eq!(model.task_elsewhere(), Some(dir.path()));
        assert!(model.before_run.is_none(), "the old folder's session snapshot is dropped");

        // A new read replaces the last read, not the task.
        model.load_subscriptions();
        assert!(alive(run_pid) && model.running());

        // Stop asks both to end; the task's process goes.
        model.cancel();
        tick_until(&mut model, "the task did not stop", |m| !m.running());
        tick_until(&mut model, "the read did not stop", |m| m.activity().is_none());
        assert!(!alive(run_pid));
        assert_eq!(model.task_elsewhere(), None);
    }

    #[test]
    fn a_tool_finishing_does_not_forget_the_task_that_is_still_starting() {
        let dir = tempfile::tempdir().unwrap();
        let mut model = Model::new(dir.path().to_path_buf(), sleeping_beast(dir.path()));
        model.task_text = "keep going".into();
        model.run_task();
        assert!(model.before_run.is_some());
        model.run_tool(crate::tools::mode_by_id("sbom").unwrap());
        pid_of(&mut model, dir.path(), "sbom");
        model.cancel_tool();
        tick_until(&mut model, "the tool did not stop", |m| m.running_tool().is_none());
        assert!(model.before_run.is_some(), "the task still waits to find its session");
        model.cancel();
        tick_until(&mut model, "the task did not stop", |m| !m.running());
    }

    #[test]
    fn a_shared_secret_reaches_the_child_but_appears_in_no_preview_card_or_output() {
        const SECRET: &str = "never-show-0123456789-abcdef";
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("beast");
        // Echoes its arguments, whether the variable arrived, the secret itself on
        // both streams (as a careless program might) and then fails.
        std::fs::write(
            &script,
            "#!/bin/sh\necho \"argv: $*\"\necho \"length: ${#BEAST_GUI_SHARED_SECRET}\"\n\
             echo \"leak: $BEAST_GUI_SHARED_SECRET\"\necho \"leak: $BEAST_GUI_SHARED_SECRET\" >&2\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let located = Located { path: Some(script), ..Located::default() };
        let mut model = Model::new(dir.path().to_path_buf(), located);
        let mode = crate::tools::mode_by_id("workers-register").unwrap();
        let mut values = crate::tools::defaults(mode, None);
        values[0] = "127.0.0.1:7878".into();
        values[1] = SECRET.into();
        *model.form(mode) = values;
        let will_run = model.tool_command(mode).unwrap();
        assert!(!will_run.contains(SECRET), "{will_run}");
        assert!(
            will_run.ends_with(
                "workers register --addr 127.0.0.1:7878 --secret-env BEAST_GUI_SHARED_SECRET"
            ),
            "{will_run}"
        );
        model.run_tool(mode);
        assert_eq!(model.tool_note, None);
        tick_until(&mut model, "the tool did not finish", |m| {
            m.tool_run.as_ref().is_some_and(|run| !run.running())
        });
        let run = model.tool_run.clone().unwrap();
        // The child did get the secret (its length arrived), so the test is not empty.
        assert!(run.text.contains(&format!("length: {}", SECRET.len())), "{}", run.text);
        assert!(run.text.contains("argv: --workspace"), "{}", run.text);
        assert!(run.text.contains("--secret-env BEAST_GUI_SHARED_SECRET"), "{}", run.text);
        assert!(run.text.contains("leak: ••••••••"), "{}", run.text);
        // Nothing the window can show or log holds the text.
        assert!(!format!("{run:?}").contains(SECRET), "{run:?}");
        assert!(!will_run.contains(SECRET) && !run.command.contains(SECRET));
        assert!(model.tool_secret.is_none(), "the secret is forgotten when the tool ends");
        // A form with no secret, or a short one, is refused and says nothing of it.
        let mut short = crate::tools::defaults(mode, None);
        short[0] = "127.0.0.1:7878".into();
        short[1] = "short".into();
        *model.form(mode) = short;
        model.run_tool(mode);
        assert_eq!(
            model.tool_note.as_deref(),
            Some("Shared secret must be at least 16 characters long.")
        );
    }

    #[test]
    fn a_new_task_clears_the_conversation_and_a_sent_task_shows_until_its_session_exists() {
        let mut model = Model::new(PathBuf::from("/w"), Located::default());
        model.located.path = Some(PathBuf::from("/no/such/beast"));
        model.selected_session = Some("old".into());
        model.task_text = "  add tests  ".into();
        model.run_task();
        assert_eq!(model.pending_task.as_deref(), Some("add tests"));
        assert!(model.task_text.is_empty() && model.selected_session.is_none());
        model.new_task();
        assert_eq!(model.pending_task, None);
        assert_eq!(model.welcome(), Some(Welcome::FirstTask));
    }

    #[test]
    fn run_command_preview_is_the_command_run_sends() {
        let mut model = Model::new(PathBuf::from("/w x"), Located::default());
        assert!(model
            .run_command_preview()
            .ends_with("run --task '<task>' --provider mock --json"));
        model.task_text = "fix it".into();
        assert_eq!(
            model.run_command_preview(),
            "beast --workspace '/w x' run --task 'fix it' --provider mock --json"
        );
    }
}
