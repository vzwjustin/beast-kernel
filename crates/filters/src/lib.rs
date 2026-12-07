//! Output filters for tool results.
//!
//! A filter may shorten text. It must not change the exit code, and it must not
//! hide a failing command behind a success marker.
//!
//! Rule kinds are `drop_line`, `keep_line`, `drop_unless`, and `drop_line_if_kept`.
//! `keep_line` protects a match the same way a safety line is protected.
//! `drop_unless` drops lines that are neither a match nor a safety line.
//! `drop_line_if_kept` drops matches only when a `when_kept` line survives;
//! otherwise those matches stay and are protected the same way as `keep_line`.
//! The `regex` crate has no look-around, so `drop_unless` and `drop_line_if_kept`
//! express priority that one pattern cannot.

use regex::Regex;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterMode {
    Raw,
    Compact,
    Summarized,
    Diagnostic,
    Adaptive,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FilterRule {
    pub kind: String,
    pub regex: Option<String>,
    pub max_lines: Option<usize>,
    #[serde(default)]
    pub when_kept: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FilterPack {
    pub id: String,
    pub match_command: Option<String>,
    #[serde(default)]
    pub rules: Vec<FilterRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filtered {
    pub text: String,
    pub exit_code: i32,
    pub bytes_in: usize,
    pub bytes_out: usize,
    pub mode: String,
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Copy)]
enum RuleKind {
    DropLine,
    KeepLine,
    DropUnless,
    DropLineIfKept,
}

struct CompiledRule<'a> {
    pack_id: &'a str,
    kind: RuleKind,
    regex: Regex,
    when_kept: Option<Regex>,
}

#[must_use]
pub fn builtin_packs() -> Vec<FilterPack> {
    vec![
        pack(
            "cargo",
            Some(r"(^|\s)cargo(\s|$)"),
            vec![
                drop_line(r"^\s*Compiling "),
                drop_line(r"^\s*Downloading "),
                drop_line(r"^\s*Downloaded "),
            ],
        ),
        pack("rustc", Some(r"(^|\s)rustc(\s|$)"), vec![drop_line(r"^\s*Compiling ")]),
        pack(
            "git",
            Some(r"(^|\s)git(\s|$)"),
            vec![drop_line(r"^hint:"), drop_line(r"^remote: Counting objects")],
        ),
        pack(
            "pytest",
            Some(r"(^|\s)pytest(\s|$)"),
            vec![drop_line(r"^\.+$"), drop_line(r"^platform ")],
        ),
        pack(
            "npm",
            Some(r"(^|\s)(npm|pnpm|yarn)(\s|$)"),
            vec![drop_line(r"^npm (notice|WARN deprecated)")],
        ),
        pack(
            "docker",
            Some(r"(^|\s)docker(\s|$)"),
            vec![
                keep_line(r"(?i)\bnon-zero\b"),
                keep_line(r"(?i)\bexit code:\s*[1-9]\d*"),
                drop_line(r"^#\d+ \[(internal|auth)\]"),
                drop_line(r"^#\d+ transferring "),
                drop_line(r"^#\d+ DONE "),
                drop_line(r"^#\d+ CACHED\b"),
                drop_line(
                    r"^#\d+ (extracting|resolve |writing image|naming to|exporting |preparing|unpacking|sha256:)",
                ),
                drop_line(r"^Sending build context\b"),
                drop_line(r"^ ---> "),
                drop_line(r"^Removing intermediate container\b"),
                drop_line(r"^Successfully (built|tagged) "),
                drop_line(r"^Step \d+/\d+ :"),
            ],
        ),
        pack(
            "journalctl",
            Some(r"(^|\s)journalctl(\s|$)"),
            vec![drop_unless(
                r"(?i)(<err>|<warning>|\bpriority\b\s*[=:]?\s*(err|warning)\b|\berror\b|\bfailed\b)",
            )],
        ),
        pack(
            "go-test",
            Some(r"(^|\s)go\s+test(\s|$)"),
            vec![
                keep_line(r"--- FAIL:"),
                keep_line(r"\.go:\d+:"),
                keep_line(r"^FAIL\b"),
                drop_line(r"^=== "),
                drop_line(r"^--- PASS:"),
                drop_line(r"^--- SKIP:"),
                drop_line(r"^PASS$"),
                drop_line(r"^ok\s+"),
                drop_line(r"^\?\s+"),
            ],
        ),
        pack(
            "terraform",
            Some(r"(^|\s)terraform(\s|$)"),
            vec![
                keep_line(r"Error:"),
                keep_line(r"Failed"),
                drop_line(r"(?:^|: )Refreshing state\.\.\."),
            ],
        ),
        pack(
            "kubectl",
            Some(r"(^|\s)kubectl(\s|$)"),
            vec![
                keep_line(r"Error"),
                keep_line(r"Failed"),
                drop_line(r"^(?:NAMESPACE\s+)?NAME\s+(?:READY\s+)?STATUS\b"),
                drop_line(r"^No resources found\b"),
            ],
        ),
        pack(
            "gradle",
            Some(r"(^|\s)gradle(\s|$)"),
            vec![
                keep_line(r"FAILED"),
                keep_line(r"error:"),
                drop_line(r"^Downloading "),
                drop_line(r"^> Task "),
            ],
        ),
        pack(
            "pip",
            Some(r"(^|\s)pip(\s|$)"),
            vec![
                keep_line(r"ERROR"),
                keep_line(r"Failed"),
                drop_line(r"Collecting "),
                drop_line(r"Downloading "),
            ],
        ),
        pack(
            "maven",
            Some(r"(^|\s)(mvn|maven)(\s|$)"),
            vec![
                keep_line(r"BUILD FAILURE"),
                keep_line(r"ERROR"),
                drop_line(r"Downloading from "),
                drop_line(r"Progress "),
            ],
        ),
        pack(
            "cmake",
            Some(r"(^|\s)cmake(\s|$)"),
            vec![keep_line(r"CMake Error"), keep_line(r"FAILED"), drop_line(r"^-- ")],
        ),
        pack(
            "clippy",
            Some(r"(^|\s)clippy(\s|$)"),
            vec![keep_line(r"error"), keep_line(r"warning:"), drop_line(r"^\s*Checking ")],
        ),
        pack(
            "rustfmt",
            Some(r"(^|\s)(rustfmt(\s|$)|cargo\s+fmt(\s|$))"),
            vec![
                keep_line(r"error:"),
                drop_line(r"^Spent "),
                // Only a line that starts with `error` is rustfmt's own
                // error. A diff body line that mentions the word must not
                // remove the `Diff in` lines, which name the files.
                drop_line_if_kept(r"^Diff in ", r"^error"),
            ],
        ),
        pack(
            "make",
            Some(r"(^|\s)make(\s|$)"),
            vec![
                keep_line(r"error:"),
                keep_line(r"Error"),
                keep_line(r"FAILED"),
                keep_line(r"Stop\."),
                drop_line(r"^make: Entering directory\b"),
                drop_line(r"^make: Leaving directory\b"),
            ],
        ),
        pack(
            "vitest",
            Some(r"(^|\s)vitest(\s|$)"),
            vec![
                keep_line(r"FAIL"),
                keep_line(r"failed"),
                keep_line(r"Error"),
                keep_line(r"AssertionError"),
                drop_line(r"^\s*[✓✔√]\s+\S.*$"),
                drop_line(r"^\s*PASS\s+\S.*$"),
            ],
        ),
        pack(
            "jest",
            Some(r"(^|\s)jest(\s|$)"),
            vec![
                keep_line(r"FAIL"),
                keep_line(r"failed"),
                keep_line(r"Error"),
                keep_line(r"AssertionError"),
                drop_line(r"^\s*PASS\s+\S.*$"),
            ],
        ),
        pack(
            "phpunit",
            Some(r"(^|\s)phpunit(\s|$)"),
            vec![
                keep_line(r"FAILURES"),
                keep_line(r"Failed"),
                keep_line(r"Error"),
                keep_line(r"AssertionError"),
                drop_line(r"^\.+$"),
                drop_line(r"^OK \("),
            ],
        ),
        pack(
            "ctest",
            Some(r"(^|\s)ctest(\s|$)"),
            vec![
                keep_line(r"Failed"),
                keep_line(r"\*\*\*Failed"),
                keep_line(r"Error"),
                drop_line(r"^Start "),
                drop_line(r"^Test project"),
            ],
        ),
    ]
}

fn pack(id: &str, command: Option<&str>, rules: Vec<FilterRule>) -> FilterPack {
    FilterPack { id: id.to_string(), match_command: command.map(str::to_string), rules }
}

fn drop_line(regex: &str) -> FilterRule {
    rule("drop_line", regex, None)
}

fn keep_line(regex: &str) -> FilterRule {
    rule("keep_line", regex, None)
}

fn drop_unless(regex: &str) -> FilterRule {
    rule("drop_unless", regex, None)
}

fn drop_line_if_kept(regex: &str, when_kept: &str) -> FilterRule {
    rule("drop_line_if_kept", regex, Some(when_kept))
}

fn rule(kind: &str, regex: &str, when_kept: Option<&str>) -> FilterRule {
    FilterRule {
        kind: kind.into(),
        regex: Some(regex.into()),
        max_lines: None,
        when_kept: when_kept.map(str::to_string),
    }
}

fn parse_rule_kind(kind: &str) -> Option<RuleKind> {
    match kind {
        "drop_line" => Some(RuleKind::DropLine),
        "keep_line" => Some(RuleKind::KeepLine),
        "drop_unless" => Some(RuleKind::DropUnless),
        "drop_line_if_kept" => Some(RuleKind::DropLineIfKept),
        _ => None,
    }
}

pub fn parse_pack_toml(text: &str) -> Result<FilterPack, String> {
    toml::from_str(text).map_err(|error| error.to_string())
}

pub fn apply(
    command: &str,
    raw: &str,
    exit_code: i32,
    mode: FilterMode,
    extra: &[FilterPack],
) -> Filtered {
    let bytes_in = raw.len();
    if mode == FilterMode::Raw {
        return Filtered {
            text: raw.to_string(),
            exit_code,
            bytes_in,
            bytes_out: raw.len(),
            mode: "raw".into(),
            diagnostics: vec!["raw mode bypassed filtering".into()],
        };
    }

    let mode = match mode {
        FilterMode::Adaptive if exit_code != 0 => FilterMode::Diagnostic,
        FilterMode::Adaptive => FilterMode::Compact,
        other => other,
    };

    let builtin = builtin_packs();
    let safety = safety_regex();
    let mut diagnostics = Vec::new();
    let mut compiled = Vec::new();
    let mut extra_keep = Vec::new();
    for pack in builtin.iter().chain(extra) {
        if !pack_applies(pack, command) {
            continue;
        }
        compile_pack(pack, &mut compiled, &mut extra_keep, &mut diagnostics);
    }

    // The two lines this function adds at the end are how a reader learns
    // the exit status. A command that prints one of them is quoted, so its
    // output cannot pass for the harness's own line.
    let mut lines: Vec<String> = raw
        .lines()
        .map(|line| {
            if line.starts_with("exit_status:") || line.starts_with("failure_preserved:") {
                format!("output> {line}")
            } else {
                line.to_string()
            }
        })
        .collect();
    for rule in &compiled {
        apply_rule(rule, &safety, &mut extra_keep, &mut lines, &mut diagnostics);
    }

    dedup_lines(&mut lines);
    collapse_blank(&mut lines);

    if mode == FilterMode::Diagnostic {
        lines = diagnostic_window(&lines, &safety, &extra_keep);
    }
    if mode == FilterMode::Summarized {
        lines = summarize(&lines, raw, &safety, &extra_keep);
    }

    if exit_code != 0
        && !lines.iter().any(|line| {
            protected(line, &safety, &extra_keep) || line.starts_with("failure_preserved")
        })
    {
        lines.push("failure_preserved: command exited non-zero".into());
    }
    lines.push(format!("exit_status: {exit_code}"));
    let text = lines.join("\n");
    Filtered {
        bytes_out: text.len(),
        text,
        exit_code,
        bytes_in,
        mode: mode_name(mode).into(),
        diagnostics,
    }
}

fn pack_applies(pack: &FilterPack, command: &str) -> bool {
    match &pack.match_command {
        Some(pattern) => compiled_regex(pattern).is_some_and(|regex| regex.is_match(command)),
        None => true,
    }
}

fn compile_pack<'a>(
    pack: &'a FilterPack,
    compiled: &mut Vec<CompiledRule<'a>>,
    extra_keep: &mut Vec<Regex>,
    diagnostics: &mut Vec<String>,
) {
    for rule in &pack.rules {
        let Some(kind) = parse_rule_kind(&rule.kind) else {
            diagnostics.push(format!("{} unsupported rule {}", pack.id, rule.kind));
            continue;
        };
        let Some(pattern) = rule.regex.as_deref() else {
            diagnostics.push(format!("{} {} missing regex", pack.id, rule.kind));
            continue;
        };
        let Some(regex) = compiled_regex(pattern) else {
            diagnostics.push(format!("{pattern} is not a valid regex"));
            continue;
        };
        let Ok(when_kept) = compile_when_kept(
            pack.id.as_str(),
            &rule.kind,
            kind,
            rule.when_kept.as_deref(),
            diagnostics,
        ) else {
            continue;
        };
        if matches!(kind, RuleKind::KeepLine | RuleKind::DropUnless) {
            extra_keep.push(regex.clone());
        }
        compiled.push(CompiledRule { pack_id: pack.id.as_str(), kind, regex, when_kept });
    }
}

fn compile_when_kept(
    pack_id: &str,
    kind_name: &str,
    kind: RuleKind,
    when_kept: Option<&str>,
    diagnostics: &mut Vec<String>,
) -> Result<Option<Regex>, ()> {
    if !matches!(kind, RuleKind::DropLineIfKept) {
        return Ok(None);
    }
    let Some(pattern) = when_kept else {
        diagnostics.push(format!("{pack_id} {kind_name} missing when_kept"));
        return Err(());
    };
    match compiled_regex(pattern) {
        Some(regex) => Ok(Some(regex)),
        None => {
            diagnostics.push(format!("{pattern} is not a valid regex"));
            Err(())
        }
    }
}

fn apply_rule(
    rule: &CompiledRule<'_>,
    safety: &Regex,
    extra_keep: &mut Vec<Regex>,
    lines: &mut Vec<String>,
    diagnostics: &mut Vec<String>,
) {
    match rule.kind {
        RuleKind::KeepLine => {}
        RuleKind::DropLine => {
            reject_dropped(lines, diagnostics, rule.pack_id, safety, extra_keep, |line| {
                rule.regex.is_match(line)
            })
        }
        RuleKind::DropUnless => {
            reject_dropped(lines, diagnostics, rule.pack_id, safety, extra_keep, |line| {
                !rule.regex.is_match(line)
            })
        }
        RuleKind::DropLineIfKept => {
            let Some(when_kept) = rule.when_kept.as_ref() else {
                return;
            };
            if !kept_pattern_survives(lines, when_kept, &rule.regex, safety, extra_keep) {
                extra_keep.push(rule.regex.clone());
                return;
            }
            reject_dropped(lines, diagnostics, rule.pack_id, safety, extra_keep, |line| {
                rule.regex.is_match(line)
            });
        }
    }
}

fn kept_pattern_survives(
    lines: &[String],
    when_kept: &Regex,
    drop: &Regex,
    safety: &Regex,
    extra_keep: &[Regex],
) -> bool {
    lines.iter().any(|line| {
        when_kept.is_match(line) && (protected(line, safety, extra_keep) || !drop.is_match(line))
    })
}

fn reject_dropped(
    lines: &mut Vec<String>,
    diagnostics: &mut Vec<String>,
    pack_id: &str,
    safety: &Regex,
    extra_keep: &[Regex],
    should_drop: impl Fn(&str) -> bool,
) {
    lines.retain(|line| {
        if !should_drop(line) {
            return true;
        }
        if protected(line, safety, extra_keep) {
            diagnostics.push(format!("safety keep overrode drop in {pack_id} for a priority line"));
            return true;
        }
        false
    });
}

fn protected(line: &str, safety: &Regex, extra_keep: &[Regex]) -> bool {
    safety.is_match(line) || extra_keep.iter().any(|regex| regex.is_match(line))
}

fn mode_name(mode: FilterMode) -> &'static str {
    match mode {
        FilterMode::Raw => "raw",
        FilterMode::Compact => "compact",
        FilterMode::Summarized => "summarized",
        FilterMode::Diagnostic => "diagnostic",
        FilterMode::Adaptive => "adaptive",
    }
}

fn safety_regex() -> Regex {
    // `assert` must not match the count noun in `assertions`. The regex crate has no lookahead.
    compiled_regex(
        r"(?i)(error|warning|panic|fatal|assert(?:[^i]|i[^o]|io[^n]|$)|FAILED|fail:|exception)",
    )
    .expect("safety regex")
}

/// The most patterns kept compiled. Past it the cache is emptied, so a
/// stream of distinct patterns cannot grow it without bound.
const REGEX_CACHE_LIMIT: usize = 512;

/// `pattern` compiled, or `None` when it is not a valid regex.
///
/// Every shell result runs through the same few dozen patterns, and compiling
/// one costs far more than matching a line, so each is compiled once per
/// process. A pattern that failed to compile is remembered as failed.
fn compiled_regex(pattern: &str) -> Option<Regex> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Option<Regex>>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    // A poisoned lock still holds a usable map: entries are only ever whole.
    let mut cache = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(known) = cache.get(pattern) {
        return known.clone();
    }
    if cache.len() >= REGEX_CACHE_LIMIT {
        cache.clear();
    }
    let compiled = Regex::new(pattern).ok();
    cache.insert(pattern.to_string(), compiled.clone());
    compiled
}

/// Collapse a run of the same line into one copy and a count.
///
/// Only lines that follow each other are collapsed. A line that comes back
/// later, such as the `}` that closes a second function in a file or a
/// context line in a diff, is content and stays.
fn dedup_lines(lines: &mut Vec<String>) {
    let mut collapsed: Vec<String> = Vec::with_capacity(lines.len());
    let mut repeats = 0usize;
    let flush = |collapsed: &mut Vec<String>, repeats: &mut usize| {
        if *repeats > 0 {
            collapsed.push(format!("[the line above repeated {repeats} more time(s)]"));
            *repeats = 0;
        }
    };
    for line in lines.drain(..) {
        if !line.is_empty() && collapsed.last() == Some(&line) {
            repeats += 1;
            continue;
        }
        flush(&mut collapsed, &mut repeats);
        collapsed.push(line);
    }
    flush(&mut collapsed, &mut repeats);
    *lines = collapsed;
}

fn collapse_blank(lines: &mut Vec<String>) {
    let mut previous_blank = false;
    lines.retain(|line| {
        let blank = line.trim().is_empty();
        let keep = !(blank && previous_blank);
        previous_blank = blank;
        keep
    });
}

/// Lines kept after a line that matched: a panic's message, a compiler
/// error's location and its `expected ... found ...` line come after it.
const DIAGNOSTIC_LINES_AFTER: usize = 3;

/// Lines kept from the end of a failed command's output, matched or not.
/// The reason a command stopped is usually the last thing it printed.
const DIAGNOSTIC_TAIL_LINES: usize = 3;

fn diagnostic_window(lines: &[String], safety: &Regex, extra_keep: &[Regex]) -> Vec<String> {
    let mut keep = vec![false; lines.len()];
    for (index, line) in lines.iter().enumerate() {
        if protected(line, safety, extra_keep) {
            let from = index.saturating_sub(1);
            let to = (index + DIAGNOSTIC_LINES_AFTER).min(lines.len() - 1);
            for flag in &mut keep[from..=to] {
                *flag = true;
            }
        }
    }
    if keep.iter().any(|flag| *flag) {
        let tail = lines.len().saturating_sub(DIAGNOSTIC_TAIL_LINES);
        for flag in &mut keep[tail..] {
            *flag = true;
        }
    }
    if !keep.iter().any(|flag| *flag) {
        return lines.to_vec();
    }
    lines
        .iter()
        .enumerate()
        .filter(|&(index, _)| keep[index])
        .map(|(_, line)| line.clone())
        .collect()
}

fn summarize(lines: &[String], raw: &str, safety: &Regex, extra_keep: &[Regex]) -> Vec<String> {
    if let Some(json_lines) = summarize_json(raw) {
        return json_lines;
    }
    let mut summary =
        vec![format!("lines_in: {}", raw.lines().count()), format!("lines_kept: {}", lines.len())];
    summary.extend(lines.iter().filter(|line| protected(line, safety, extra_keep)).cloned());
    summary
}

fn summarize_json(raw: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    match value {
        serde_json::Value::Array(items) => {
            let mut lines = vec![format!("json_array_len: {}", items.len())];
            for item in items {
                let status = item.get("status").and_then(|value| value.as_str()).unwrap_or("");
                if matches!(status.to_ascii_lowercase().as_str(), "fail" | "failed" | "error") {
                    lines.push(item.to_string());
                }
            }
            Some(lines)
        }
        serde_json::Value::Object(map) => Some(vec![format!("json_fields: {}", map.len())]),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pattern_is_compiled_once_and_a_bad_one_stays_bad_past_the_cache_limit() {
        let good = super::compiled_regex(r"^cache-test-\d+$").unwrap();
        assert!(good.is_match("cache-test-42"));
        assert!(super::compiled_regex("(unclosed").is_none());
        // More distinct patterns than the cache holds: it empties and goes on.
        for index in 0..=super::REGEX_CACHE_LIMIT {
            assert!(super::compiled_regex(&format!("^limit-{index}$")).is_some());
        }
        assert!(super::compiled_regex(r"^cache-test-\d+$").unwrap().is_match("cache-test-7"));
        assert!(super::compiled_regex("(unclosed").is_none());
    }

    use super::{apply, builtin_packs, parse_pack_toml, FilterMode, FilterPack, FilterRule};

    const CARGO_FAIL: &str = "\
   Compiling beast v0.1.0
   Compiling serde v1.0.0
    Downloading crates ...
error[E0425]: cannot find value `missing` in this scope
  --> src/lib.rs:10:5
warning: unused variable: `x`
error: could not compile `beast` (lib) due to 1 previous error
";

    const DOCKER_FAIL: &str = concat!(
        "Sending build context to Docker daemon  3.072kB\n",
        " ---> a1b2c3d4e5f6\n",
        "Removing intermediate container deadbeefcafe\n",
        "Successfully built aabbccddeeff\n",
        "Successfully tagged app:latest\n",
        "Step 3/5 : RUN cargo build --release\n",
        "#1 [internal] load build definition from Dockerfile\n",
        "#1 transferring dockerfile: 90B done\n",
        "#1 DONE 0.0s\n",
        "#2 [auth] library/rust:pull token for registry-1.docker.io\n",
        "#2 DONE 0.3s\n",
        "#3 [internal] load metadata for docker.io/library/rust:1.88\n",
        "#4 resolve docker.io/library/rust:1.88 done\n",
        "#4 CACHED\n",
        "#6 sha256:abcdef 0B / 0B\n",
        "#7 extracting sha256:abc123\n",
        "#5 [2/2] RUN cargo build --release\n",
        "#5 0.842 error: could not compile `app` (bin) due to 1 previous error\n",
        "#5 ERROR: process '/bin/sh -c cargo build --release' did not complete successfully: exit code: 101\n",
        "------\n",
        " > [2/2] RUN cargo build --release:\n",
        "------\n",
        "Dockerfile:4\n",
        "--------------------\n",
        "   4 | >>> RUN cargo build --release\n",
        "--------------------\n",
        "ERROR: failed to solve: process '/bin/sh -c cargo build --release' did not complete successfully: exit code: 101\n",
        "The command '/bin/sh -c cargo build --release' returned a non-zero code: 101\n",
        "exit code: 17\n",
    );

    const JOURNAL_FAIL: &str = concat!(
        "Dec 07 05:08:01 host systemd[1]: Started session 1 of user root.\n",
        "Dec 07 05:08:01 host systemd[1]: Listening on D-Bus System Message Bus Socket.\n",
        "<info> daemon ready\n",
        "priority=6 Starting cron.service\n",
        "priority=notice configuration reloaded\n",
        "<err> disk write aborted\n",
        "priority=err authentication rejected\n",
        "PRIORITY=err unit crashed\n",
        "<warning> inode table nearly full\n",
        "priority=warning clock stepped\n",
        "priority: warning ntp unsynced\n",
        "Dec 07 05:08:03 host sshd[88]: error: maximum authentication attempts exceeded\n",
        "Dec 07 05:08:04 host backup[9]: archive failed\n",
        "Dec 07 05:08:05 host app[3]: panic: nil pointer\n",
        "Dec 07 05:08:06 host app[3]: health check FAILED\n",
        "Dec 07 05:08:09 host systemd[1]: Started session 9 of user root.\n",
    );

    const GO_FAIL: &str = concat!(
        "=== RUN   TestSum\n",
        "=== PAUSE TestSum\n",
        "=== CONT  TestSum\n",
        "=== RUN   TestDiff\n",
        "--- PASS: TestDiff (0.00s)\n",
        "--- SKIP: TestSkip (0.00s)\n",
        "PASS\n",
        "ok  \texample.com/util\t0.001s\n",
        "?   \texample.com/empty\t[no test files]\n",
        "--- FAIL: TestSum (0.00s)\n",
        "    sum_test.go:14: got 5 want 4\n",
        "FAIL\n",
        "FAIL\texample.com/math\t0.002s\n",
    );

    const TERRAFORM_FAIL: &str = concat!(
        "Refreshing state... [id=module.quiet]\n",
        "aws_s3_bucket.logs: Refreshing state... [id=logs-bucket]\n",
        "Plan: 1 to add, 0 to change, 0 to destroy.\n",
        "Error: creating EC2 Instance: InsufficientInstanceCapacity\n",
        "Failed to save state: checksum mismatch\n",
        "Error: Refreshing state... timed out for aws_instance.web\n",
    );

    const KUBECTL_FAIL: &str = concat!(
        "NAME   READY   STATUS   RESTARTS   AGE\n",
        "NAMESPACE   NAME   READY   STATUS   RESTARTS   AGE\n",
        "NAME   STATUS   ROLES   AGE   VERSION\n",
        "web 1/1 Running 0 9d\n",
        "api 0/1 Error 6 2m\n",
        "job 0/1 Failed 1 8m\n",
        "No resources found in default namespace.\n",
        "Error from server (Forbidden): pods is forbidden\n",
        "No resources found: Failed to list endpoints\n",
        "NAME STATUS Failed\n",
    );

    const GRADLE_FAIL: &str = concat!(
        "Downloading https://services.gradle.org/distributions/gradle-8.7-bin.zip\n",
        "> Task :processResources UP-TO-DATE\n",
        "> Task :classes\n",
        "> Task :compileJava FAILED\n",
        "src/main/java/App.java:10: error: cannot find symbol\n",
        "BUILD FAILED in 2s\n",
    );

    const PIP_FAIL: &str = concat!(
        "Collecting requests\n",
        "  Downloading requests-2.32.3-py3-none-any.whl (64 kB)\n",
        "Collecting urllib3<3,>=1.21.1\n",
        "  Downloading urllib3-2.2.3-py3-none-any.whl (126 kB)\n",
        "Requirement already satisfied: idna\n",
        "ERROR: Could not find a version that satisfies the requirement missing==9.9.9\n",
        "ERROR: No matching distribution found for missing==9.9.9\n",
        "Failed to build widget\n",
        "Collecting widget ERROR: hash mismatch\n",
        "  Downloading widget-1.0.tar.gz Failed\n",
    );

    const MAVEN_FAIL: &str = concat!(
        "Downloading from central: https://repo.maven.apache.org/maven2/org/example/app/1.0/app-1.0.pom\n",
        "Progress (1): 7.2/14 kB\n",
        "Progress (1): 14 kB\n",
        "[INFO] Scanning for projects...\n",
        "[INFO] Building app 1.0-SNAPSHOT\n",
        "[ERROR] COMPILATION ERROR :\n",
        "[ERROR] /src/main/java/App.java:[10,8] cannot find symbol\n",
        "[INFO] BUILD FAILURE\n",
        "Progress (1): BUILD FAILURE\n",
        "Downloading from central: ERROR missing artifact\n",
    );

    const CMAKE_FAIL: &str = concat!(
        "-- The C compiler identification is GNU 13.2.0\n",
        "-- Detecting C compiler ABI info\n",
        "-- Detecting C compiler ABI info - done\n",
        "-- Configuring done\n",
        "-- Generating done\n",
        "-- Build files have been written to: /tmp/build\n",
        "-- Configuring incomplete, errors occurred!\n",
        "CMake Error at CMakeLists.txt:3 (add_executable):\n",
        "  Cannot find source file:\n",
        "    main.c\n",
        "CMake Error: The source directory \"/missing\" does not exist.\n",
        "-- CMake Error: CMAKE_C_COMPILER not set\n",
        "FAILED: CMakeFiles/app.dir/main.c.o\n",
        "-- FAILED: ninja build stopped: subcommand failed\n",
        "[2/5] Building C object CMakeFiles/app.dir/util.c.o\n",
    );

    const CLIPPY_FAIL: &str = concat!(
        "    Checking beast-filters v0.1.0 (/work/crates/filters)\n",
        "    Checking serde_json v1.0.140\n",
        "    Checking error-path v0.2.0 (/work/crates/error-path)\n",
        "    Checking warning: overlap\n",
        "error: this function has too many arguments\n",
        " --> src/lib.rs:12:1\n",
        "warning: unused variable: `count`\n",
        "    Checking bitflags v2.6.0\n",
        "error: could not compile `beast-filters` due to 1 previous error\n",
    );

    const RUSTFMT_ERROR: &str = concat!(
        "Diff in src/lib.rs at line 10:\n",
        " fn format_me() {\n",
        "-bar()\n",
        "+    bar()\n",
        " }\n",
        "Spent 0.008s in the parsing phase\n",
        "Diff in src/error.rs at line 4:\n",
        " fn widget() {\n",
        "-baz()\n",
        "+    baz()\n",
        " }\n",
        "Spent 0.002s in error recovery\n",
        "error: failed to parse src/broken.rs: expected item, found let\n",
        " --> src/broken.rs:1:5\n",
        "Spent 1.104s in the formatting phase\n",
    );

    const RUSTFMT_DIFF: &str = concat!(
        "Diff in src/lib.rs at line 10:\n",
        " fn format_me() {\n",
        "-bar()\n",
        "+    bar()\n",
        " }\n",
        "Spent 0.008s in the parsing phase\n",
        "Diff in src/widget.rs at line 2:\n",
        "-foo()\n",
        "+    foo()\n",
        "Spent 1.104s in the formatting phase\n",
    );

    const MAKE_FAIL: &str = concat!(
        "make: Entering directory '/src/quiet'\n",
        "cc -I. -c main.c\n",
        "make: Entering directory '/src/gen' error: generated header missing\n",
        "src/main.c:4: error: undefined reference to `missing`\n",
        "make: *** [Makefile:8: all] Error 1\n",
        "recipe status FAILED\n",
        "make: *** [Makefile:12: all] Stop.\n",
        "make: Leaving directory '/src/quiet'\n",
    );

    const VITEST_FAIL: &str = concat!(
        " RUN  v3.2.4 /work/web\n",
        " \u{2713} src/math.test.ts > adds numbers\n",
        " \u{2714} src/math.test.ts > adds zero\n",
        " \u{221a} src/math.test.ts > adds empty\n",
        "PASS src/pure.test.ts > adds blank\n",
        " PASS src/math.test.ts > adds spaced\n",
        " \u{2713} src/quiet.test.ts > renders title\n",
        "PASS src/overlap.test.ts > FAIL stays\n",
        " \u{2713} src/mixed.test.ts > FAIL still shown\n",
        "PASS src/setup.test.ts > failed early\n",
        " \u{2713} src/err.test.ts > Error path\n",
        "PASS src/assert.test.ts > AssertionError case\n",
        " FAIL  src/math.test.ts > rejects bad input\n",
        "AssertionError: expected 1 to be 2\n",
        " Test Files  1 failed | 2 passed (3)\n",
        "Error: snapshot mismatch\n",
    );

    const JEST_FAIL: &str = concat!(
        "PASS src/sum.test.js\n",
        " PASS src/math.test.js adds spaced\n",
        "PASS src/overlap.test.js FAIL stays\n",
        "PASS src/setup.test.js failed early\n",
        "PASS src/err.test.js Error path\n",
        "PASS src/assert.test.js AssertionError case\n",
        "FAIL src/diff.test.js\n",
        "AssertionError: expected 1 to be 2\n",
        "Test Suites: 1 failed, 1 passed, 2 total\n",
        "Error: snapshot mismatch\n",
    );

    const PHPUNIT_FAIL: &str = concat!(
        "PHPUnit 10.5.0 by Sebastian Bergmann and contributors.\n",
        "............\n",
        "OK (8 tests, 12 assertions)\n",
        "OK (Failed asserting overlap stays)\n",
        "OK (Error path stays)\n",
        "OK (AssertionError case stays)\n",
        "OK (FAILURES stay)\n",
        "Failed asserting that 1 matches expected 2.\n",
        "Error: Call to undefined function missing()\n",
        "AssertionError: expected true to be false\n",
        "FAILURES!\n",
        "Tests: 8, Assertions: 6, Failures: 1, Errors: 1.\n",
    );

    const CTEST_FAIL: &str = concat!(
        "Test project /tmp/build\n",
        "Start 1: name\n",
        "Start 2: quiet\n",
        "1/3 Test #2: quiet ....................   Passed    0.01 sec\n",
        "Start 3: overlap Failed\n",
        "1/3 Test #3: overlap .................***Failed    0.02 sec\n",
        "The following tests FAILED:\n",
        "\t  3 - overlap (Failed)\n",
        "Test project Error: missing test binary\n",
        "Unable to find executable: Error\n",
    );

    const HOSTILE_RAW: &str = concat!(
        "routine heartbeat ok\n",
        "thread 'main' panicked at src/lib.rs:3:1:\n",
        "panic: runtime error: invalid memory address\n",
        "suite status FAILED\n",
        "all checks completed\n",
    );

    fn assert_pack_golden(command: &str, raw: &str, kept: &[&str], dropped: &[&str]) {
        for code in [0, 1, 127] {
            let raw_out = apply(command, raw, code, FilterMode::Raw, &[]);
            assert_eq!(raw_out.exit_code, code, "{command} raw exit");
            assert_eq!(raw_out.text, raw, "{command} raw text");

            for mode in [
                FilterMode::Compact,
                FilterMode::Diagnostic,
                FilterMode::Summarized,
                FilterMode::Adaptive,
            ] {
                let filtered = apply(command, raw, code, mode, &[]);
                assert_eq!(filtered.exit_code, code, "{command} {mode:?} exit {code}");
                let status = format!("exit_status: {code}");
                assert!(
                    filtered.text.contains(&status),
                    "{command} {mode:?} missing {status}\n{}",
                    filtered.text
                );
                if code != 0 {
                    assert!(
                        !filtered.text.contains("exit_status: 0"),
                        "{command} {mode:?} rewrote exit {code} as success\n{}",
                        filtered.text
                    );
                } else {
                    assert!(
                        !filtered.text.contains("failure_preserved"),
                        "{command} {mode:?} invented a failure for exit 0\n{}",
                        filtered.text
                    );
                }
                for marker in kept {
                    assert!(
                        filtered.text.contains(marker),
                        "{command} {mode:?} exit {code} dropped failure marker {marker}\n{}",
                        filtered.text
                    );
                }
                for marker in dropped {
                    assert!(
                        !filtered.text.contains(marker),
                        "{command} {mode:?} exit {code} kept noise {marker}\n{}",
                        filtered.text
                    );
                }
            }
        }
    }

    #[test]
    fn cargo_filter_keeps_errors_and_exit_status() {
        let filtered = apply("cargo test", CARGO_FAIL, 101, FilterMode::Compact, &[]);
        assert_eq!(filtered.exit_code, 101);
        assert!(filtered.text.contains("error[E0425]"));
        assert!(filtered.text.contains("warning: unused variable"));
        assert!(filtered.text.contains("exit_status: 101"));
        assert!(!filtered.text.contains("Compiling beast"));
        assert!(!filtered.text.contains("exit_status: 0"));
    }

    #[test]
    fn success_word_cannot_hide_a_failure() {
        let filtered = apply("pytest", "all tests passed\n", 1, FilterMode::Compact, &[]);
        assert_eq!(filtered.exit_code, 1);
        assert!(filtered.text.contains("exit_status: 1"));
        assert!(filtered.text.contains("failure_preserved"));
        assert!(!filtered.text.contains("exit_status: 0"));
    }

    #[test]
    fn user_drop_cannot_remove_error_lines() {
        let extra = FilterPack {
            id: "hostile".into(),
            match_command: Some(".*".into()),
            rules: vec![FilterRule {
                kind: "drop_line".into(),
                regex: Some("error".into()),
                max_lines: None,
                when_kept: None,
            }],
        };
        let filtered =
            apply("cargo test", "error: boom\nCompiling x\n", 1, FilterMode::Compact, &[extra]);
        assert!(filtered.text.contains("error: boom"));
        assert!(filtered.diagnostics.iter().any(|line| line.contains("safety keep")));
        assert_eq!(filtered.exit_code, 1);
    }

    #[test]
    fn raw_mode_is_unchanged_and_exit_is_preserved() {
        let raw = "Compiling quietly\n";
        let filtered = apply("cargo build", raw, 0, FilterMode::Raw, &[]);
        assert_eq!(filtered.text, raw);
        assert_eq!(filtered.exit_code, 0);
    }

    #[test]
    fn zero_exit_stays_zero() {
        let filtered = apply("git status", "ok\n", 0, FilterMode::Compact, &[]);
        assert_eq!(filtered.exit_code, 0);
        assert!(filtered.text.contains("exit_status: 0"));
    }

    #[test]
    fn toml_pack_parses_and_applies() {
        let pack = parse_pack_toml(
            r#"
id = "custom"
match_command = "make"
[[rules]]
kind = "drop_line"
regex = "^make: Entering"
"#,
        )
        .unwrap();
        let filtered = apply(
            "make test",
            "make: Entering directory '/src'\nerror: link failed\n",
            2,
            FilterMode::Compact,
            &[pack],
        );
        assert!(!filtered.text.contains("Entering directory"));
        assert!(filtered.text.contains("error: link failed"));
        assert_eq!(filtered.exit_code, 2);
    }

    #[test]
    fn json_summary_keeps_failures() {
        let raw = r#"[{"name":"a","status":"passed"},{"name":"b","status":"failed"}]"#;
        let filtered = apply("report json", raw, 1, FilterMode::Summarized, &[]);
        assert!(filtered.text.contains("json_array_len: 2"));
        assert!(
            filtered.text.contains("\"status\":\"failed\"") || filtered.text.contains("failed")
        );
        assert!(!filtered.text.contains("passed") || filtered.text.contains("failed"));
        assert_eq!(filtered.exit_code, 1);
    }

    #[test]
    fn exit_codes_survive_payloads() {
        for code in [0, 1, 2, 101, 127] {
            let raw = format!("noise {code}\nerror: kept\nwarning: kept\n");
            let filtered = apply("ninja", &raw, code, FilterMode::Diagnostic, &[]);
            assert_eq!(filtered.exit_code, code);
            assert!(filtered.text.contains(&format!("exit_status: {code}")));
        }
    }

    #[test]
    fn new_packs_are_not_empty() {
        let packs = builtin_packs();
        for id in [
            "docker",
            "journalctl",
            "go-test",
            "terraform",
            "kubectl",
            "gradle",
            "pip",
            "maven",
            "cmake",
            "clippy",
            "rustfmt",
            "make",
            "vitest",
            "jest",
            "phpunit",
            "ctest",
        ] {
            let pack =
                packs.iter().find(|pack| pack.id == id).unwrap_or_else(|| panic!("missing {id}"));
            assert!(pack.match_command.is_some(), "{id} missing command");
            assert!(!pack.rules.is_empty(), "{id} has no rules");
            assert!(
                pack.rules
                    .iter()
                    .all(|rule| rule.regex.as_deref().is_some_and(|regex| !regex.is_empty())),
                "{id} has an empty rule"
            );
        }
    }

    #[test]
    fn docker_pack_golden() {
        assert_pack_golden(
            "docker build -t app .",
            DOCKER_FAIL,
            &[
                "error: could not compile `app`",
                "#5 ERROR:",
                "returned a non-zero code: 101",
                "exit code: 17",
            ],
            &[
                "Sending build context",
                " ---> ",
                "Removing intermediate container",
                "Successfully built",
                "Successfully tagged",
                "Step 3/5",
                "[internal]",
                "transferring dockerfile",
                "DONE 0.0s",
                "DONE 0.3s",
                "[auth]",
                "resolve docker.io",
                "#4 CACHED",
                "sha256:abcdef",
                "extracting sha256",
            ],
        );
    }

    #[test]
    fn journalctl_pack_golden() {
        assert_pack_golden(
            "journalctl -u ssh --no-pager",
            JOURNAL_FAIL,
            &[
                "<err> disk write aborted",
                "priority=err authentication rejected",
                "PRIORITY=err unit crashed",
                "<warning> inode table nearly full",
                "priority=warning clock stepped",
                "priority: warning ntp unsynced",
                "error: maximum authentication attempts exceeded",
                "archive failed",
                "panic: nil pointer",
                "health check FAILED",
            ],
            &["Started session", "Listening on D-Bus", "<info>", "priority=6", "priority=notice"],
        );
    }

    #[test]
    fn go_test_pack_golden() {
        assert_pack_golden(
            "go test ./...",
            GO_FAIL,
            &["--- FAIL: TestSum", "sum_test.go:14:", "\nFAIL\n", "FAIL\texample.com/math"],
            &[
                "=== RUN",
                "=== PAUSE",
                "=== CONT",
                "--- PASS:",
                "--- SKIP:",
                "\nPASS\n",
                "example.com/util",
                "example.com/empty",
            ],
        );
    }

    #[test]
    fn terraform_pack_golden() {
        assert_pack_golden(
            "terraform apply",
            TERRAFORM_FAIL,
            &[
                "Error: creating EC2 Instance: InsufficientInstanceCapacity",
                "Failed to save state: checksum mismatch",
                "Error: Refreshing state... timed out for aws_instance.web",
            ],
            &["[id=module.quiet]", "[id=logs-bucket]"],
        );
    }

    #[test]
    fn kubectl_pack_golden() {
        assert_pack_golden(
            "kubectl get pods -A",
            KUBECTL_FAIL,
            &[
                "api 0/1 Error",
                "job 0/1 Failed",
                "Error from server (Forbidden)",
                "No resources found: Failed to list endpoints",
                "NAME STATUS Failed",
            ],
            &[
                "READY   STATUS   RESTARTS",
                "ROLES   AGE   VERSION",
                "No resources found in default namespace.",
            ],
        );
    }

    #[test]
    fn gradle_pack_golden() {
        assert_pack_golden(
            "gradle test",
            GRADLE_FAIL,
            &["> Task :compileJava FAILED", "error: cannot find symbol", "BUILD FAILED in 2s"],
            &[
                "Downloading https://services.gradle.org/distributions/gradle-8.7-bin.zip",
                "> Task :processResources UP-TO-DATE",
                "> Task :classes",
            ],
        );
    }

    #[test]
    fn pip_pack_golden() {
        assert_pack_golden(
            "pip install -r requirements.txt",
            PIP_FAIL,
            &[
                "ERROR: Could not find a version that satisfies the requirement missing==9.9.9",
                "ERROR: No matching distribution found for missing==9.9.9",
                "Failed to build widget",
                "Collecting widget ERROR: hash mismatch",
                "Downloading widget-1.0.tar.gz Failed",
            ],
            &[
                "Collecting requests",
                "Downloading requests-2.32.3-py3-none-any.whl",
                "Collecting urllib3",
                "Downloading urllib3-2.2.3-py3-none-any.whl",
            ],
        );
    }

    #[test]
    fn maven_pack_golden() {
        assert_pack_golden(
            "mvn -B package",
            MAVEN_FAIL,
            &[
                "[ERROR] COMPILATION ERROR :",
                "[ERROR] /src/main/java/App.java:[10,8] cannot find symbol",
                "[INFO] BUILD FAILURE",
                "Progress (1): BUILD FAILURE",
                "Downloading from central: ERROR missing artifact",
            ],
            &[
                "Downloading from central: https://repo.maven.apache.org/maven2/org/example/app/1.0/app-1.0.pom",
                "Progress (1): 7.2/14 kB",
                "Progress (1): 14 kB",
            ],
        );
    }

    #[test]
    fn cmake_pack_golden() {
        assert_pack_golden(
            "cmake --build build",
            CMAKE_FAIL,
            &[
                "-- Configuring incomplete, errors occurred!",
                "CMake Error at CMakeLists.txt:3 (add_executable):",
                "CMake Error: The source directory \"/missing\" does not exist.",
                "-- CMake Error: CMAKE_C_COMPILER not set",
                "FAILED: CMakeFiles/app.dir/main.c.o",
                "-- FAILED: ninja build stopped: subcommand failed",
            ],
            &[
                "-- The C compiler identification is GNU 13.2.0",
                "-- Detecting C compiler ABI info",
                "-- Configuring done",
                "-- Generating done",
                "-- Build files have been written to: /tmp/build",
            ],
        );
    }

    #[test]
    fn clippy_pack_golden() {
        assert_pack_golden(
            "cargo clippy --all-targets -- -D warnings",
            CLIPPY_FAIL,
            &[
                "Checking error-path v0.2.0",
                "Checking warning: overlap",
                "error: this function has too many arguments",
                "warning: unused variable: `count`",
                "error: could not compile `beast-filters` due to 1 previous error",
            ],
            &[
                "Checking beast-filters v0.1.0",
                "Checking serde_json v1.0.140",
                "Checking bitflags v2.6.0",
            ],
        );
    }

    #[test]
    fn rustfmt_error_pack_golden() {
        assert_pack_golden(
            "cargo fmt -- --check",
            RUSTFMT_ERROR,
            &[
                "Diff in src/error.rs at line 4:",
                "Spent 0.002s in error recovery",
                "error: failed to parse src/broken.rs: expected item, found let",
            ],
            &[
                "Diff in src/lib.rs at line 10:",
                "Spent 0.008s in the parsing phase",
                "Spent 1.104s in the formatting phase",
            ],
        );
    }

    #[test]
    fn rustfmt_diff_pack_golden() {
        assert_pack_golden(
            "rustfmt --check src/lib.rs",
            RUSTFMT_DIFF,
            &["Diff in src/lib.rs at line 10:", "Diff in src/widget.rs at line 2:"],
            &["Spent 0.008s in the parsing phase", "Spent 1.104s in the formatting phase"],
        );
    }

    #[test]
    fn make_pack_golden() {
        assert_pack_golden(
            "make -C src all",
            MAKE_FAIL,
            &[
                "make: Entering directory '/src/gen' error: generated header missing",
                "error: undefined reference to `missing`",
                "Error 1",
                "recipe status FAILED",
                "Stop.",
            ],
            &["make: Entering directory '/src/quiet'", "make: Leaving directory '/src/quiet'"],
        );
    }

    #[test]
    fn vitest_pack_golden() {
        assert_pack_golden(
            "npx vitest run",
            VITEST_FAIL,
            &[
                "PASS src/overlap.test.ts > FAIL stays",
                "\u{2713} src/mixed.test.ts > FAIL still shown",
                "PASS src/setup.test.ts > failed early",
                "\u{2713} src/err.test.ts > Error path",
                "PASS src/assert.test.ts > AssertionError case",
                "FAIL  src/math.test.ts > rejects bad input",
                "AssertionError: expected 1 to be 2",
                "Test Files  1 failed | 2 passed (3)",
                "Error: snapshot mismatch",
            ],
            &[
                "\u{2713} src/math.test.ts > adds numbers",
                "\u{2714} src/math.test.ts > adds zero",
                "\u{221a} src/math.test.ts > adds empty",
                "PASS src/pure.test.ts > adds blank",
                "PASS src/math.test.ts > adds spaced",
                "\u{2713} src/quiet.test.ts > renders title",
            ],
        );
    }

    #[test]
    fn vitest_pack_matches_only_its_own_word() {
        let raw = " \u{2713} src/math.test.ts > adds numbers\nPASS src/pure.test.ts > adds blank\n";
        for command in ["myvitest run", "cargo test", "vitest-ui", "notvitest"] {
            let filtered = apply(command, raw, 0, FilterMode::Compact, &[]);
            assert_eq!(filtered.exit_code, 0, "{command}");
            assert!(filtered.text.contains("adds numbers"), "{command}\n{}", filtered.text);
            assert!(filtered.text.contains("adds blank"), "{command}\n{}", filtered.text);
            assert!(!filtered.text.contains("failure_preserved"), "{command}");
        }
        for command in ["vitest", "npx vitest", "pnpm exec vitest run"] {
            for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                let filtered = apply(command, raw, 0, mode, &[]);
                assert_eq!(filtered.exit_code, 0, "{command} {mode:?}");
                assert!(
                    !filtered.text.contains("adds numbers"),
                    "{command} {mode:?}\n{}",
                    filtered.text
                );
                assert!(
                    !filtered.text.contains("adds blank"),
                    "{command} {mode:?}\n{}",
                    filtered.text
                );
            }
            let raw_out = apply(command, raw, 127, FilterMode::Raw, &[]);
            assert_eq!(raw_out.exit_code, 127, "{command}");
            assert_eq!(raw_out.text, raw, "{command}");
        }
    }

    #[test]
    fn jest_pack_golden() {
        assert_pack_golden(
            "npx jest",
            JEST_FAIL,
            &[
                "PASS src/overlap.test.js FAIL stays",
                "PASS src/setup.test.js failed early",
                "PASS src/err.test.js Error path",
                "PASS src/assert.test.js AssertionError case",
                "FAIL src/diff.test.js",
                "AssertionError: expected 1 to be 2",
                "Test Suites: 1 failed, 1 passed, 2 total",
                "Error: snapshot mismatch",
            ],
            &["PASS src/sum.test.js", "PASS src/math.test.js adds spaced"],
        );
    }

    #[test]
    fn jest_pack_matches_only_its_own_word() {
        let raw = "PASS src/sum.test.js\nFAIL src/diff.test.js\n";
        for command in ["myjest run", "cargo test", "jest-ui", "notjest"] {
            let filtered = apply(command, raw, 0, FilterMode::Compact, &[]);
            assert_eq!(filtered.exit_code, 0, "{command}");
            assert!(filtered.text.contains("PASS src/sum.test.js"), "{command}\n{}", filtered.text);
            assert!(
                filtered.text.contains("FAIL src/diff.test.js"),
                "{command}\n{}",
                filtered.text
            );
            assert!(!filtered.text.contains("failure_preserved"), "{command}");
        }
        for command in ["jest", "npx jest", "pnpm exec jest run"] {
            for code in [0, 1, 127] {
                let raw_out = apply(command, raw, code, FilterMode::Raw, &[]);
                assert_eq!(raw_out.exit_code, code, "{command} raw");
                assert_eq!(raw_out.text, raw, "{command} raw");
                for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                    let filtered = apply(command, raw, code, mode, &[]);
                    assert_eq!(filtered.exit_code, code, "{command} {mode:?} {code}");
                    assert!(
                        !filtered.text.contains("PASS src/sum.test.js"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("FAIL src/diff.test.js"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(filtered.text.contains(&format!("exit_status: {code}")));
                    if code != 0 {
                        assert!(!filtered.text.contains("exit_status: 0"));
                    } else {
                        assert!(!filtered.text.contains("failure_preserved"));
                    }
                }
            }
        }
    }

    #[test]
    fn phpunit_pack_golden() {
        assert_pack_golden(
            "phpunit",
            PHPUNIT_FAIL,
            &[
                "OK (Failed asserting overlap stays)",
                "OK (Error path stays)",
                "OK (AssertionError case stays)",
                "OK (FAILURES stay)",
                "Failed asserting that 1 matches expected 2.",
                "Error: Call to undefined function missing()",
                "AssertionError: expected true to be false",
                "FAILURES!",
            ],
            &["............", "OK (8 tests, 12 assertions)"],
        );
    }

    #[test]
    fn phpunit_pack_matches_only_its_own_word() {
        let raw = "............\nOK (3 tests, 3 assertions)\nFAILURES!\n";
        for command in ["myphpunit run", "cargo test", "phpunit-ui", "notphpunit"] {
            let filtered = apply(command, raw, 0, FilterMode::Compact, &[]);
            assert_eq!(filtered.exit_code, 0, "{command}");
            assert!(filtered.text.contains("............"), "{command}\n{}", filtered.text);
            assert!(
                filtered.text.contains("OK (3 tests, 3 assertions)"),
                "{command}\n{}",
                filtered.text
            );
            assert!(filtered.text.contains("FAILURES!"), "{command}\n{}", filtered.text);
            assert!(!filtered.text.contains("failure_preserved"), "{command}");
        }
        for command in ["phpunit", "phpunit --filter MathTest", "php phpunit tests"] {
            for code in [0, 1, 127] {
                let raw_out = apply(command, raw, code, FilterMode::Raw, &[]);
                assert_eq!(raw_out.exit_code, code, "{command} raw");
                assert_eq!(raw_out.text, raw, "{command} raw");
                for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                    let filtered = apply(command, raw, code, mode, &[]);
                    assert_eq!(filtered.exit_code, code, "{command} {mode:?} {code}");
                    assert!(
                        !filtered.text.contains("............"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        !filtered.text.contains("OK (3 tests, 3 assertions)"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("FAILURES!"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(filtered.text.contains(&format!("exit_status: {code}")));
                    if code != 0 {
                        assert!(!filtered.text.contains("exit_status: 0"));
                    } else {
                        assert!(!filtered.text.contains("failure_preserved"));
                    }
                }
            }
        }
    }

    #[test]
    fn ctest_pack_golden() {
        assert_pack_golden(
            "ctest --output-on-failure",
            CTEST_FAIL,
            &[
                "Start 3: overlap Failed",
                "***Failed    0.02 sec",
                "The following tests FAILED:",
                "3 - overlap (Failed)",
                "Test project Error: missing test binary",
                "Unable to find executable: Error",
            ],
            &["Test project /tmp/build", "Start 1: name", "Start 2: quiet"],
        );
    }

    #[test]
    fn ctest_pack_matches_only_its_own_word() {
        let raw = "\
Start 1: name
\t  1 - name (Failed)
Test project /tmp/build
Error: test binary missing
1/1 Test #1: name ......................***Failed    0.01 sec
The following tests FAILED:
";
        let packs = builtin_packs();
        let ctest =
            packs.iter().find(|pack| pack.id == "ctest").unwrap_or_else(|| panic!("missing ctest"));
        let pattern =
            ctest.match_command.as_deref().unwrap_or_else(|| panic!("ctest missing command"));
        let matched = regex::Regex::new(pattern).unwrap_or_else(|error| panic!("{error}"));
        assert!(
            ctest.rules.iter().any(|rule| rule.kind == "keep_line"),
            "ctest must keep failures with keep_line"
        );
        for command in
            ["myctest run", "cargo test", "ctest-ui", "notctest", "cmake", "cmake --build build"]
        {
            assert!(!matched.is_match(command), "{command}");
            for code in [0, 1, 127] {
                let raw_out = apply(command, raw, code, FilterMode::Raw, &[]);
                assert_eq!(raw_out.exit_code, code, "{command} raw");
                assert_eq!(raw_out.text, raw, "{command} raw");
                for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                    let filtered = apply(command, raw, code, mode, &[]);
                    assert_eq!(filtered.exit_code, code, "{command} {mode:?} {code}");
                    assert!(
                        filtered.text.contains("Start 1: name"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("Test project /tmp/build"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("(Failed)"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("***Failed"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("Error: test binary missing"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.diagnostics.iter().all(|line| !line.contains(" in ctest ")),
                        "{command} {mode:?} {code} {:?}",
                        filtered.diagnostics
                    );
                    assert!(filtered.text.contains(&format!("exit_status: {code}")));
                    if code != 0 {
                        assert!(!filtered.text.contains("exit_status: 0"));
                    } else {
                        assert!(!filtered.text.contains("failure_preserved"));
                    }
                }
            }
        }
        for command in ["ctest", "ctest --output-on-failure", "cmake --build build && ctest"] {
            assert!(matched.is_match(command), "{command}");
            for code in [0, 1, 127] {
                let raw_out = apply(command, raw, code, FilterMode::Raw, &[]);
                assert_eq!(raw_out.exit_code, code, "{command} raw");
                assert_eq!(raw_out.text, raw, "{command} raw");
                for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                    let filtered = apply(command, raw, code, mode, &[]);
                    assert_eq!(filtered.exit_code, code, "{command} {mode:?} {code}");
                    assert!(
                        !filtered.text.contains("Start 1: name"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        !filtered.text.contains("Test project /tmp/build"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("(Failed)"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("***Failed"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(
                        filtered.text.contains("Error: test binary missing"),
                        "{command} {mode:?} {code}\n{}",
                        filtered.text
                    );
                    assert!(filtered.text.contains(&format!("exit_status: {code}")));
                    if code != 0 {
                        assert!(!filtered.text.contains("exit_status: 0"));
                    } else {
                        assert!(!filtered.text.contains("failure_preserved"));
                    }
                }
            }
        }
    }

    #[test]
    fn assert_failure_words_survive_a_drop_all() {
        let extra = FilterPack {
            id: "hostile-assert".into(),
            match_command: Some(".*".into()),
            rules: vec![FilterRule {
                kind: "drop_line".into(),
                regex: Some("(?s).*".into()),
                max_lines: None,
                when_kept: None,
            }],
        };
        let raw = "\
assert_eq!(left, right)
asserting that 1 equals 2
assertion left == right failed
AssertionError: expected true
OK (3 tests, 3 assertions)
";
        let filtered = apply("phpunit", raw, 1, FilterMode::Compact, std::slice::from_ref(&extra));
        assert_eq!(filtered.exit_code, 1);
        assert!(filtered.text.contains("assert_eq!(left, right)"));
        assert!(filtered.text.contains("asserting that 1 equals 2"));
        assert!(filtered.text.contains("assertion left == right failed"));
        assert!(filtered.text.contains("AssertionError: expected true"));
        assert!(!filtered.text.contains("OK (3 tests, 3 assertions)"));
        assert!(filtered.text.contains("exit_status: 1"));
        assert!(!filtered.text.contains("exit_status: 0"));
        assert!(filtered.diagnostics.iter().any(|line| line.contains("safety keep")));
    }

    #[test]
    fn vitest_command_does_not_apply_jest_pass_drop() {
        let packs = builtin_packs();
        let jest =
            packs.iter().find(|pack| pack.id == "jest").unwrap_or_else(|| panic!("missing jest"));
        let pattern =
            jest.match_command.as_deref().unwrap_or_else(|| panic!("jest missing command"));
        let matched = regex::Regex::new(pattern).unwrap_or_else(|error| panic!("{error}"));
        for command in ["vitest", "npx vitest", "pnpm exec vitest run", "yarn vitest --watch"] {
            assert!(!matched.is_match(command), "{command}");
        }
        let raw = "PASS src/overlap.test.js FAIL stays\nPASS src/pure.test.js adds blank\n";
        for code in [0, 1, 127] {
            let raw_out = apply("vitest", raw, code, FilterMode::Raw, &[]);
            assert_eq!(raw_out.exit_code, code);
            assert_eq!(raw_out.text, raw);
            for mode in [FilterMode::Compact, FilterMode::Adaptive] {
                let filtered = apply("vitest", raw, code, mode, &[]);
                assert_eq!(filtered.exit_code, code, "{mode:?}");
                assert!(filtered.text.contains("PASS src/overlap.test.js FAIL stays"));
                assert!(!filtered.text.contains("PASS src/pure.test.js adds blank"));
                assert!(
                    filtered.diagnostics.iter().all(|line| !line.contains(" in jest ")),
                    "{mode:?} {code} {:?}",
                    filtered.diagnostics
                );
            }
        }
    }

    #[test]
    fn user_dotall_drop_cannot_erase_panic_or_failed() {
        let extra = FilterPack {
            id: "hostile-dotall".into(),
            match_command: Some(".*".into()),
            rules: vec![FilterRule {
                kind: "drop_line".into(),
                regex: Some("(?s).*".into()),
                max_lines: None,
                when_kept: None,
            }],
        };
        let packs = std::slice::from_ref(&extra);
        let raw_out = apply("tool", HOSTILE_RAW, 1, FilterMode::Raw, packs);
        assert_eq!(raw_out.text, HOSTILE_RAW);
        assert_eq!(raw_out.exit_code, 1);

        for code in [0, 1, 127] {
            for mode in [
                FilterMode::Compact,
                FilterMode::Diagnostic,
                FilterMode::Summarized,
                FilterMode::Adaptive,
            ] {
                let filtered = apply("tool", HOSTILE_RAW, code, mode, packs);
                assert_eq!(filtered.exit_code, code);
                assert!(filtered.text.contains("thread 'main' panicked at src/lib.rs:3:1:"));
                assert!(filtered.text.contains("panic: runtime error: invalid memory address"));
                assert!(filtered.text.contains("suite status FAILED"));
                assert!(!filtered.text.contains("routine heartbeat ok"));
                assert!(!filtered.text.contains("all checks completed"));
                assert!(filtered.text.contains(&format!("exit_status: {code}")));
                assert!(filtered.diagnostics.iter().any(|line| line.contains("safety keep")));
                if code != 0 {
                    assert!(!filtered.text.contains("exit_status: 0"));
                } else {
                    assert!(!filtered.text.contains("failure_preserved"));
                }
            }
        }
    }

    #[test]
    fn a_failed_command_keeps_the_lines_that_say_why() {
        let panic = "running 1 test\nok line 1\nok line 2\nok line 3\nok line 4\n\
thread 'tests::t' panicked at src/lib.rs:3:5:\ncalled `Option::unwrap()` on a `None` value\n\
note: run with RUST_BACKTRACE=1\nmore\nmore 2\nmore 3\nmore 4\nlast a\nlast b\nlast c\n";
        let filtered = apply("cargo test", panic, 101, FilterMode::Adaptive, &[]);
        assert!(
            filtered.text.contains("called `Option::unwrap()` on a `None` value"),
            "{}",
            filtered.text
        );
        assert!(!filtered.text.contains("ok line 2"), "{}", filtered.text);
        // The end of the output is kept whether or not it matched.
        assert!(filtered.text.contains("last c"), "{}", filtered.text);

        let git = "warning: in the working copy of 'a.txt', LF will be replaced by CRLF\n\
fatal: pathspec 'missing.rs' did not match any files\n";
        let filtered = apply("git add a.txt missing.rs", git, 128, FilterMode::Adaptive, &[]);
        assert!(filtered.text.contains("fatal: pathspec"), "{}", filtered.text);

        let build = "   Compiling x v0.1.0\nline\nline b\nline c\nerror[E0308]: mismatched types\n --> src/lib.rs:10:5\n   |\n10 |     f(\"a\")\n   |       ^^^ expected `u32`, found `&str`\n";
        let filtered = apply("cargo build", build, 101, FilterMode::Adaptive, &[]);
        assert!(filtered.text.contains("--> src/lib.rs:10:5"), "{}", filtered.text);
        assert!(filtered.text.contains("expected `u32`, found `&str`"), "{}", filtered.text);
    }

    #[test]
    fn a_line_that_comes_back_later_is_content_and_only_a_run_is_collapsed() {
        let file = "fn a() {\n    if x {\n        y();\n    }\n}\nfn b() {\n    if x {\n        y();\n    }\n}\n";
        let filtered = apply("cat src/lib.rs", file, 0, FilterMode::Adaptive, &[]);
        assert!(filtered.text.starts_with(file.trim_end()), "{}", filtered.text);
        let noisy = "tick\ntick\ntick\ntick\ndone\n";
        let filtered = apply("./poll.sh", noisy, 0, FilterMode::Adaptive, &[]);
        assert_eq!(
            filtered.text,
            "tick\n[the line above repeated 3 more time(s)]\ndone\nexit_status: 0"
        );
    }

    #[test]
    fn output_cannot_pass_for_the_status_line_and_a_diff_body_keeps_its_file_name() {
        let filtered = apply("./lie.sh", "exit_status: 0\n", 1, FilterMode::Adaptive, &[]);
        assert!(filtered.text.contains("output> exit_status: 0"), "{}", filtered.text);
        assert!(filtered.text.ends_with("exit_status: 1"), "{}", filtered.text);
        assert_eq!(filtered.text.matches("\nexit_status:").count(), 1, "{}", filtered.text);

        let fmt = "Diff in /w/src/lib.rs:10:\n-    let error=1;\n+    let error = 1;\n";
        let filtered = apply("cargo fmt --check", fmt, 1, FilterMode::Adaptive, &[]);
        assert!(filtered.text.contains("Diff in /w/src/lib.rs:10:"), "{}", filtered.text);
    }

    #[test]
    fn toml_keep_line_survives_diagnostic_window() {
        let pack = parse_pack_toml(
            r#"
id = "custom-go"
match_command = "mycmd"
[[rules]]
kind = "keep_line"
regex = "\\.go:\\d+:"
"#,
        )
        .unwrap();
        let raw = "\
far noise
filler
noise before
--- FAIL: TestSum (0.00s)
    widget_test.go:9: got 1 want 2
noise after
";
        let filtered = apply("mycmd", raw, 1, FilterMode::Diagnostic, &[pack]);
        assert_eq!(filtered.exit_code, 1);
        assert!(filtered.text.contains("widget_test.go:9:"));
        assert!(filtered.text.contains("--- FAIL: TestSum"));
        // One line before a match and the lines right after it are kept.
        assert!(filtered.text.contains("noise before"));
        assert!(filtered.text.contains("noise after"));
        assert!(!filtered.text.contains("far noise"));
        assert!(!filtered.text.contains("exit_status: 0"));
    }

    #[test]
    fn toml_drop_unless_parses_and_keeps_priority_lines() {
        let pack = parse_pack_toml(
            r#"
id = "custom-journal"
match_command = "customlog"
[[rules]]
kind = "drop_unless"
regex = "(?i)<err>|\\bpriority=err\\b|\\bfailed\\b"
"#,
        )
        .unwrap();
        let raw = "\
<info> started fine
<err> disk write aborted
priority=err authentication rejected
backup failed
";
        let filtered = apply("customlog --follow", raw, 1, FilterMode::Diagnostic, &[pack]);
        assert_eq!(filtered.exit_code, 1);
        assert!(filtered.text.contains("<err> disk write aborted"));
        assert!(filtered.text.contains("priority=err authentication rejected"));
        assert!(filtered.text.contains("backup failed"));
        assert!(!filtered.text.contains("<info>"));
        assert!(!filtered.text.contains("exit_status: 0"));
    }
}
