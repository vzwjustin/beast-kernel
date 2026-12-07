//! Output filters for tool results.
//!
//! A filter may shorten text. It must not change the exit code, and it must not
//! hide a failing command behind a success marker.

use std::collections::HashSet;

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
    ]
}

fn pack(id: &str, command: Option<&str>, rules: Vec<FilterRule>) -> FilterPack {
    FilterPack { id: id.to_string(), match_command: command.map(str::to_string), rules }
}

fn drop_line(regex: &str) -> FilterRule {
    FilterRule { kind: "drop_line".into(), regex: Some(regex.into()), max_lines: None }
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
    let mut diagnostics = Vec::new();
    let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let safety = safety_regex();

    for pack in builtin.iter().chain(extra) {
        let applies = match &pack.match_command {
            Some(pattern) => Regex::new(pattern).is_ok_and(|regex| regex.is_match(command)),
            None => true,
        };
        if !applies {
            continue;
        }
        for rule in &pack.rules {
            apply_drop(pack, rule, &safety, &mut lines, &mut diagnostics);
        }
    }

    dedup_lines(&mut lines);
    collapse_blank(&mut lines);

    if mode == FilterMode::Diagnostic {
        lines = diagnostic_window(&lines, &safety);
    }
    if mode == FilterMode::Summarized {
        lines = summarize(&lines, raw, &safety);
    }

    if exit_code != 0
        && !lines.iter().any(|line| safety.is_match(line) || line.starts_with("failure_preserved"))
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

fn apply_drop(
    pack: &FilterPack,
    rule: &FilterRule,
    safety: &Regex,
    lines: &mut Vec<String>,
    diagnostics: &mut Vec<String>,
) {
    if rule.kind != "drop_line" {
        diagnostics.push(format!("{} unsupported rule {}", pack.id, rule.kind));
        return;
    }
    let Some(pattern) = rule.regex.as_deref() else {
        diagnostics.push(format!("{} drop_line missing regex", pack.id));
        return;
    };
    let Ok(regex) = Regex::new(pattern) else {
        diagnostics.push(format!("{pattern} is not a valid regex"));
        return;
    };
    lines.retain(|line| {
        if !regex.is_match(line) {
            return true;
        }
        if safety.is_match(line) {
            diagnostics
                .push(format!("safety keep overrode drop in {} for a priority line", pack.id));
            return true;
        }
        false
    });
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
    Regex::new(r"(?i)(error|warning|panic|assert|FAILED|fail:|exception)").expect("safety regex")
}

fn dedup_lines(lines: &mut Vec<String>) {
    let mut seen = HashSet::new();
    lines.retain(|line| line.is_empty() || seen.insert(line.clone()));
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

fn diagnostic_window(lines: &[String], safety: &Regex) -> Vec<String> {
    let mut keep = vec![false; lines.len()];
    for (index, line) in lines.iter().enumerate() {
        if safety.is_match(line) {
            keep[index] = true;
            if index > 0 {
                keep[index - 1] = true;
            }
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

fn summarize(lines: &[String], raw: &str, safety: &Regex) -> Vec<String> {
    if let Some(json_lines) = summarize_json(raw) {
        return json_lines;
    }
    let mut summary =
        vec![format!("lines_in: {}", raw.lines().count()), format!("lines_kept: {}", lines.len())];
    summary.extend(lines.iter().filter(|line| safety.is_match(line)).cloned());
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
    use super::{apply, parse_pack_toml, FilterMode, FilterPack, FilterRule};

    const CARGO_FAIL: &str = "\
   Compiling beast v0.1.0
   Compiling serde v1.0.0
    Downloading crates ...
error[E0425]: cannot find value `missing` in this scope
  --> src/lib.rs:10:5
warning: unused variable: `x`
error: could not compile `beast` (lib) due to 1 previous error
";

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
}
