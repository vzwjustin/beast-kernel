//! The intent requirement: did the run's changes stay within what the task
//! and its recorded follow-ups name?
//!
//! The signal is text only. An instruction's scope is the path-like words in
//! it (a word with a `/`, or a stem with an alphabetic extension); a symbol,
//! a module name or a description is not seen. A changed file is in scope when
//! a named path is that file, ends the file's path (a bare `engine.rs`
//! matches that name in any directory) or is a directory it sits under.
//! Nothing here asks a model, and nothing here understands meaning.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// One instruction a session holds: the task is version 1, each follow-up the
/// next.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct IntentVersion {
    pub version: usize,
    /// Recorded as a mandatory instruction. A follow-up that is not widens
    /// nothing.
    pub mandatory: bool,
    pub paths: Vec<String>,
}

/// What a run recorded about its intent: the instruction versions and the
/// files its tool calls reported changing.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct IntentRecord {
    pub versions: Vec<IntentVersion>,
    pub changed: Vec<String>,
}

/// A changed file with no scope that covers it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OutOfScope {
    pub path: String,
    pub why: String,
}

/// A changed file that only a recorded follow-up covers.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Widened {
    pub path: String,
    pub version: usize,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ScopeAssessment {
    /// The original scope: what version 1 names, plus the requirement's own.
    pub scope: Vec<String>,
    pub changed: Vec<String>,
    pub widened: Vec<Widened>,
    pub outside: Vec<OutOfScope>,
}

/// Path-like words in an instruction: a word with a `/`, or a stem and an
/// alphabetic extension of two to five letters (`engine.rs`, `Cargo.toml`).
/// Sentence punctuation, quotes and backticks around a word are dropped.
pub fn mentioned_paths(text: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for word in text.split(|c: char| c.is_whitespace() || "\"'`()[]{},;<>".contains(c)) {
        let word = word.strip_prefix("./").unwrap_or(word);
        let word = word.trim_matches(|c: char| ".:!?".contains(c));
        if word.is_empty() || word.contains("://") {
            continue;
        }
        let has_slash = word.contains('/');
        let has_extension = word.rsplit_once('.').is_some_and(|(stem, extension)| {
            !stem.is_empty()
                && !stem.ends_with('/')
                && (2..=5).contains(&extension.len())
                && extension.chars().all(|c| c.is_ascii_alphabetic())
        });
        if has_slash || has_extension {
            found.insert(word.trim_end_matches('/').to_string());
        }
    }
    found.into_iter().collect()
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty() && *part != ".").collect()
}

/// Whether `mention` covers `file`: it ends the file's path, or it is a run of
/// directory names the file sits under.
pub fn path_covers(mention: &str, file: &str) -> bool {
    let (m, f) = (components(mention), components(file));
    if m.is_empty() || f.is_empty() || m.contains(&"..") {
        return false;
    }
    if f.len() >= m.len() && f[f.len() - m.len()..] == m[..] {
        return true;
    }
    f.len() > m.len() && f[..f.len() - 1].windows(m.len()).any(|window| window == m.as_slice())
}

/// Files the harness itself writes; they are not the task's change set.
fn is_state(path: &str) -> bool {
    let path = path.strip_prefix("./").unwrap_or(path);
    path == ".beast" || path.starts_with(".beast/") || path == ".git" || path.starts_with(".git/")
}

/// Compare the change set (the files the run's tools reported and the files
/// of `diff_files`) with the scope the instructions name.
///
/// `extra_scope` is the requirement's own `scope`. With `follow_ups_widen`
/// false only version 1 and `extra_scope` count.
pub fn assess_scope(
    record: &IntentRecord,
    extra_scope: &[String],
    follow_ups_widen: bool,
    diff_files: &[String],
) -> ScopeAssessment {
    let mut scope: BTreeSet<String> = extra_scope.iter().cloned().collect();
    if let Some(first) = record.versions.first() {
        scope.extend(first.paths.iter().cloned());
    }
    let changed: BTreeSet<String> = record
        .changed
        .iter()
        .chain(diff_files)
        .map(|file| file.strip_prefix("./").unwrap_or(file).to_string())
        .filter(|file| !is_state(file))
        .collect();
    let mut widened = Vec::new();
    let mut outside = Vec::new();
    for file in &changed {
        if scope.iter().any(|mention| path_covers(mention, file)) {
            continue;
        }
        let follow_ups = || record.versions.iter().skip(1);
        let recorded = follow_ups()
            .filter(|version| version.mandatory)
            .find(|version| version.paths.iter().any(|mention| path_covers(mention, file)));
        if let (true, Some(version)) = (follow_ups_widen, recorded) {
            widened.push(Widened { path: file.clone(), version: version.version });
            continue;
        }
        let why = if let Some(version) = follow_ups()
            .find(|version| version.paths.iter().any(|mention| path_covers(mention, file)))
        {
            if !version.mandatory {
                format!(
                    "only follow-up {} names it, and it is not a recorded mandatory instruction",
                    version.version
                )
            } else {
                format!("only follow-up {} names it, and this requirement does not let follow-ups widen the scope", version.version)
            }
        } else {
            "no instruction names it or a directory above it".to_string()
        };
        outside.push(OutOfScope { path: file.clone(), why });
    }
    ScopeAssessment {
        scope: scope.into_iter().collect(),
        changed: changed.into_iter().collect(),
        widened,
        outside,
    }
}

/// The verdict line for an intent requirement: `Err` is an unmet check, `Ok`
/// a met one.
pub(crate) fn judge(
    record: &IntentRecord,
    extra_scope: &[String],
    follow_ups_widen: bool,
    diff_files: &[String],
) -> Result<String, String> {
    let assessment = assess_scope(record, extra_scope, follow_ups_widen, diff_files);
    if assessment.scope.is_empty() {
        return Err("the task names no file or directory and the requirement declares no scope, so no change can be called inside it".into());
    }
    if assessment.changed.is_empty() {
        return Err(
            "no changed file was recorded, so there is nothing to compare with the scope".into()
        );
    }
    if !assessment.outside.is_empty() {
        let named: Vec<String> = assessment
            .outside
            .iter()
            .map(|outside| format!("{} ({})", outside.path, outside.why))
            .collect();
        return Err(format!(
            "out of scope [{}]: {}",
            assessment.scope.join(", "),
            named.join("; ")
        ));
    }
    let mut detail = format!(
        "{} changed file(s) all within [{}]",
        assessment.changed.len(),
        assessment.scope.join(", ")
    );
    if !assessment.widened.is_empty() {
        let widened: Vec<String> = assessment
            .widened
            .iter()
            .map(|widened| format!("{} by follow-up {}", widened.path, widened.version))
            .collect();
        detail.push_str(&format!("; widened by recorded follow-ups: {}", widened.join(", ")));
    }
    Ok(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(number: usize, mandatory: bool, text: &str) -> IntentVersion {
        IntentVersion { version: number, mandatory, paths: mentioned_paths(text) }
    }

    fn record(versions: Vec<IntentVersion>, changed: &[&str]) -> IntentRecord {
        IntentRecord { versions, changed: changed.iter().map(|file| (*file).to_string()).collect() }
    }

    #[test]
    fn it_finds_paths_and_ignores_prose_and_urls() {
        let text = "Fix `crates/runtime/src/engine.rs`, then update README.md. See https://x.io/a.html (e.g. v1.2) and done.";
        assert_eq!(
            mentioned_paths(text),
            vec!["README.md".to_string(), "crates/runtime/src/engine.rs".to_string()]
        );
        assert!(mentioned_paths("make it faster, i.e. cache it.").is_empty());
        assert_eq!(mentioned_paths("look in ./src/ and tests/"), vec!["src", "tests"]);
    }

    #[test]
    fn a_path_covers_the_file_it_ends_and_the_directories_above_it() {
        assert!(path_covers("src/api", "src/api/routes.rs"));
        assert!(path_covers("src/api", "crates/x/src/api/a/b.rs"));
        assert!(path_covers("engine.rs", "crates/x/engine.rs"));
        assert!(path_covers("src/engine.rs", "crates/x/src/engine.rs"));
        assert!(!path_covers("src/api", "src/apix/routes.rs"));
        assert!(!path_covers("util.rs", "lib/util_tests.rs"));
        assert!(!path_covers("..", "a/b.rs"));
    }

    #[test]
    fn it_passes_when_every_changed_file_is_in_scope() {
        let record = record(
            vec![version(1, true, "edit src/lib.rs and tests/")],
            &["src/lib.rs", "tests/a.rs"],
        );
        let verdict = judge(&record, &[], true, &[]).unwrap();
        assert!(verdict.contains("2 changed file(s)"), "{verdict}");
    }

    #[test]
    fn it_names_the_out_of_scope_paths() {
        let record = record(
            vec![version(1, true, "edit src/lib.rs")],
            &["src/lib.rs", "docs/x.md", ".beast/state"],
        );
        let error = judge(&record, &[], true, &[]).unwrap_err();
        assert!(error.contains("docs/x.md"), "{error}");
        assert!(!error.contains("src/lib.rs ("), "{error}");
        assert!(!error.contains(".beast"), "{error}");
    }

    #[test]
    fn the_diff_counts_as_part_of_the_change_set() {
        let record = record(vec![version(1, true, "edit src/lib.rs")], &["src/lib.rs"]);
        let error = judge(&record, &[], true, &["secret/key.txt".to_string()]).unwrap_err();
        assert!(error.contains("secret/key.txt"), "{error}");
    }

    #[test]
    fn a_recorded_follow_up_widens_scope_and_is_named() {
        let versions =
            vec![version(1, true, "edit src/lib.rs"), version(2, true, "also touch docs/x.md")];
        let record = record(versions, &["src/lib.rs", "docs/x.md"]);
        let verdict = judge(&record, &[], true, &[]).unwrap();
        assert!(verdict.contains("docs/x.md by follow-up 2"), "{verdict}");
        let error = judge(&record, &[], false, &[]).unwrap_err();
        assert!(error.contains("docs/x.md") && error.contains("follow-up 2"), "{error}");
    }

    #[test]
    fn a_follow_up_that_is_not_a_recorded_mandatory_instruction_widens_nothing() {
        let versions =
            vec![version(1, true, "edit src/lib.rs"), version(2, false, "also touch docs/x.md")];
        let record = record(versions, &["docs/x.md"]);
        let error = judge(&record, &[], true, &[]).unwrap_err();
        assert!(error.contains("not a recorded mandatory"), "{error}");
    }

    #[test]
    fn an_empty_scope_or_an_empty_change_set_is_not_a_pass() {
        let vague = record(vec![version(1, true, "make it better")], &["a.txt"]);
        assert!(judge(&vague, &[], true, &[]).unwrap_err().contains("names no file"));
        // The requirement's own scope makes a vague task assessable.
        assert!(judge(&vague, &["a.txt".to_string()], true, &[]).is_ok());
        let idle = record(vec![version(1, true, "edit src/lib.rs")], &[]);
        assert!(judge(&idle, &[], true, &[]).unwrap_err().contains("nothing to compare"));
    }
}
