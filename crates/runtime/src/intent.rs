//! Intent tracking: the requirement versions a session holds and a text-only
//! drift signal. Read-only; no model is asked.
//!
//! A session starts with one mandatory instruction (version 1). Every
//! follow-up adds another (version 2, 3, ...). Drift is advisory: a file the
//! run changed that none of the instructions' path-like words point at. It
//! compares text only, so it cannot tell a needed side effect from a stray
//! edit; it only tells a person where to look.

use std::collections::BTreeSet;

use beast_kernel::{redact, Event, Result};
use serde_json::{json, Value};

use crate::App;

const CUT: usize = 300;

/// Path-like words in an instruction: a word with a `/`, or a stem and an
/// alphabetic extension of two to five letters (`engine.rs`, `Cargo.toml`).
/// Sentence punctuation, quotes and backticks around a word are dropped.
pub(crate) fn mentioned_paths(text: &str) -> Vec<String> {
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

/// Whether `file` is what some mentioned path points at: the same path, a
/// path under a mentioned directory, a file with a mentioned file's name, or a
/// neighbour of a mentioned file (a test next to its source).
pub(crate) fn in_scope(file: &str, mentioned: &[String]) -> bool {
    let file = file.strip_prefix("./").unwrap_or(file);
    let parent = |path: &str| path.rsplit_once('/').map_or("", |(dir, _)| dir).to_string();
    let name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_string();
    mentioned.iter().any(|path| {
        file == path
            || file.starts_with(&format!("{path}/"))
            || name(file) == name(path)
            || (path.rsplit_once('.').is_some() && parent(file) == parent(path))
    })
}

fn cut(text: &str) -> String {
    let redacted = redact(text);
    let mut head: String = redacted.chars().take(CUT).collect();
    if redacted.chars().count() > CUT {
        head.push_str("...");
    }
    head
}

/// The instruction events of a session, oldest first.
fn instructions(events: &[Event]) -> Vec<&Event> {
    events.iter().filter(|event| event.kind == "user_instruction").collect()
}

impl App {
    /// The requirement versions of a session, the files it changed, and the
    /// files that no instruction points at.
    pub fn intent_report(&self, session_id: &str) -> Result<Value> {
        let session = self.store.session(session_id)?;
        let events = self.store.events(session_id)?;
        let versions: Vec<Value> = instructions(&events)
            .iter()
            .enumerate()
            .map(|(index, event)| {
                let text = event.payload["text"].as_str().unwrap_or("");
                json!({
                    "version": index + 1,
                    "event": event.id,
                    "at": event.ts,
                    "kind": if index == 0 { "task" } else { "follow_up" },
                    "mandatory": event.payload["mandatory"] == true,
                    "text": cut(text),
                    "paths": mentioned_paths(text),
                })
            })
            .collect();
        let mentioned: Vec<String> = versions
            .iter()
            .flat_map(|version| version["paths"].as_array().into_iter().flatten())
            .filter_map(|path| path.as_str().map(str::to_string))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut changed = BTreeSet::new();
        for event in events.iter().filter(|event| event.kind == "tool_result") {
            for file in event.payload["files"].as_array().into_iter().flatten() {
                if let Some(file) = file.as_str() {
                    changed.insert(file.to_string());
                }
            }
        }
        let assessable = !mentioned.is_empty();
        let outside: Vec<&String> = if assessable {
            changed.iter().filter(|file| !in_scope(file, &mentioned)).collect()
        } else {
            Vec::new()
        };
        Ok(json!({
            "session_id": session_id,
            "status": session.status,
            "versions": versions,
            "files_changed": changed,
            "drift": {
                "assessable": assessable,
                "outside_the_instructions": outside,
                "note": if assessable {
                    "advisory: compares file names in the instructions with the files the run changed, and nothing else"
                } else {
                    "no instruction names a file or directory, so no file can be called outside them"
                },
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn scope_covers_the_file_a_directory_a_name_and_a_neighbour() {
        let mentioned = vec!["src/api".to_string(), "lib/util.rs".to_string()];
        assert!(in_scope("src/api/routes.rs", &mentioned));
        assert!(in_scope("other/util.rs", &mentioned));
        assert!(in_scope("lib/util_tests.rs", &mentioned));
        assert!(!in_scope("src/apix/routes.rs", &mentioned));
        assert!(!in_scope("docs/notes.md", &mentioned));
    }
}
