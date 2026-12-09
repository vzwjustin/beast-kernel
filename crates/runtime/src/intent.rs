//! Intent tracking: the requirement versions a session holds and a text-only
//! drift signal. Read-only; no model is asked.
//!
//! A session starts with one mandatory instruction (version 1). Every
//! follow-up adds another (version 2, 3, ...). Drift is advisory: a file the
//! run changed that none of the instructions' path-like words point at. It
//! compares text only, so it cannot tell a needed side effect from a stray
//! edit; it only tells a person where to look.

use std::collections::BTreeSet;

use beast_kernel::{redact, BeastError, Event, Result};
use beast_verify::{mentioned_paths, IntentRecord, IntentVersion};
use serde_json::{json, Value};

use crate::App;

const CUT: usize = 300;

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

/// What the run recorded about its intent, as the `intent` requirement reads
/// it: the instruction versions and the files its tools reported changing.
pub(crate) fn intent_record(events: &[Event]) -> IntentRecord {
    let versions = instructions(events)
        .iter()
        .enumerate()
        .map(|(index, event)| IntentVersion {
            version: index + 1,
            mandatory: event.payload["mandatory"] == true,
            paths: mentioned_paths(event.payload["text"].as_str().unwrap_or("")),
        })
        .collect();
    let changed = events
        .iter()
        .filter(|event| event.kind == "tool_result")
        .flat_map(|event| event.payload["files"].as_array().into_iter().flatten())
        .filter_map(|file| file.as_str().map(str::to_string))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    IntentRecord { versions, changed }
}

impl App {
    /// What changed between two intent versions, from the stored record.
    ///
    /// Versions are cumulative: every instruction stays mandatory, so version
    /// N holds instructions 1 to N. Going forward only adds; going back only
    /// removes. The acceptance criteria are the requirement ids of the
    /// contract bound before the next instruction was recorded.
    pub fn intent_diff(
        &self,
        session_id: &str,
        from: Option<usize>,
        to: Option<usize>,
    ) -> Result<Value> {
        self.store.session(session_id)?;
        let events = self.store.events(session_id)?;
        let texts: Vec<&Event> = instructions(&events);
        let to = to.unwrap_or(texts.len());
        let from = from.unwrap_or(1);
        if from == 0 || to == 0 || from > texts.len() || to > texts.len() {
            return Err(BeastError::Invalid(format!(
                "session {session_id} holds {} intent version(s); asked for {from} and {to}",
                texts.len()
            )));
        }
        let paths_at = |version: usize| -> BTreeSet<String> {
            texts[..version]
                .iter()
                .flat_map(|event| mentioned_paths(event.payload["text"].as_str().unwrap_or("")))
                .collect()
        };
        let acceptance_at = |version: usize| -> BTreeSet<String> {
            let end = texts.get(version).map_or(events.len(), |next| {
                events.iter().position(|event| event.id == next.id).unwrap_or(events.len())
            });
            events[..end]
                .iter()
                .rev()
                .find(|event| event.kind == "contract_bound")
                .map(|bound| {
                    bound.payload["contract"]["requirements"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|requirement| requirement["id"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (low, high) = (from.min(to), from.max(to));
        let instructions_between: Vec<Value> = texts[low..high]
            .iter()
            .enumerate()
            .map(|(offset, event)| {
                json!({"version": low + offset + 1, "text": cut(event.payload["text"].as_str().unwrap_or(""))})
            })
            .collect();
        let delta = |before: &BTreeSet<String>, after: &BTreeSet<String>| {
            (
                after.difference(before).cloned().collect::<Vec<_>>(),
                before.difference(after).cloned().collect::<Vec<_>>(),
            )
        };
        let (paths_added, paths_removed) = delta(&paths_at(from), &paths_at(to));
        let (criteria_added, criteria_removed) = delta(&acceptance_at(from), &acceptance_at(to));
        Ok(json!({
            "session_id": session_id,
            "from": from,
            "to": to,
            // shortcut: no constraint parsing; the added instruction text is the constraint, until a stored constraint list exists.
            "instructions_between": instructions_between,
            "scope": {"added": paths_added, "removed": paths_removed},
            "acceptance_criteria": {"added": criteria_added, "removed": criteria_removed},
            "note": "stored data only: the instruction text and the path-like words in it, no model; a scope change is a change in the paths named",
        }))
    }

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
    fn scope_covers_the_file_a_directory_a_name_and_a_neighbour() {
        let mentioned = vec!["src/api".to_string(), "lib/util.rs".to_string()];
        assert!(in_scope("src/api/routes.rs", &mentioned));
        assert!(in_scope("other/util.rs", &mentioned));
        assert!(in_scope("lib/util_tests.rs", &mentioned));
        assert!(!in_scope("src/apix/routes.rs", &mentioned));
        assert!(!in_scope("docs/notes.md", &mentioned));
    }
}
