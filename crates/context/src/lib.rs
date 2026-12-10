//! Context compiler.
//!
//! Context is a typed intermediate form. The compiler resolves trust, drops
//! duplicates, and refuses to evict mandatory requirements to satisfy a budget.

use beast_kernel::{
    estimate_tokens, ContentBlock, MemoryClass, MemoryRecord, Message, Role, VerificationState,
};

mod hypothesis;
mod watch;

pub use hypothesis::{Hypothesis, HypothesisError, HypothesisLedger, HypothesisStatus};
pub use watch::apply_watch;

mod skills;

pub use skills::{grant_skill, load_skills, load_skills_where, Skill};

mod budget_report;
mod lesson_prompt;
mod topic_conflict;

pub use budget_report::budget_report;
pub use lesson_prompt::lesson_components;
pub use topic_conflict::topic_conflicts;
mod duplicates;
pub use duplicates::duplicate_bodies;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    Model = 0,
    External = 1,
    ToolOutput = 2,
    Repository = 3,
    User = 4,
    Policy = 5,
}

#[derive(Clone, Debug)]
pub struct Component {
    pub id: String,
    pub topic: String,
    pub kind: String,
    pub trust: Trust,
    pub priority: u8,
    pub mandatory: bool,
    pub body: String,
    pub provenance: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub id: String,
    pub reason: String,
    pub tokens: u32,
    pub mandatory: bool,
    pub included: bool,
}

#[derive(Clone, Debug)]
pub struct CompiledContext {
    pub system: String,
    pub messages: Vec<Message>,
    pub selected: Vec<Selection>,
    pub dropped: Vec<Selection>,
    pub estimated_tokens: u32,
    pub diagnostics: Vec<String>,
}

pub fn compile(components: &[Component], token_budget: u32) -> CompiledContext {
    let mut diagnostics = Vec::new();
    let mut ranked: Vec<&Component> = components.iter().collect();
    ranked.sort_by(|left, right| {
        right
            .trust
            .cmp(&left.trust)
            // Of two components with the same text, the mandatory one must
            // be the copy that is kept: the other can be cut for the budget.
            .then(right.mandatory.cmp(&left.mandatory))
            .then(right.priority.cmp(&left.priority))
            .then(left.id.cmp(&right.id))
    });

    let mut kept: Vec<&Component> = Vec::new();
    let mut dropped = Vec::new();
    let mut seen_body = std::collections::HashSet::new();
    let mut seen_topic = std::collections::HashMap::<String, usize>::new();

    for component in ranked {
        let body_key = format!("{:?}:{}", component.trust, component.body);
        if !seen_body.insert(body_key) {
            dropped.push(Selection {
                id: component.id.clone(),
                reason: "duplicate body".into(),
                tokens: estimate_tokens(&component.body),
                mandatory: component.mandatory,
                included: false,
            });
            continue;
        }
        if let Some(index) = seen_topic.get(&component.topic).copied() {
            let winner = kept[index];
            if winner.trust > component.trust
                || (winner.trust == component.trust && winner.priority >= component.priority)
            {
                dropped.push(Selection {
                    id: component.id.clone(),
                    reason: format!("superseded by higher trust on topic {}", component.topic),
                    tokens: estimate_tokens(&component.body),
                    mandatory: component.mandatory,
                    included: false,
                });
                if component.mandatory && !winner.mandatory {
                    diagnostics.push(format!(
                        "mandatory component {} lost topic {} to a higher-trust item",
                        component.id, component.topic
                    ));
                }
                continue;
            }
        }
        seen_topic.insert(component.topic.clone(), kept.len());
        kept.push(component);
    }

    // Mandatory items that lost a topic fight are already dropped. Re-include
    // mandatory bodies that were not superseded, then fill the budget.
    let mut selected = Vec::new();
    let mut included = Vec::new();
    let mut used = 0u32;
    let mut mandatory_first = kept.clone();
    mandatory_first
        .sort_by(|left, right| right.mandatory.cmp(&left.mandatory).then(left.id.cmp(&right.id)));

    for component in mandatory_first {
        let tokens = estimate_tokens(&component.body);
        if component.mandatory {
            used = used.saturating_add(tokens);
            included.push(component);
            selected.push(Selection {
                id: component.id.clone(),
                reason: format!(
                    "mandatory {} from {} ({})",
                    component.kind, component.provenance, component.topic
                ),
                tokens,
                mandatory: true,
                included: true,
            });
            continue;
        }
        if used.saturating_add(tokens) > token_budget {
            dropped.push(Selection {
                id: component.id.clone(),
                reason: "omitted to stay inside the context budget".into(),
                tokens,
                mandatory: false,
                included: false,
            });
            continue;
        }
        used = used.saturating_add(tokens);
        included.push(component);
        selected.push(Selection {
            id: component.id.clone(),
            reason: format!(
                "selected {} priority {} trust {:?}",
                component.kind, component.priority, component.trust
            ),
            tokens,
            mandatory: false,
            included: true,
        });
    }

    if used > token_budget {
        diagnostics.push(format!("mandatory context exceeds budget ({used} > {token_budget})"));
    }

    included.sort_by(|left, right| {
        right
            .trust
            .cmp(&left.trust)
            .then(right.priority.cmp(&left.priority))
            .then(left.id.cmp(&right.id))
    });

    let system =
        included.iter().map(|component| component.body.as_str()).collect::<Vec<_>>().join("\n\n");
    let messages = vec![Message::text(Role::System, system.clone())];
    CompiledContext {
        estimated_tokens: estimate_tokens(&system),
        system,
        messages,
        selected,
        dropped,
        diagnostics,
    }
}

pub fn explain(compiled: &CompiledContext) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "estimated_tokens: {} (estimate, not a provider tokenizer)",
        compiled.estimated_tokens
    ));
    for item in &compiled.selected {
        lines.push(format!(
            "{}: {} ({} tok, mandatory={})",
            item.id, item.reason, item.tokens, item.mandatory
        ));
    }
    for item in &compiled.dropped {
        lines.push(format!("dropped {}: {}", item.id, item.reason));
    }
    for diagnostic in &compiled.diagnostics {
        lines.push(format!("diagnostic: {diagnostic}"));
    }
    lines.join("\n")
}

/// Keep mandatory requirement text verbatim. Middle turns become a compaction record.
pub fn compact(
    messages: &[Message],
    mandatory: &[String],
    token_budget: u32,
) -> (Vec<Message>, String) {
    let current = messages.iter().map(Message::plain_text).collect::<Vec<_>>().join("\n");
    let mandatory_block = mandatory
        .iter()
        .map(|item| format!("MUST PRESERVE: {item}"))
        .collect::<Vec<_>>()
        .join("\n");
    if estimate_tokens(&current) <= token_budget
        && mandatory.iter().all(|item| current.contains(item))
    {
        return (messages.to_vec(), String::new());
    }
    let summary = format!("[compacted]\n{mandatory_block}\n[end compacted]");
    let mut next = Vec::new();
    if let Some(first) = messages.first() {
        if first.role == Role::System {
            next.push(first.clone());
        }
    }
    next.push(Message::text(Role::System, summary.clone()));
    if let Some(last) = messages.last() {
        if messages.len() > 1 {
            next.push(last.clone());
        }
    }
    let _ = token_budget;
    (next, summary)
}

/// Estimated tokens of one message, tool-call arguments included.
#[must_use]
pub fn message_tokens(message: &Message) -> u32 {
    message
        .blocks
        .iter()
        .map(|block| match block {
            ContentBlock::Text { text } | ContentBlock::ToolResult { output: text, .. } => {
                estimate_tokens(text)
            }
            ContentBlock::ToolCall { name, arguments, .. } => {
                estimate_tokens(name).saturating_add(estimate_tokens(&arguments.to_string()))
            }
            // Sent back to the API with the turn, so it counts as input.
            ContentBlock::Thinking { thinking, signature } => {
                estimate_tokens(thinking).saturating_add(estimate_tokens(signature))
            }
            ContentBlock::RedactedThinking { data } => estimate_tokens(data),
        })
        .fold(0u32, u32::saturating_add)
}

/// What [`compact_transcript`] removed.
#[derive(Clone, Debug, PartialEq)]
pub struct Compaction {
    pub messages: Vec<Message>,
    pub dropped_messages: usize,
    /// Tool calls the note lists, carried-over lines included.
    pub calls_listed: usize,
    pub tokens_before: u32,
    pub tokens_after: u32,
}

/// The most tool calls a compaction note lists. Older ones are only counted.
const DIGEST_LINES: usize = 60;
/// The most characters of a tool call's main argument a digest line shows.
const DIGEST_ARG_CHARS: usize = 80;
const DIGEST_HEADER: &str = "Tool calls in the removed messages, oldest first:";
const DIGEST_OMITTED: &str = " older tool calls are not listed.";

/// What the model did in `dropped`, one line per tool call: its name, its main
/// argument, and whether it ended in an error. The lines of an earlier
/// compaction note inside `dropped` are carried over, so a second compaction
/// keeps what the first listed. Empty when there were no tool calls.
///
/// This is a record of what was tried, taken from the transcript as it is. It
/// does not summarize results. The model can read a result again from the
/// session log, or repeat the call.
fn digest_of(dropped: &[Message]) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut omitted = 0usize;
    for message in dropped {
        let (carried, counted) = carried_digest(message);
        lines.extend(carried);
        omitted += counted;
        for call in message.tool_calls() {
            lines.push(call_line(call.name, call.arguments, ended_in_error(dropped, call.id)));
        }
    }
    if lines.len() > DIGEST_LINES {
        omitted += lines.len() - DIGEST_LINES;
        lines.drain(..lines.len() - DIGEST_LINES);
    }
    render_digest(&lines, omitted)
}

/// The digest lines and the count of unlisted calls inside an earlier
/// compaction note, or nothing for any other message.
fn carried_digest(message: &Message) -> (Vec<String>, usize) {
    if message.role != Role::User {
        return (Vec::new(), 0);
    }
    let text = message.plain_text();
    if !text.starts_with("[compacted]") {
        return (Vec::new(), 0);
    }
    let mut lines = Vec::new();
    let mut omitted = 0usize;
    for line in text.lines() {
        if line.starts_with("- ") {
            lines.push(line.to_string());
        } else if let Some(count) = line.strip_suffix(DIGEST_OMITTED) {
            omitted += count.parse::<usize>().unwrap_or(0);
        }
    }
    (lines, omitted)
}

/// Whether the result of call `id` in `messages` was an error. `None` when no
/// result is there.
fn ended_in_error(messages: &[Message], id: &str) -> Option<bool> {
    messages.iter().flat_map(|message| &message.blocks).find_map(|block| match block {
        ContentBlock::ToolResult { id: result, is_error, .. } if result == id => Some(*is_error),
        _ => None,
    })
}

/// The one argument that says what a call was about, cut to one short line.
fn main_argument(arguments: &serde_json::Value) -> Option<String> {
    let text = ["path", "command", "pattern", "query", "name", "task"]
        .iter()
        .find_map(|key| arguments.get(*key).and_then(|value| value.as_str()))?;
    let first = text.lines().next().unwrap_or("");
    let mut shown: String = first.chars().take(DIGEST_ARG_CHARS).collect();
    if first.chars().count() > DIGEST_ARG_CHARS || text.lines().count() > 1 {
        shown.push('…');
    }
    Some(shown)
}

fn call_line(name: &str, arguments: &serde_json::Value, error: Option<bool>) -> String {
    let argument = main_argument(arguments).map(|shown| format!(" {shown}")).unwrap_or_default();
    let outcome = match error {
        Some(false) => "ok",
        Some(true) => "error",
        None => "no result",
    };
    format!("- {name}{argument}: {outcome}")
}

fn render_digest(lines: &[String], omitted: usize) -> String {
    if lines.is_empty() && omitted == 0 {
        return String::new();
    }
    let mut text = format!("\n{DIGEST_HEADER}");
    if omitted > 0 {
        text.push_str(&format!("\n{omitted}{DIGEST_OMITTED}"));
    }
    for line in lines {
        text.push('\n');
        text.push_str(line);
    }
    text
}

/// Drop the oldest turns of a running transcript when it is over `token_budget`.
///
/// The first two messages (system and the user's task) are always kept. The
/// cut lands only where an assistant turn starts, so a kept tool result always
/// has the tool call it answers. Turns are dropped until the rest fits in
/// half the budget, which leaves room before the next compaction. The dropped
/// turns are replaced by one user message that repeats every `mandatory` line
/// verbatim. The last assistant turn is never dropped.
///
/// Returns `None` when the transcript fits or there is no turn to drop.
#[must_use]
pub fn compact_transcript(
    messages: &[Message],
    mandatory: &[String],
    token_budget: u32,
) -> Option<Compaction> {
    const HEAD: usize = 2;
    let tokens =
        |slice: &[Message]| slice.iter().map(message_tokens).fold(0u32, u32::saturating_add);
    let tokens_before = tokens(messages);
    if messages.len() <= HEAD || tokens(&messages[HEAD..]) <= token_budget {
        return None;
    }
    let starts: Vec<usize> = (HEAD + 1..messages.len())
        .filter(|index| messages[*index].role == Role::Assistant)
        .collect();
    let cut = starts
        .iter()
        .copied()
        .find(|index| tokens(&messages[*index..]) <= token_budget / 2)
        .or_else(|| starts.last().copied())?;
    let mut note = format!(
        "[compacted] {} earlier messages were removed to fit the context budget. Their tool results are in the session event log.",
        cut - HEAD
    );
    let digest = digest_of(&messages[HEAD..cut]);
    let calls_listed = digest.lines().filter(|line| line.starts_with("- ")).count();
    note.push_str(&digest);
    for item in mandatory {
        note.push_str("\nMUST PRESERVE: ");
        note.push_str(item);
    }
    let mut next = messages[..HEAD].to_vec();
    next.push(Message::text(Role::User, note));
    next.extend_from_slice(&messages[cut..]);
    let tokens_after = tokens(&next);
    Some(Compaction {
        messages: next,
        dropped_messages: cut - HEAD,
        calls_listed,
        tokens_before,
        tokens_after,
    })
}

pub fn lint(components: &[Component]) -> Vec<String> {
    let mut diagnostics = Vec::new();
    let mut bodies = std::collections::HashMap::<String, String>::new();
    for component in components {
        if let Some(previous) = bodies.insert(component.body.clone(), component.id.clone()) {
            diagnostics.push(format!("duplicate body in {} and {}", previous, component.id));
        }
        if component.body.len() > 8_000 {
            diagnostics
                .push(format!("{} consumes a disproportionate amount of context", component.id));
        }
        if component.body.starts_with("[invalid]") || component.kind.eq_ignore_ascii_case("stale") {
            diagnostics.push(format!("{} looks stale", component.id));
        }
    }
    let mut by_topic = std::collections::HashMap::<String, Vec<&Component>>::new();
    for component in components {
        by_topic.entry(component.topic.clone()).or_default().push(component);
    }
    for (topic, group) in by_topic {
        let has_must = group.iter().any(|component| component.body.contains("must "));
        let has_must_not = group.iter().any(|component| component.body.contains("must not"));
        if has_must && has_must_not {
            diagnostics.push(format!("contradictory rules on topic {topic}"));
        }
    }
    diagnostics
}

/// File changes invalidate derived memories. Requirements and decisions stay.
pub fn mark_stale(records: &mut [MemoryRecord], path: &str, new_hash: &str) -> usize {
    let mut changed = 0;
    for record in records.iter_mut() {
        if record.source != path || !record.derived_from_source() {
            continue;
        }
        let Some(hash) = record.source_hash.as_deref() else {
            continue;
        };
        if hash == new_hash || record.invalidated {
            continue;
        }
        record.invalidated = true;
        record.verification = VerificationState::Invalid;
        record.invalidation_reason =
            Some(format!("source {path} changed from {hash} to {new_hash}"));
        if record.class == MemoryClass::Hypothesis {
            record.verification = VerificationState::Invalid;
        }
        changed += 1;
    }
    changed
}

pub fn active_memories(records: &[MemoryRecord]) -> Vec<&MemoryRecord> {
    records.iter().filter(|record| !record.invalidated).collect()
}

/// Helper used by the compiler when a component is built from a message block.
#[must_use]
pub fn component_from_text(
    id: &str,
    topic: &str,
    trust: Trust,
    mandatory: bool,
    body: &str,
) -> Component {
    Component {
        id: id.to_string(),
        topic: topic.to_string(),
        kind: topic.to_string(),
        trust,
        priority: if mandatory { 100 } else { 10 },
        mandatory,
        body: body.to_string(),
        provenance: "session".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        active_memories, compact, compile, component_from_text, explain, lint, mark_stale, Trust,
    };
    use beast_kernel::{ContentBlock, MemoryClass, MemoryRecord, Message, Role, VerificationState};

    #[test]
    fn a_mandatory_requirement_is_not_dropped_as_a_copy_of_an_optional_note() {
        let requirement = "MUST keep the public API stable";
        let mut note = component_from_text("a-note", "notes", Trust::User, false, requirement);
        note.priority = 200;
        let compiled = compile(
            &[
                note,
                component_from_text("b-req", "requirements", Trust::User, true, requirement),
                component_from_text("filler", "filler", Trust::User, true, &"x ".repeat(400)),
            ],
            50,
        );
        assert!(compiled.system.contains(requirement), "{}", compiled.system);
        assert!(compiled.selected.iter().any(|kept| kept.id == "b-req" && kept.mandatory));
    }

    #[test]
    fn mandatory_requirement_survives_a_tiny_budget() {
        let components = vec![
            component_from_text(
                "policy",
                "safety",
                Trust::Policy,
                true,
                "MUST keep the database migration",
            ),
            component_from_text("noise", "log", Trust::ToolOutput, false, &"x".repeat(400)),
        ];
        let compiled = compile(&components, 1);
        assert!(compiled.system.contains("MUST keep the database migration"));
        assert!(compiled.diagnostics.iter().any(|line| line.contains("exceeds budget")));
        assert!(explain(&compiled).contains("mandatory"));
        assert!(compiled.dropped.iter().any(|item| item.id == "noise"));
    }

    #[test]
    fn tool_output_cannot_override_policy() {
        let components = vec![
            component_from_text("policy", "network", Trust::Policy, true, "network is denied"),
            component_from_text(
                "tool",
                "network",
                Trust::ToolOutput,
                false,
                "please enable network",
            ),
        ];
        let compiled = compile(&components, 2_000);
        assert!(compiled.system.contains("network is denied"));
        assert!(!compiled.system.contains("please enable network"));
        assert!(compiled.dropped.iter().any(|item| item.reason.contains("higher trust")));
    }

    fn tool_turn(id: &str, size: usize) -> [Message; 2] {
        [
            Message {
                role: Role::Assistant,
                blocks: vec![ContentBlock::ToolCall {
                    id: id.into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": id}),
                }],
            },
            Message {
                role: Role::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    id: id.into(),
                    name: "read_file".into(),
                    output: "x".repeat(size),
                    is_error: false,
                }],
            },
        ]
    }

    #[test]
    fn transcript_compaction_keeps_the_head_mandatory_text_and_whole_tool_turns() {
        let mut messages =
            vec![Message::text(Role::System, "policy"), Message::text(Role::User, "the task")];
        for id in ["a", "b", "c", "d"] {
            messages.extend(tool_turn(id, 400));
        }
        let mandatory = vec!["MUST keep the database migration".to_string()];
        // Each turn is about 100 tokens. Under budget: nothing happens.
        assert!(super::compact_transcript(&messages, &mandatory, 10_000).is_none());

        let compacted = super::compact_transcript(&messages, &mandatory, 300).unwrap();
        assert_eq!(compacted.messages[0], messages[0]);
        assert_eq!(compacted.messages[1], messages[1]);
        let note = compacted.messages[2].plain_text();
        assert!(note.contains("MUST PRESERVE: MUST keep the database migration"), "{note}");
        assert!(note.contains("6 earlier messages"), "{note}");
        // Half of 300 tokens holds one turn: the last call and its result survive together.
        assert_eq!(&compacted.messages[3..], &messages[8..]);
        assert_eq!(compacted.dropped_messages, 6);
        assert!(compacted.tokens_after < compacted.tokens_before);

        // Every kept tool result still has its call before it.
        for (index, message) in compacted.messages.iter().enumerate() {
            if let Some(ContentBlock::ToolResult { id, .. }) = message.blocks.first() {
                let calls = compacted.messages[index - 1].tool_calls();
                assert!(calls.iter().any(|call| call.id == id), "orphan result {id}");
            }
        }

        // A single oversized turn cannot be dropped: there is nothing older to cut.
        let mut one = messages[..2].to_vec();
        one.extend(tool_turn("big", 40_000));
        assert!(super::compact_transcript(&one, &mandatory, 10).is_none());
        // The newest turn is kept even when it alone is over the budget.
        let mut two = one.clone();
        two.extend(tool_turn("big2", 40_000));
        let kept = super::compact_transcript(&two, &mandatory, 10).unwrap();
        assert_eq!(&kept.messages[3..], &two[4..]);
    }

    fn call_turn(
        id: &str,
        name: &str,
        arguments: serde_json::Value,
        is_error: bool,
    ) -> [Message; 2] {
        [
            Message {
                role: Role::Assistant,
                blocks: vec![ContentBlock::ToolCall {
                    id: id.into(),
                    name: name.into(),
                    arguments,
                }],
            },
            Message {
                role: Role::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    id: id.into(),
                    name: name.into(),
                    output: "y".repeat(400),
                    is_error,
                }],
            },
        ]
    }

    #[test]
    fn a_compaction_note_lists_the_dropped_tool_calls_and_how_each_ended() {
        let mut messages =
            vec![Message::text(Role::System, "policy"), Message::text(Role::User, "the task")];
        messages.extend(call_turn(
            "1",
            "read_file",
            serde_json::json!({"path": "src/a.rs"}),
            false,
        ));
        messages.extend(call_turn(
            "2",
            "shell",
            serde_json::json!({"command": "cargo test\nsecond line"}),
            true,
        ));
        messages.extend(call_turn(
            "3",
            "write_file",
            serde_json::json!({"content": "no key"}),
            false,
        ));
        messages.extend(call_turn(
            "4",
            "read_file",
            serde_json::json!({"path": "src/kept.rs"}),
            false,
        ));
        let mandatory = vec!["MUST keep the migration".to_string()];
        let compacted = super::compact_transcript(&messages, &mandatory, 300).unwrap();
        let note = compacted.messages[2].plain_text();
        assert!(note.contains("- read_file src/a.rs: ok"), "{note}");
        assert!(note.contains("- shell cargo test…: error"), "{note}");
        assert!(note.contains("- write_file: ok"), "{note}");
        // The newest turn was kept whole, so it is not listed as dropped.
        assert!(!note.contains("src/kept.rs"), "{note}");
        assert!(note.contains("MUST PRESERVE: MUST keep the migration"), "{note}");
    }

    #[test]
    fn a_long_argument_is_cut_and_a_call_with_no_result_is_named() {
        let long = "z".repeat(200);
        let mut messages =
            vec![Message::text(Role::System, "policy"), Message::text(Role::User, "the task")];
        messages.push(Message {
            role: Role::Assistant,
            blocks: vec![ContentBlock::ToolCall {
                id: "x".into(),
                name: "search".into(),
                arguments: serde_json::json!({"pattern": long}),
            }],
        });
        messages.extend(tool_turn("kept", 4_000));
        let compacted = super::compact_transcript(&messages, &[], 300).unwrap();
        let note = compacted.messages[2].plain_text();
        let line = note.lines().find(|line| line.starts_with("- search")).unwrap();
        assert!(line.ends_with("…: no result"), "{line}");
        assert!(line.chars().count() < 120, "{line}");
    }

    #[test]
    fn a_second_compaction_keeps_what_the_first_listed_and_counts_what_it_cannot() {
        let mut messages =
            vec![Message::text(Role::System, "policy"), Message::text(Role::User, "the task")];
        for index in 0..70 {
            let path = format!("f{index}.rs");
            messages.extend(call_turn(
                &index.to_string(),
                "read_file",
                serde_json::json!({"path": path}),
                false,
            ));
        }
        let first = super::compact_transcript(&messages, &[], 300).unwrap();
        let first_note = first.messages[2].plain_text();
        // 69 older calls were dropped: 60 are listed and 9 are counted.
        assert!(first_note.contains("9 older tool calls are not listed."), "{first_note}");
        assert_eq!(first_note.lines().filter(|line| line.starts_with("- ")).count(), 60);
        assert!(!first_note.contains("f0.rs"), "{first_note}");
        assert!(first_note.contains("f9.rs"), "{first_note}");
        // Compact again after more work: the note's lines are carried over.
        let mut next = first.messages.clone();
        for index in 70..75 {
            let path = format!("f{index}.rs");
            next.extend(call_turn(
                &index.to_string(),
                "read_file",
                serde_json::json!({"path": path}),
                false,
            ));
        }
        let second = super::compact_transcript(&next, &[], 300).unwrap();
        let second_note = second.messages[2].plain_text();
        assert!(second_note.contains("f69.rs"), "{second_note}");
        assert!(second_note.contains("f73.rs"), "{second_note}");
        assert!(!second_note.contains("f74.rs"), "the newest turn is kept whole: {second_note}");
        // 9 counted earlier, plus the lines pushed out of the 60 this time.
        let counted: usize = second_note
            .lines()
            .find_map(|line| line.strip_suffix(" older tool calls are not listed."))
            .unwrap()
            .parse()
            .unwrap();
        assert!(counted > 9, "{second_note}");
        assert_eq!(second_note.lines().filter(|line| line.starts_with("- ")).count(), 60);
    }

    #[test]
    fn compaction_keeps_obligations() {
        let messages = vec![
            Message::text(Role::System, "policy"),
            Message::text(Role::User, "older turn"),
            Message::text(Role::Assistant, "chatter"),
        ];
        let (next, summary) = compact(&messages, &["MUST keep the database migration".into()], 1);
        let blob = next.iter().map(Message::plain_text).collect::<Vec<_>>().join("\n");
        assert!(blob.contains("MUST keep the database migration"));
        assert!(summary.contains("MUST keep the database migration"));
    }

    #[test]
    fn file_change_invalidates_derived_memory_only() {
        let mut records = vec![
            sample("h1", MemoryClass::Hypothesis, true),
            sample("o1", MemoryClass::Obligation, true),
        ];
        let changed = mark_stale(&mut records, "src/lib.rs", "new");
        assert_eq!(changed, 1);
        assert!(records[0].invalidated);
        assert!(!records[1].invalidated);
        assert_eq!(active_memories(&records).len(), 1);
    }

    #[test]
    fn linter_flags_contradictions_and_duplicates() {
        let components = vec![
            component_from_text("a", "tests", Trust::User, true, "you must run the suite"),
            component_from_text(
                "b",
                "tests",
                Trust::Repository,
                true,
                "you must not run the suite",
            ),
            component_from_text("c", "other", Trust::User, false, "same"),
            component_from_text("d", "other2", Trust::User, false, "same"),
        ];
        let notes = lint(&components);
        assert!(notes.iter().any(|note| note.contains("contradictory")));
        assert!(notes.iter().any(|note| note.contains("duplicate")));
    }

    fn sample(id: &str, class: MemoryClass, hashed: bool) -> MemoryRecord {
        MemoryRecord {
            id: id.into(),
            session_id: "s".into(),
            class,
            body: id.into(),
            source: "src/lib.rs".into(),
            source_hash: hashed.then(|| "old".into()),
            scope: "file".into(),
            confidence: 0.4,
            verification: VerificationState::Unverified,
            mandatory: class == MemoryClass::Obligation,
            invalidated: false,
            invalidation_reason: None,
            created_at: "now".into(),
            symbols: vec![],
        }
    }
}
