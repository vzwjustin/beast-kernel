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

pub use skills::{grant_skill, load_skills, Skill};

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

/// Referenced so tool-result blocks stay part of the public composition story.
#[must_use]
pub fn tool_result_body(name: &str, output: &str, is_error: bool) -> ContentBlock {
    ContentBlock::ToolResult {
        id: name.to_string(),
        name: name.to_string(),
        output: output.to_string(),
        is_error,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        active_memories, compact, compile, component_from_text, explain, lint, mark_stale, Trust,
    };
    use beast_kernel::{MemoryClass, MemoryRecord, Message, Role, VerificationState};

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
