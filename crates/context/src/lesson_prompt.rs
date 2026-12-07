//! Lessons become context components.
//!
//! An empty invariant is left out. Each lesson is prompt text, not a verdict,
//! and nothing is read from or written to disk.

use crate::{Component, Trust};

/// Builds non-mandatory context components from `(signature, invariant)` pairs.
///
/// Empty invariants are skipped. Every returned body contains that lesson's
/// signature and invariant text. Trust is [`Trust::Repository`], which is
/// below [`Trust::User`].
#[must_use]
pub fn lesson_components(lessons: &[(&str, &str)]) -> Vec<Component> {
    let mut components = Vec::new();
    for (index, (signature, invariant)) in lessons.iter().copied().enumerate() {
        if invariant.is_empty() {
            continue;
        }
        let id = format!("lesson-{index}");
        components.push(Component {
            id: id.clone(),
            topic: id,
            kind: "lesson".to_string(),
            trust: Trust::Repository,
            priority: 10,
            mandatory: false,
            body: format!("signature: {signature}\ninvariant: {invariant}"),
            provenance: "lesson".to_string(),
        });
    }
    components
}

#[cfg(test)]
mod tests {
    use beast_kernel::Message;

    use crate::compile;

    use super::lesson_components;

    #[test]
    fn compiled_prompt_includes_the_invariant_and_omits_an_empty_one() {
        let lessons =
            [("overflow addition", "check the overflow bound"), ("absent-empty-invariant", "")];
        let components = lesson_components(&lessons);

        assert_eq!(components.len(), 1);
        let lesson = &components[0];
        assert!(lesson.body.contains("check the overflow bound"));
        assert!(lesson.body.contains("overflow addition"));
        assert!(lesson.trust < crate::Trust::User);
        assert!(!lesson.mandatory);
        assert!(!lesson.body.contains("absent-empty-invariant"));

        let compiled = compile(&components, 4_000);
        let message_text =
            compiled.messages.iter().map(Message::plain_text).collect::<Vec<_>>().join("\n");
        let prompt = format!("{}\n{message_text}", compiled.system);
        assert!(prompt.contains("check the overflow bound"));
        assert!(prompt.contains("overflow addition"));
        assert!(!prompt.contains("absent-empty-invariant"));
        assert!(compiled.dropped.is_empty());

        let without_lesson = compile(&[], 4_000);
        assert_ne!(compiled.system, without_lesson.system);
        assert!(!without_lesson.system.contains("check the overflow bound"));
        assert!(!without_lesson
            .messages
            .iter()
            .any(|message| message.plain_text().contains("check the overflow bound")));
    }
}
