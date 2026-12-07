//! Duplicate bodies that share a topic.
//!
//! Two components match when they share a topic and the same body.
//! Recording that pair does not change which component `compile` keeps.

use crate::Component;

/// Lists pairs that share both a topic and a body.
///
/// Each string names both component ids and the shared topic. Different
/// bodies are omitted, even when the topic matches. An empty slice returns
/// an empty vector. A component is not paired with itself.
#[must_use]
pub fn duplicate_bodies(components: &[Component]) -> Vec<String> {
    let mut duplicates = Vec::new();
    for (index, left) in components.iter().enumerate() {
        for right in components.iter().skip(index + 1) {
            if left.topic == right.topic && left.body == right.body {
                let left_id = left.id.as_str();
                let right_id = right.id.as_str();
                let topic = left.topic.as_str();
                duplicates.push(format!("{left_id} and {right_id} share a body on topic {topic}"));
            }
        }
    }
    duplicates
}

#[cfg(test)]
mod tests {
    use crate::{compile, component_from_text, Trust};

    use super::duplicate_bodies;

    #[test]
    fn same_cause_body_names_both_ids_and_skips_a_different_body() {
        let left_id = "user-note";
        let right_id = "model-note";
        let other_id = "other-note";
        let shared = "the stated cause";
        let different = "a different cause";
        let components = vec![
            component_from_text(left_id, "cause", Trust::User, false, shared),
            component_from_text(right_id, "cause", Trust::Model, false, shared),
            component_from_text(other_id, "cause", Trust::Repository, false, different),
        ];

        let compiled_before = compile(&components, 4_000);
        let pairs = duplicate_bodies(&components);
        let compiled_after = compile(&components, 4_000);

        assert!(
            pairs.iter().any(|line| {
                line.contains(left_id) && line.contains(right_id) && line.contains("cause")
            }),
            "{pairs:?}"
        );
        assert!(pairs.iter().all(|line| !line.contains(other_id)), "{pairs:?}");

        assert_eq!(compiled_before.system, compiled_after.system);
        assert_eq!(compiled_before.selected, compiled_after.selected);
        assert_eq!(compiled_before.dropped, compiled_after.dropped);
        assert_eq!(compiled_before.diagnostics, compiled_after.diagnostics);
        assert_eq!(compiled_before.estimated_tokens, compiled_after.estimated_tokens);
        assert!(compiled_after.system.contains(shared));
        assert!(!compiled_after.system.contains(different));
        assert!(compiled_after.selected.iter().any(|item| item.id == left_id && item.included));
        assert!(compiled_after.dropped.iter().any(|item| {
            item.id == right_id
                && item.reason.contains("higher trust")
                && item.reason.contains("cause")
        }));
        assert!(compiled_after.dropped.iter().any(|item| {
            item.id == other_id
                && item.reason.contains("higher trust")
                && item.reason.contains("cause")
        }));
    }

    #[test]
    fn different_bodies_on_the_same_topic_are_not_listed() {
        let components = vec![
            component_from_text("user-note", "cause", Trust::User, false, "one body"),
            component_from_text("model-note", "cause", Trust::Model, false, "another body"),
        ];
        assert!(duplicate_bodies(&components).is_empty());
    }

    #[test]
    fn same_body_on_different_topics_is_not_listed() {
        let components = vec![
            component_from_text("cause-note", "cause", Trust::User, false, "same body"),
            component_from_text("effect-note", "effect", Trust::User, false, "same body"),
        ];
        assert!(duplicate_bodies(&components).is_empty());
    }

    #[test]
    fn empty_input_returns_an_empty_vec() {
        assert!(duplicate_bodies(&[]).is_empty());
    }

    #[test]
    fn a_component_is_not_paired_with_itself() {
        let components =
            vec![component_from_text("only", "cause", Trust::User, false, "the stated cause")];
        assert!(duplicate_bodies(&components).is_empty());
    }
}
