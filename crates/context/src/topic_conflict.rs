//! Topic conflicts between context components.
//!
//! Two components conflict when they share a topic and their bodies differ.
//! Recording that disagreement does not change which component `compile` keeps.

use crate::Component;

/// Lists topics where two components disagree.
///
/// Each string names both component ids and the shared topic. The same body
/// twice is not a conflict. An empty slice returns an empty vector.
#[must_use]
pub fn topic_conflicts(components: &[Component]) -> Vec<String> {
    let mut conflicts = Vec::new();
    for (index, left) in components.iter().enumerate() {
        for right in components.iter().skip(index + 1) {
            if left.topic == right.topic && left.body != right.body {
                let left_id = left.id.as_str();
                let right_id = right.id.as_str();
                let topic = left.topic.as_str();
                conflicts.push(format!("{left_id} and {right_id} conflict on topic {topic}"));
            }
        }
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use crate::{compile, component_from_text, Trust};

    use super::topic_conflicts;

    #[test]
    fn user_and_model_disagree_on_cause_and_compile_keeps_the_user() {
        let user_id = "user-note";
        let model_id = "model-note";
        let user_body = "the operator stated the cause";
        let model_body = "the model guessed another cause";
        let components = vec![
            component_from_text(user_id, "cause", Trust::User, false, user_body),
            component_from_text(model_id, "cause", Trust::Model, false, model_body),
        ];

        let conflicts = topic_conflicts(&components);
        assert!(
            conflicts.iter().any(|line| {
                line.contains(user_id) && line.contains(model_id) && line.contains("cause")
            }),
            "{conflicts:?}"
        );

        let compiled = compile(&components, 4_000);
        assert!(compiled.system.contains(user_body));
        assert!(!compiled.system.contains(model_body));
        assert!(compiled.selected.iter().any(|item| item.id == user_id && item.included));
        assert!(compiled.dropped.iter().any(|item| {
            item.id == model_id
                && item.reason.contains("higher trust")
                && item.reason.contains("cause")
        }));
    }

    #[test]
    fn same_body_on_one_topic_is_not_a_conflict() {
        let components = vec![
            component_from_text("user-note", "cause", Trust::User, false, "same body"),
            component_from_text("model-note", "cause", Trust::Model, false, "same body"),
        ];
        assert!(topic_conflicts(&components).is_empty());
    }

    #[test]
    fn empty_input_returns_an_empty_vec() {
        assert!(topic_conflicts(&[]).is_empty());
    }
}
