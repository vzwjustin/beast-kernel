//! Budget report for a compiled context.
//!
//! The token estimate, the selected components, and the dropped components are
//! the values `compile` already stored. This report does not rank, drop, or
//! restore anything.

use crate::CompiledContext;

/// Summarizes `compiled` against `token_budget`.
///
/// The string names the estimated token count, the budget, and how many
/// components were selected or dropped. It contains no `%` character. When
/// the estimate is above the budget, the string contains `over budget` and
/// lists each mandatory id that was still kept.
#[must_use]
pub fn budget_report(compiled: &CompiledContext, token_budget: u32) -> String {
    let selected = compiled.selected.len();
    let dropped = compiled.dropped.len();
    let mut lines = vec![
        format!("estimated tokens: {}", compiled.estimated_tokens),
        format!("budget: {token_budget}"),
        format!("selected components: {selected}"),
        format!("dropped components: {dropped}"),
    ];
    if compiled.estimated_tokens > token_budget {
        lines.push("over budget".to_string());
        for item in &compiled.selected {
            if item.mandatory && item.included {
                lines.push(format!("kept mandatory: {}", item.id));
            }
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use crate::{compile, component_from_text, Trust};

    use super::budget_report;

    #[test]
    fn tiny_budget_names_the_kept_mandatory_id_and_says_over_budget() {
        let mandatory_id = "keep-migration";
        let components = vec![
            component_from_text(
                mandatory_id,
                "safety",
                Trust::Policy,
                true,
                "MUST keep the database migration",
            ),
            component_from_text("noise", "log", Trust::ToolOutput, false, &"x".repeat(400)),
        ];
        let token_budget = 1;
        let compiled = compile(&components, token_budget);

        assert!(compiled.system.contains("MUST keep the database migration"));
        assert!(compiled.dropped.iter().any(|item| item.id == "noise"));
        assert!(compiled.estimated_tokens > token_budget);
        assert!(compiled
            .selected
            .iter()
            .any(|item| { item.id == mandatory_id && item.mandatory && item.included }));

        let report = budget_report(&compiled, token_budget);
        assert!(report.contains("over budget"), "{report}");
        assert!(report.contains(mandatory_id), "{report}");
        assert!(
            report.contains(&format!("estimated tokens: {}", compiled.estimated_tokens)),
            "{report}"
        );
        assert!(report.contains(&format!("budget: {token_budget}")), "{report}");
        assert!(
            report.contains(&format!("selected components: {}", compiled.selected.len())),
            "{report}"
        );
        assert!(
            report.contains(&format!("dropped components: {}", compiled.dropped.len())),
            "{report}"
        );
        assert!(!report.contains('%'), "{report}");
    }
}
