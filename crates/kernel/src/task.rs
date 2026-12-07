use serde::{Deserialize, Serialize};

use crate::Budget;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionProfile {
    Lightweight,
    Standard,
    Deep,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Blocked,
    Verified,
    Rejected,
    Failed,
    BudgetExhausted,
    /// The run ended normally and no contract check verified it: it had no
    /// contract, or its contract was incomplete.
    Unverified,
    /// Written by older versions for what is now `Unverified`. Kept so their
    /// stored tasks still load. No run ends with it.
    Interrupted,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Task {
    pub id: String,
    pub session_id: String,
    pub objective: String,
    pub profile: ExecutionProfile,
    pub status: TaskStatus,
    pub acceptance: Vec<String>,
}

#[must_use]
pub fn infer_profile(objective: &str, explicit: Option<ExecutionProfile>) -> ExecutionProfile {
    if let Some(profile) = explicit {
        return profile;
    }
    let lower = objective.to_lowercase();
    if lower.contains("kernel")
        && (lower.contains("sync") || lower.contains("race") || lower.contains("lock"))
    {
        return ExecutionProfile::Critical;
    }
    if lower.contains("deadlock") || lower.contains("root cause") || lower.contains("investigate") {
        return ExecutionProfile::Deep;
    }
    let short = lower.chars().count() < 48;
    if lower.contains("typo")
        || lower.contains("spelling")
        || (short && !lower.contains("implement") && !lower.contains("refactor"))
    {
        return ExecutionProfile::Lightweight;
    }
    ExecutionProfile::Standard
}

/// Lightweight work cannot grow a delegation budget.
#[must_use]
pub fn delegation_ceiling(profile: &ExecutionProfile, budget: &Budget) -> u32 {
    match profile {
        ExecutionProfile::Lightweight => 0,
        ExecutionProfile::Standard | ExecutionProfile::Deep | ExecutionProfile::Critical => {
            budget.max_delegations
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{delegation_ceiling, infer_profile, ExecutionProfile};
    use crate::Budget;

    #[test]
    fn typo_stays_lightweight_and_cannot_delegate() {
        let profile = infer_profile("fix typo in comment", None);
        assert_eq!(profile, ExecutionProfile::Lightweight);
        let budget = Budget { max_delegations: 8, ..Budget::default() };
        assert_eq!(delegation_ceiling(&profile, &budget), 0);
    }

    #[test]
    fn explicit_profile_wins() {
        let profile = infer_profile("fix typo", Some(ExecutionProfile::Critical));
        assert_eq!(profile, ExecutionProfile::Critical);
    }
}
