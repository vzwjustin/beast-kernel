use serde::{Deserialize, Serialize};

use crate::Usage;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Verified,
    Rejected,
    Incomplete,
    Blocked,
    BudgetExhausted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Satisfied,
    Unmet,
    Blocked,
    NotApplicable,
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolEvidence {
    pub name: String,
    pub detail: String,
    pub exit_code: Option<i32>,
    pub is_error: bool,
}

/// Empirical certificate. It is an audit record, not a formal proof.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EvidenceCertificate {
    pub task_id: String,
    pub objective: String,
    pub acceptance: Vec<String>,
    pub revision: Option<String>,
    pub files_modified: Vec<String>,
    pub verification: Vec<CheckResult>,
    pub verdict: Verdict,
    pub limitations: Vec<String>,
    pub risks: Vec<String>,
    pub baseline_failures: Vec<String>,
    pub new_failures: Vec<String>,
    pub model: String,
    pub provider: String,
    pub usage: Usage,
    pub tool_evidence: Vec<ToolEvidence>,
    pub event_head: String,
    pub certificate_hash: String,
}
