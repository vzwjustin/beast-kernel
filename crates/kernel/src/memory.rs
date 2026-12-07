use serde::{Deserialize, Serialize};

/// Knowledge is typed. A hypothesis is not stored as a fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryClass {
    Fact,
    Hypothesis,
    Observation,
    UserInstruction,
    Decision,
    Assumption,
    Obligation,
    Contract,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationState {
    Unverified,
    Observed,
    Verified,
    Contradicted,
    Invalid,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MemoryRecord {
    pub id: String,
    pub session_id: String,
    pub class: MemoryClass,
    pub body: String,
    pub source: String,
    pub source_hash: Option<String>,
    pub scope: String,
    pub confidence: f32,
    pub verification: VerificationState,
    pub mandatory: bool,
    pub invalidated: bool,
    pub invalidation_reason: Option<String>,
    pub created_at: String,
    pub symbols: Vec<String>,
}

impl MemoryRecord {
    #[must_use]
    pub fn derived_from_source(&self) -> bool {
        matches!(
            self.class,
            MemoryClass::Fact
                | MemoryClass::Hypothesis
                | MemoryClass::Observation
                | MemoryClass::Assumption
        )
    }
}
