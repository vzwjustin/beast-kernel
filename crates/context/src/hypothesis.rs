//! In-memory ledger of working hypotheses.
//!
//! Rejected hypotheses stay recorded, with the reason kept as evidence.
//! [`HypothesisLedger::for_prompt`] leaves them out.

use std::fmt;

/// Whether a hypothesis is still in play.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HypothesisStatus {
    Open,
    Supported,
    Rejected,
}

/// A claim tracked by [`HypothesisLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hypothesis {
    pub id: String,
    pub statement: String,
    pub status: HypothesisStatus,
    pub evidence: Vec<String>,
}

impl Hypothesis {
    /// An open hypothesis with no evidence yet.
    #[must_use]
    pub fn new(id: impl Into<String>, statement: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            statement: statement.into(),
            status: HypothesisStatus::Open,
            evidence: Vec::new(),
        }
    }
}

/// Why a ledger update was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HypothesisError {
    /// `insert` was called with an id that is already stored.
    DuplicateId(String),
    /// `support` or `reject` named an id that is not stored.
    UnknownId(String),
    /// `reject` was called with an empty reason.
    EmptyReason,
}

impl fmt::Display for HypothesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateId(id) => write!(f, "duplicate hypothesis id: {id}"),
            Self::UnknownId(id) => write!(f, "unknown hypothesis id: {id}"),
            Self::EmptyReason => f.write_str("reject requires a non-empty reason"),
        }
    }
}

impl std::error::Error for HypothesisError {}

/// Ordered, in-memory hypotheses. Nothing is written to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HypothesisLedger {
    hypotheses: Vec<Hypothesis>,
}

impl Default for HypothesisLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl HypothesisLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self { hypotheses: Vec::new() }
    }

    /// Stores an open hypothesis.
    ///
    /// # Errors
    ///
    /// Returns [`HypothesisError::DuplicateId`] when `id` is already present.
    /// The ledger is left unchanged.
    pub fn insert(
        &mut self,
        id: impl Into<String>,
        statement: impl Into<String>,
    ) -> Result<(), HypothesisError> {
        let id = id.into();
        if self.get(&id).is_some() {
            return Err(HypothesisError::DuplicateId(id));
        }
        self.hypotheses.push(Hypothesis::new(id, statement));
        Ok(())
    }

    /// Marks an existing hypothesis supported.
    ///
    /// # Errors
    ///
    /// Returns [`HypothesisError::UnknownId`] when `id` is not stored.
    pub fn support(&mut self, id: &str) -> Result<(), HypothesisError> {
        self.get_mut(id)?.status = HypothesisStatus::Supported;
        Ok(())
    }

    /// Marks an existing hypothesis rejected and stores `reason` as evidence.
    ///
    /// An empty `reason` is refused before any lookup, so the status and
    /// evidence of every hypothesis stay as they were.
    ///
    /// # Errors
    ///
    /// Returns [`HypothesisError::EmptyReason`] when `reason` is empty, and
    /// [`HypothesisError::UnknownId`] when `id` is not stored.
    pub fn reject(&mut self, id: &str, reason: &str) -> Result<(), HypothesisError> {
        if reason.is_empty() {
            return Err(HypothesisError::EmptyReason);
        }
        let hypothesis = self.get_mut(id)?;
        hypothesis.status = HypothesisStatus::Rejected;
        hypothesis.evidence.push(reason.to_string());
        Ok(())
    }

    /// Adds `evidence` to an existing hypothesis without changing its status.
    ///
    /// A file citation has the form `path@hash`, which is what
    /// [`crate::apply_watch`] looks for.
    ///
    /// # Errors
    ///
    /// Returns [`HypothesisError::UnknownId`] when `id` is not stored.
    pub fn cite(&mut self, id: &str, evidence: &str) -> Result<(), HypothesisError> {
        self.get_mut(id)?.evidence.push(evidence.to_string());
        Ok(())
    }

    /// Every stored hypothesis, including rejected ones, in insertion order.
    #[must_use]
    pub fn all(&self) -> &[Hypothesis] {
        &self.hypotheses
    }

    /// Open and supported hypotheses, in insertion order.
    ///
    /// Rejected hypotheses are omitted.
    #[must_use]
    pub fn for_prompt(&self) -> Vec<&Hypothesis> {
        self.hypotheses
            .iter()
            .filter(|hypothesis| {
                matches!(hypothesis.status, HypothesisStatus::Open | HypothesisStatus::Supported)
            })
            .collect()
    }

    /// Any stored hypothesis, including rejected ones.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Hypothesis> {
        self.hypotheses.iter().find(|hypothesis| hypothesis.id == id)
    }

    fn get_mut(&mut self, id: &str) -> Result<&mut Hypothesis, HypothesisError> {
        self.hypotheses
            .iter_mut()
            .find(|hypothesis| hypothesis.id == id)
            .ok_or_else(|| HypothesisError::UnknownId(id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{HypothesisError, HypothesisLedger, HypothesisStatus};

    #[test]
    fn duplicate_insert_returns_an_error_and_keeps_the_original() {
        let mut ledger = HypothesisLedger::new();
        ledger.insert("h1", "the index is stale").expect("first insert");

        let error = ledger.insert("h1", "a different statement").expect_err("duplicate id");

        assert_eq!(error, HypothesisError::DuplicateId("h1".to_string()));
        let stored = ledger.get("h1").expect("original remains");
        assert_eq!(stored.statement, "the index is stale");
        assert_eq!(stored.status, HypothesisStatus::Open);
        assert!(stored.evidence.is_empty());
    }

    #[test]
    fn rejecting_an_unknown_id_returns_an_error() {
        let mut ledger = HypothesisLedger::new();
        ledger.insert("h1", "kept").expect("insert");

        let error = ledger.reject("missing", "no such claim").expect_err("unknown id");

        assert_eq!(error, HypothesisError::UnknownId("missing".to_string()));
        assert!(ledger.get("missing").is_none());
        assert_eq!(ledger.get("h1").expect("untouched").status, HypothesisStatus::Open);
    }

    #[test]
    fn supporting_an_unknown_id_returns_an_error() {
        let mut ledger = HypothesisLedger::new();

        let error = ledger.support("missing").expect_err("unknown id");

        assert_eq!(error, HypothesisError::UnknownId("missing".to_string()));
        assert!(ledger.for_prompt().is_empty());
    }

    #[test]
    fn empty_reject_reason_leaves_status_and_evidence_unchanged() {
        let mut ledger = HypothesisLedger::new();
        ledger.insert("h1", "cache is warm").expect("insert");

        let error = ledger.reject("h1", "").expect_err("empty reason");
        assert_eq!(error, HypothesisError::EmptyReason);
        let open = ledger.get("h1").expect("stored");
        assert_eq!(open.status, HypothesisStatus::Open);
        assert!(open.evidence.is_empty());

        ledger.support("h1").expect("support");
        let error = ledger.reject("h1", "").expect_err("empty reason");
        assert_eq!(error, HypothesisError::EmptyReason);
        let supported = ledger.get("h1").expect("stored");
        assert_eq!(supported.status, HypothesisStatus::Supported);
        assert!(supported.evidence.is_empty());
        assert_eq!(ledger.for_prompt().len(), 1);

        ledger.reject("h1", "counterexample").expect("reject");
        let error = ledger.reject("h1", "").expect_err("empty reason");
        assert_eq!(error, HypothesisError::EmptyReason);
        let rejected = ledger.get("h1").expect("stored");
        assert_eq!(rejected.status, HypothesisStatus::Rejected);
        assert_eq!(rejected.evidence, vec!["counterexample".to_string()]);
    }

    #[test]
    fn for_prompt_returns_open_and_supported_and_omits_rejected() {
        let mut ledger = HypothesisLedger::new();
        ledger.insert("open", "still unresolved").expect("insert open");
        ledger.insert("kept", "backed by a run").expect("insert kept");
        ledger.insert("drop", "was a bad guess").expect("insert drop");
        ledger.support("kept").expect("support");
        ledger.reject("drop", "counterexample in the suite").expect("reject");
        ledger.reject("drop", "second confirmation").expect("second reject appends evidence");

        let prompt = ledger.for_prompt();
        let ids: Vec<&str> = prompt.iter().map(|hypothesis| hypothesis.id.as_str()).collect();
        assert_eq!(ids, vec!["open", "kept"]);
        assert_eq!(prompt[0].status, HypothesisStatus::Open);
        assert_eq!(prompt[0].statement, "still unresolved");
        assert_eq!(prompt[1].status, HypothesisStatus::Supported);
        assert_eq!(prompt[1].statement, "backed by a run");
        assert!(prompt.iter().all(|hypothesis| hypothesis.status != HypothesisStatus::Rejected));

        let rejected = ledger.get("drop").expect("rejected hypothesis stays stored");
        assert_eq!(rejected.status, HypothesisStatus::Rejected);
        assert_eq!(
            rejected.evidence,
            vec!["counterexample in the suite".to_string(), "second confirmation".to_string(),]
        );
    }
}
