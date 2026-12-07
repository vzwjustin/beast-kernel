//! File watchpoints over the public hypothesis ledger.
//!
//! Evidence may cite a file as `path@hash`, for example `src/lib.rs@abc`.
//! A hash change rejects open and supported hypotheses that still cite the
//! old hash. Nothing is read from or written to disk.

use crate::{HypothesisError, HypothesisLedger, HypothesisStatus};

/// Rejects hypotheses that cite `path@old_hash` when that file's hash changes.
///
/// Equal hashes leave the ledger untouched and return `0`. When the hashes
/// differ, every [`HypothesisStatus::Open`] or [`HypothesisStatus::Supported`]
/// hypothesis whose evidence contains `path@old_hash` is rejected. The reason
/// is `watch: {path} changed`, which is non-empty so [`HypothesisLedger::reject`]
/// accepts it. Rejected hypotheses stay stored and drop out of
/// [`HypothesisLedger::for_prompt`]. A hypothesis that cites a different path
/// is left as it was.
///
/// # Errors
///
/// Returns the ledger's [`HypothesisError`] when a rejection is refused.
pub fn apply_watch(
    ledger: &mut HypothesisLedger,
    path: &str,
    old_hash: &str,
    new_hash: &str,
) -> Result<usize, HypothesisError> {
    if old_hash == new_hash {
        return Ok(0);
    }

    let citation = format!("{path}@{old_hash}");
    let reason = format!("watch: {path} changed");
    let stale_ids: Vec<String> = ledger
        .for_prompt()
        .into_iter()
        .filter(|hypothesis| {
            matches!(hypothesis.status, HypothesisStatus::Open | HypothesisStatus::Supported)
                && hypothesis.evidence.iter().any(|item| item.contains(&citation))
        })
        .map(|hypothesis| hypothesis.id.clone())
        .collect();

    let rejected = stale_ids.len();
    for id in &stale_ids {
        ledger.reject(id, &reason)?;
    }
    Ok(rejected)
}

#[cfg(test)]
mod tests {
    use super::apply_watch;
    use crate::{HypothesisLedger, HypothesisStatus};

    /// The public ledger stores evidence through `reject`. `support` puts the
    /// hypothesis back on the prompt without clearing that evidence.
    fn cited(ledger: &mut HypothesisLedger, id: &str, statement: &str, evidence: &str) {
        ledger.insert(id, statement).expect("insert");
        ledger.reject(id, evidence).expect("store evidence");
        ledger.support(id).expect("back on the prompt");
    }

    #[test]
    fn equal_hashes_change_nothing() {
        let mut ledger = HypothesisLedger::new();
        cited(&mut ledger, "stale", "the index is warm", "src/lib.rs@abc");
        ledger.insert("other", "the parser is line based").expect("insert");

        let changed = apply_watch(&mut ledger, "src/lib.rs", "abc", "abc").expect("watch");

        assert_eq!(changed, 0);
        let ids: Vec<&str> =
            ledger.for_prompt().iter().map(|hypothesis| hypothesis.id.as_str()).collect();
        assert_eq!(ids, ["stale", "other"]);
        let stale = ledger.get("stale").expect("stored");
        assert_eq!(stale.status, HypothesisStatus::Supported);
        assert_eq!(stale.evidence, ["src/lib.rs@abc"]);
        assert_eq!(ledger.get("other").expect("stored").status, HypothesisStatus::Open);
    }

    #[test]
    fn changed_hash_drops_the_stale_hypothesis_and_keeps_the_other() {
        let mut ledger = HypothesisLedger::new();
        cited(&mut ledger, "stale", "the index is warm", "src/lib.rs@abc");
        ledger.insert("other", "cites src/main.rs@111").expect("insert");

        let before: Vec<&str> =
            ledger.for_prompt().iter().map(|hypothesis| hypothesis.id.as_str()).collect();
        assert_eq!(before, ["stale", "other"]);

        let changed = apply_watch(&mut ledger, "src/lib.rs", "abc", "def").expect("watch");

        assert_eq!(changed, 1);
        let prompt = ledger.for_prompt();
        let ids: Vec<&str> = prompt.iter().map(|hypothesis| hypothesis.id.as_str()).collect();
        assert_eq!(ids, ["other"]);
        assert_eq!(prompt[0].status, HypothesisStatus::Open);
        assert_eq!(prompt[0].statement, "cites src/main.rs@111");

        let stale = ledger.get("stale").expect("rejection stays stored");
        assert_eq!(stale.status, HypothesisStatus::Rejected);
        assert_eq!(stale.evidence, ["src/lib.rs@abc", "watch: src/lib.rs changed"]);
        assert!(prompt.iter().all(|hypothesis| hypothesis.id != "stale"));

        let again = apply_watch(&mut ledger, "src/lib.rs", "abc", "def").expect("second watch");
        assert_eq!(again, 0);
        assert_eq!(
            ledger.get("stale").expect("stored").evidence,
            ["src/lib.rs@abc", "watch: src/lib.rs changed"]
        );
    }

    #[test]
    fn different_path_stays_open_and_on_the_prompt() {
        let mut ledger = HypothesisLedger::new();
        cited(&mut ledger, "stale", "old hash", "note src/lib.rs@abc in the review");
        ledger.insert("other", "neighbor file").expect("insert");
        cited(&mut ledger, "neighbor", "other file", "src/main.rs@abc");

        let changed = apply_watch(&mut ledger, "src/lib.rs", "abc", "def").expect("watch");

        assert_eq!(changed, 1);
        let prompt = ledger.for_prompt();
        let ids: Vec<&str> = prompt.iter().map(|hypothesis| hypothesis.id.as_str()).collect();
        assert_eq!(ids, ["other", "neighbor"]);
        assert_eq!(prompt[0].status, HypothesisStatus::Open);
        assert!(prompt[0].evidence.is_empty());
        assert_eq!(prompt[1].status, HypothesisStatus::Supported);
        assert_eq!(prompt[1].evidence, ["src/main.rs@abc"]);
        assert!(!ledger.for_prompt().iter().any(|hypothesis| hypothesis.id == "stale"));
    }

    #[test]
    fn already_rejected_citation_is_not_rejected_again() {
        let mut ledger = HypothesisLedger::new();
        ledger.insert("gone", "already out").expect("insert");
        ledger.reject("gone", "src/lib.rs@abc").expect("reject");

        let changed = apply_watch(&mut ledger, "src/lib.rs", "abc", "def").expect("watch");

        assert_eq!(changed, 0);
        let gone = ledger.get("gone").expect("stored");
        assert_eq!(gone.status, HypothesisStatus::Rejected);
        assert_eq!(gone.evidence, ["src/lib.rs@abc"]);
        assert!(ledger.for_prompt().is_empty());
    }
}
