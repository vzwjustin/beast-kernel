use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub id: u64,
    pub session_id: String,
    pub ts: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Hash chain over the previous hash and canonical JSON.
/// `serde_json::Value` object keys are sorted, so the hash is stable.
#[must_use]
pub fn chain_hash(prev: &str, payload: &serde_json::Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(b"\n");
    let bytes = serde_json::to_vec(payload).unwrap_or_default();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The time `hours` hours ago, in the format `now_rfc3339` writes. Two such
/// strings order the same way as the times they name.
#[must_use]
pub fn rfc3339_hours_ago(hours: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::hours(hours))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::chain_hash;

    #[test]
    fn chain_hash_changes_when_payload_changes() {
        let left = chain_hash("genesis", &serde_json::json!({"a": 1}));
        let right = chain_hash("genesis", &serde_json::json!({"a": 2}));
        assert_ne!(left, right);
        assert_eq!(left, chain_hash("genesis", &serde_json::json!({"a": 1})));
    }
}
