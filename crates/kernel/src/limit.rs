//! Context-window snapshots read from a catalog body.
//!
//! Every row is offline. This module does not contact a provider, and nothing
//! here can mark a snapshot live.

use serde::de::Deserializer;
use serde::{Deserialize, Serialize};

/// A context-window record for one model.
///
/// `live` is always false. Callers cannot construct a live snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LimitSnapshot {
    pub model_id: String,
    pub context_window: u64,
    live: bool,
}

impl LimitSnapshot {
    fn offline(model_id: impl Into<String>, context_window: u64) -> Self {
        Self { model_id: model_id.into(), context_window, live: false }
    }

    /// Whether a provider probe produced this row. Always false.
    #[must_use]
    pub const fn live(&self) -> bool {
        self.live
    }
}

impl<'de> Deserialize<'de> for LimitSnapshot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawSnapshot {
            model_id: String,
            context_window: u64,
        }

        let raw = RawSnapshot::deserialize(deserializer)?;
        Ok(Self::offline(raw.model_id, raw.context_window))
    }
}

#[derive(Deserialize)]
struct ModelCatalog {
    models: Vec<CatalogModel>,
}

#[derive(Deserialize)]
struct CatalogModel {
    id: String,
    context_window: u64,
}

/// Parse a model catalog into offline limit rows.
///
/// The expected body is `{"models":[{"id":"...","context_window":N}]}`.
/// Malformed JSON yields an empty list. A `live` field in the body is ignored.
#[must_use]
pub fn parse_limit_snapshot(body: &str) -> Vec<LimitSnapshot> {
    let Ok(catalog) = serde_json::from_str::<ModelCatalog>(body) else {
        return Vec::new();
    };
    catalog
        .models
        .into_iter()
        .map(|model| LimitSnapshot::offline(model.id, model.context_window))
        .collect()
}

/// A limit row for a model whose window has not been probed.
///
/// The window is zero and `live` is false.
#[must_use]
pub fn unprobed_limit(model_id: &str) -> LimitSnapshot {
    LimitSnapshot::offline(model_id, 0)
}

#[cfg(test)]
mod tests {
    use super::{parse_limit_snapshot, unprobed_limit, LimitSnapshot};

    #[test]
    fn parsed_catalog_row_is_not_live() {
        let rows = parse_limit_snapshot(r#"{"models":[{"id":"demo","context_window":128000}]}"#);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model_id, "demo");
        assert_eq!(rows[0].context_window, 128_000);
        assert!(!rows[0].live());
    }

    #[test]
    fn parsed_live_flag_is_ignored() {
        let rows = parse_limit_snapshot(
            r#"{"models":[{"id":"alpha","context_window":1000},{"id":"beta","context_window":2000,"live":true}]}"#,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].model_id, "alpha");
        assert_eq!(rows[0].context_window, 1_000);
        assert!(!rows[0].live());
        assert_eq!(rows[1].model_id, "beta");
        assert_eq!(rows[1].context_window, 2_000);
        assert!(!rows[1].live());
    }

    #[test]
    fn unprobed_limit_has_zero_window_and_is_not_live() {
        let row = unprobed_limit("demo");
        assert_eq!(row.model_id, "demo");
        assert_eq!(row.context_window, 0);
        assert!(!row.live());
    }

    #[test]
    fn malformed_json_yields_no_rows() {
        assert!(parse_limit_snapshot("not json").is_empty());
        assert!(parse_limit_snapshot("").is_empty());
        assert!(parse_limit_snapshot(r#"{"live":true}"#).is_empty());
        assert!(parse_limit_snapshot(r#"{"models":[{"id":"demo","live":true}]}"#).is_empty());
    }

    #[test]
    fn deserialized_snapshot_ignores_live_flag() {
        let row: LimitSnapshot =
            serde_json::from_str(r#"{"model_id":"demo","context_window":128000,"live":true}"#)
                .expect("snapshot json");
        assert_eq!(row.model_id, "demo");
        assert_eq!(row.context_window, 128_000);
        assert!(!row.live());
    }
}
