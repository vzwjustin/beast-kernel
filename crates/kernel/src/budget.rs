use serde::{Deserialize, Serialize};

/// Hard limits enforced by the runtime, not by a prompt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Budget {
    pub max_input_tokens: u64,
    pub max_output_tokens: u64,
    pub max_requests: u32,
    pub max_cost_micros: u64,
    pub max_tool_calls: u32,
    /// Zero means the scheduler must not delegate.
    pub max_delegations: u32,
    pub max_wall_ms: u64,
    pub max_loop_turns: u32,
    /// The most estimated cost every session in this workspace's database may
    /// add up to over 24 hours. Zero sets no limit.
    #[serde(default = "default_daily_cost")]
    pub max_cost_micros_per_day: u64,
}

fn default_daily_cost() -> u64 {
    25_000_000
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_input_tokens: 200_000,
            max_output_tokens: 50_000,
            max_requests: 40,
            max_cost_micros: 5_000_000,
            max_tool_calls: 40,
            max_delegations: 0,
            max_wall_ms: 600_000,
            max_loop_turns: 12,
            max_cost_micros_per_day: default_daily_cost(),
        }
    }
}

/// Limits a contract file may set in its `[budget]` table.
///
/// A contract can only tighten the run's budget: [`ContractBudget::tightened`]
/// takes the smaller of the run's limit and the contract's, field by field.
/// There is no field for delegations, so a contract cannot grant them, and none
/// for the per-day cost limit. A field that is left out leaves the run's limit
/// alone. A field that is zero is refused by [`ContractBudget::validate`]: in a
/// run's budget zero allows nothing, and an author who writes it may mean
/// "no limit", so neither reading is guessed. An unknown field is an error, so
/// a misspelled limit is not a silent no-op.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_loop_turns: Option<u32>,
}

/// One limit a contract lowered: the run's value and the value it now has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tightened {
    pub field: String,
    pub from: u64,
    pub to: u64,
}

impl ContractBudget {
    /// Each set field with its value, in a fixed order.
    fn fields(&self) -> [(&'static str, Option<u64>); 7] {
        [
            ("max_input_tokens", self.max_input_tokens),
            ("max_output_tokens", self.max_output_tokens),
            ("max_requests", self.max_requests.map(u64::from)),
            ("max_cost_micros", self.max_cost_micros),
            ("max_tool_calls", self.max_tool_calls.map(u64::from)),
            ("max_wall_ms", self.max_wall_ms),
            ("max_loop_turns", self.max_loop_turns.map(u64::from)),
        ]
    }

    /// Whether the table sets no limit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields().iter().all(|(_, value)| value.is_none())
    }

    /// Refuse a field set to zero.
    pub fn validate(&self) -> Result<(), String> {
        match self.fields().iter().find(|(_, value)| *value == Some(0)) {
            Some((name, _)) => Err(format!(
                "[budget] {name} is 0: a contract limit must be at least 1. Zero is not read as \"no limit\" or as \"nothing allowed\"; leave the field out to keep the run's limit"
            )),
            None => Ok(()),
        }
    }

    /// The field-wise minimum of two tables: a field is set when either sets it.
    #[must_use]
    pub fn min(&self, other: &ContractBudget) -> ContractBudget {
        fn lower<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
        ContractBudget {
            max_input_tokens: lower(self.max_input_tokens, other.max_input_tokens),
            max_output_tokens: lower(self.max_output_tokens, other.max_output_tokens),
            max_requests: lower(self.max_requests, other.max_requests),
            max_cost_micros: lower(self.max_cost_micros, other.max_cost_micros),
            max_tool_calls: lower(self.max_tool_calls, other.max_tool_calls),
            max_wall_ms: lower(self.max_wall_ms, other.max_wall_ms),
            max_loop_turns: lower(self.max_loop_turns, other.max_loop_turns),
        }
    }

    /// `budget` with each limit this table sets replaced by the smaller of the
    /// two, and the limits that changed. A value above the run's limit changes
    /// nothing, and the fields this table cannot name are kept.
    #[must_use]
    pub fn tightened(&self, budget: &Budget) -> (Budget, Vec<Tightened>) {
        let mut result = budget.clone();
        let mut changed = Vec::new();
        let mut apply = |name: &str, from: u64, limit: Option<u64>| -> Option<u64> {
            let to = limit.filter(|limit| *limit < from)?;
            changed.push(Tightened { field: name.to_string(), from, to });
            Some(to)
        };
        let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
        if let Some(to) = apply("max_input_tokens", budget.max_input_tokens, self.max_input_tokens)
        {
            result.max_input_tokens = to;
        }
        if let Some(to) =
            apply("max_output_tokens", budget.max_output_tokens, self.max_output_tokens)
        {
            result.max_output_tokens = to;
        }
        if let Some(to) =
            apply("max_requests", u64::from(budget.max_requests), self.max_requests.map(u64::from))
        {
            result.max_requests = narrow(to);
        }
        if let Some(to) = apply("max_cost_micros", budget.max_cost_micros, self.max_cost_micros) {
            result.max_cost_micros = to;
        }
        if let Some(to) = apply(
            "max_tool_calls",
            u64::from(budget.max_tool_calls),
            self.max_tool_calls.map(u64::from),
        ) {
            result.max_tool_calls = narrow(to);
        }
        if let Some(to) = apply("max_wall_ms", budget.max_wall_ms, self.max_wall_ms) {
            result.max_wall_ms = to;
        }
        if let Some(to) = apply(
            "max_loop_turns",
            u64::from(budget.max_loop_turns),
            self.max_loop_turns.map(u64::from),
        ) {
            result.max_loop_turns = narrow(to);
        }
        (result, changed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens_estimate: u64,
    pub output_tokens_estimate: u64,
    pub actual_input_tokens: Option<u64>,
    pub actual_output_tokens: Option<u64>,
    pub cached_tokens: u64,
    pub requests: u32,
    pub tool_calls: u32,
    pub delegations: u32,
    pub estimated_cost_micros: u64,
    pub actual_cost_micros: Option<u64>,
    pub started_ms: u128,
    pub filter_bytes_in: u64,
    pub filter_bytes_out: u64,
}

impl Usage {
    /// Whether another model request may be sent. It is called before each
    /// request, so a count already at the limit stops the run.
    pub fn check(&self, budget: &Budget, now: u128) -> Result<(), String> {
        if self.requests >= budget.max_requests {
            return Err(format!("request limit {} reached", budget.max_requests));
        }
        if self.tool_calls > budget.max_tool_calls {
            return Err(format!("tool call limit {} exceeded", budget.max_tool_calls));
        }
        if self.delegations > budget.max_delegations {
            return Err(format!("delegation limit {} exceeded", budget.max_delegations));
        }
        if self.input_tokens_estimate > budget.max_input_tokens {
            return Err("input token estimate exceeded budget".into());
        }
        if self.output_tokens_estimate > budget.max_output_tokens {
            return Err("output token estimate exceeded budget".into());
        }
        if self.estimated_cost_micros > budget.max_cost_micros {
            return Err("estimated cost exceeded budget".into());
        }
        if now.saturating_sub(self.started_ms) > u128::from(budget.max_wall_ms) {
            return Err("wall clock budget exceeded".into());
        }
        Ok(())
    }

    /// What was spent since `base`, the usage when an allowance began: the
    /// counters are differences and the clock is this usage's own. Delegations
    /// are not spending, so they stay whole.
    #[must_use]
    pub fn since(&self, base: &Usage) -> Usage {
        Usage {
            input_tokens_estimate: self
                .input_tokens_estimate
                .saturating_sub(base.input_tokens_estimate),
            output_tokens_estimate: self
                .output_tokens_estimate
                .saturating_sub(base.output_tokens_estimate),
            requests: self.requests.saturating_sub(base.requests),
            tool_calls: self.tool_calls.saturating_sub(base.tool_calls),
            estimated_cost_micros: self
                .estimated_cost_micros
                .saturating_sub(base.estimated_cost_micros),
            ..self.clone()
        }
    }
}

#[must_use]
pub fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{Budget, ContractBudget, Tightened, Usage};

    #[test]
    fn a_contract_budget_takes_the_smaller_limit_per_field_and_never_raises_one() {
        let run = Budget {
            max_tool_calls: 10,
            max_requests: 5,
            max_wall_ms: 1_000,
            max_delegations: 3,
            max_cost_micros_per_day: 77,
            ..Budget::default()
        };
        let contract = ContractBudget {
            // Lower than the run: applied.
            max_tool_calls: Some(2),
            // Higher than the run: no effect.
            max_requests: Some(500),
            // Equal to the run: no effect, and not reported.
            max_wall_ms: Some(1_000),
            // Left out: untouched.
            max_cost_micros: None,
            ..ContractBudget::default()
        };
        let (effective, changed) = contract.tightened(&run);
        assert_eq!(effective.max_tool_calls, 2);
        assert_eq!(effective.max_requests, 5);
        assert_eq!(effective.max_wall_ms, 1_000);
        assert_eq!(effective.max_cost_micros, run.max_cost_micros);
        assert_eq!(effective.max_input_tokens, run.max_input_tokens);
        // Fields a contract has no name for are the run's.
        assert_eq!((effective.max_delegations, effective.max_cost_micros_per_day), (3, 77));
        assert_eq!(changed, vec![Tightened { field: "max_tool_calls".into(), from: 10, to: 2 }]);

        // No limit in any field of the result is above the run's.
        let all = ContractBudget {
            max_input_tokens: Some(u64::MAX),
            max_output_tokens: Some(u64::MAX),
            max_requests: Some(u32::MAX),
            max_cost_micros: Some(u64::MAX),
            max_tool_calls: Some(u32::MAX),
            max_wall_ms: Some(u64::MAX),
            max_loop_turns: Some(u32::MAX),
        };
        let (same, none) = all.tightened(&run);
        assert!(none.is_empty());
        assert_eq!(serde_json::to_value(&same).unwrap(), serde_json::to_value(&run).unwrap());
        assert!(ContractBudget::default().is_empty() && !all.is_empty());
    }

    #[test]
    fn two_contract_budgets_combine_to_the_smaller_of_each_field() {
        let a = ContractBudget {
            max_tool_calls: Some(5),
            max_requests: Some(9),
            ..ContractBudget::default()
        };
        let b = ContractBudget {
            max_tool_calls: Some(7),
            max_loop_turns: Some(3),
            ..ContractBudget::default()
        };
        let both = a.min(&b);
        assert_eq!(
            (both.max_tool_calls, both.max_requests, both.max_loop_turns, both.max_wall_ms),
            (Some(5), Some(9), Some(3), None)
        );
        assert_eq!(both, b.min(&a));
    }

    #[test]
    fn a_zero_limit_is_refused_and_an_unknown_field_is_an_error() {
        let zero = ContractBudget { max_wall_ms: Some(0), ..ContractBudget::default() };
        let error = zero.validate().unwrap_err();
        assert!(error.contains("max_wall_ms is 0"), "{error}");
        assert!(ContractBudget { max_wall_ms: Some(1), ..ContractBudget::default() }
            .validate()
            .is_ok());
        assert!(ContractBudget::default().validate().is_ok());
        // Neither delegations nor the per-day limit can be named.
        for field in ["max_delegations", "max_cost_micros_per_day", "max_tool_call"] {
            let text = format!("{{\"{field}\": 1}}");
            let error = serde_json::from_str::<ContractBudget>(&text).unwrap_err().to_string();
            assert!(error.contains("unknown field"), "{field}: {error}");
        }
    }

    #[test]
    fn spending_since_a_base_is_checked_against_a_fresh_budget() {
        let budget = Budget::default();
        let spent = Usage {
            input_tokens_estimate: budget.max_input_tokens + 10,
            requests: 7,
            tool_calls: 40,
            delegations: 1,
            started_ms: 5,
            ..Usage::default()
        };
        assert!(spent.check(&budget, 5).is_err());
        let later = Usage {
            input_tokens_estimate: spent.input_tokens_estimate + 100,
            requests: 8,
            ..spent.clone()
        };
        let fresh = later.since(&spent);
        assert_eq!((fresh.input_tokens_estimate, fresh.requests, fresh.tool_calls), (100, 1, 0));
        assert_eq!((fresh.delegations, fresh.started_ms), (1, 5));
        assert!(Usage { delegations: 0, ..fresh }.check(&budget, 5).is_ok());
    }

    #[test]
    fn a_request_limit_of_n_allows_n_requests_and_no_more() {
        // The check runs before each request is sent.
        let budget = Budget { max_requests: 2, ..Budget::default() };
        let used = |requests| Usage { requests, started_ms: 0, ..Usage::default() };
        assert!(used(1).check(&budget, 1).is_ok());
        assert!(used(2).check(&budget, 1).unwrap_err().contains("request limit 2"));
    }

    #[test]
    fn tool_call_overage_is_exhausted() {
        let budget = Budget { max_tool_calls: 2, ..Budget::default() };
        let usage = Usage { tool_calls: 3, started_ms: 0, ..Usage::default() };
        assert!(usage.check(&budget, 0).is_err());
    }
}
