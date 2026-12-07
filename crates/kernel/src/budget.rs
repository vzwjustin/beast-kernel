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
    use super::{Budget, Usage};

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
