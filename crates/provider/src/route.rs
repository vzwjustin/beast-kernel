use std::collections::HashMap;

use beast_kernel::ExecutionProfile;
use serde::{Deserialize, Serialize};

use crate::AdapterKind;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ModelCard {
    pub id: String,
    pub provider: String,
    pub context_window: u32,
    pub input_cost_per_mtok_micros: u64,
    pub output_cost_per_mtok_micros: u64,
    pub supports_tools: bool,
    pub supports_streaming: bool,
    pub local: bool,
    pub tier: String,
    /// False when the window and price are a registry seed, not a live probe.
    pub verified_limits: bool,
    /// The most tokens the model may write in one reply, when the card states
    /// it. `None` and 0 state nothing, so the configured cap is used as is.
    /// The built-in cards state none: only an overlay in `.beast/models.toml`
    /// sets one.
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
    /// The wire protocol this model is spoken to in: `openai_chat`,
    /// `anthropic_messages` or `gemini_generate_content`. Unset, the provider
    /// name decides (`anthropic`, `gemini`, anything else is OpenAI chat).
    #[serde(default)]
    pub adapter: Option<AdapterKind>,
    /// Whether the model takes image input. Unset states nothing, and a request
    /// with an image is refused: an undeclared capability is not assumed. The
    /// built-in cards declare none.
    #[serde(default)]
    pub supports_vision: Option<bool>,
    /// Whether the provider's own structured-output mechanism works on this
    /// model (OpenAI `response_format`, Anthropic a forced tool, Gemini
    /// `responseJsonSchema`). Unset states nothing: the schema is then asked
    /// for in the system text. The built-in cards declare none.
    #[serde(default)]
    pub supports_structured_output: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub struct ModelStat {
    pub attempts: u32,
    pub successes: u32,
    pub avg_latency_ms: u64,
}

/// Capabilities a request needs beyond tools. A card that does not declare one
/// is excluded, with the reason: an undeclared capability is not assumed.
#[derive(Clone, Debug, Default)]
pub struct RequiredCapabilities {
    /// The request carries an image.
    pub vision: bool,
    /// The request needs the provider's native structured output, not the
    /// system-text fallback.
    pub native_structured_output: bool,
    /// The reply must be streamed.
    pub streaming: bool,
}

#[derive(Clone, Debug)]
pub struct RouteRequest {
    pub profile: ExecutionProfile,
    pub needs_tools: bool,
    pub estimated_tokens: u32,
    pub stats: HashMap<String, ModelStat>,
    pub allow_parallel_premium: bool,
    pub required: RequiredCapabilities,
}

/// A card the router did not consider, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Exclusion {
    pub model_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RouteDecision {
    pub model_id: String,
    pub provider: String,
    pub fallbacks: Vec<String>,
    pub parallel_premium: bool,
    pub reasons: Vec<String>,
    /// Cards left out because they do not meet the request's requirements.
    pub excluded: Vec<Exclusion>,
}

/// Why `card` cannot take `request`, or `None` when it can.
fn exclusion_reason(card: &ModelCard, request: &RouteRequest) -> Option<String> {
    if card.context_window < request.estimated_tokens {
        return Some(format!(
            "context window {} is below the estimated {} tokens",
            card.context_window, request.estimated_tokens
        ));
    }
    if request.needs_tools && !card.supports_tools {
        return Some("the card says the model cannot call tools".into());
    }
    if request.required.streaming && !card.supports_streaming {
        return Some("the card says the model cannot stream".into());
    }
    if request.required.vision && card.supports_vision != Some(true) {
        return Some(match card.supports_vision {
            Some(false) => "the card says the model takes no image input".into(),
            _ => "the card does not declare vision input (undeclared is not assumed)".into(),
        });
    }
    if request.required.native_structured_output && card.supports_structured_output != Some(true) {
        return Some(match card.supports_structured_output {
            Some(false) => {
                "the card says native structured output does not work on this model".into()
            }
            _ => "the card does not declare native structured output (undeclared is not assumed)"
                .into(),
        });
    }
    None
}

#[derive(Clone, Debug)]
pub struct ProviderPreset {
    pub name: &'static str,
    pub protocol: &'static str,
    pub default_base_url: &'static str,
    pub implemented: bool,
}

#[must_use]
pub fn provider_presets() -> Vec<ProviderPreset> {
    vec![
        preset("openai", "openai-chat", "https://api.openai.com/v1", true),
        preset("openrouter", "openai-chat", "https://openrouter.ai/api/v1", true),
        preset("groq", "openai-chat", "https://api.groq.com/openai/v1", true),
        preset("together", "openai-chat", "https://api.together.xyz/v1", true),
        preset("fireworks", "openai-chat", "https://api.fireworks.ai/inference/v1", true),
        preset("deepseek", "openai-chat", "https://api.deepseek.com/v1", true),
        preset("mistral", "openai-chat", "https://api.mistral.ai/v1", true),
        preset("xai", "openai-chat", "https://api.x.ai/v1", true),
        preset("ollama", "openai-chat", "http://127.0.0.1:11434/v1", true),
        preset("lmstudio", "openai-chat", "http://127.0.0.1:1234/v1", true),
        preset("vllm", "openai-chat", "http://127.0.0.1:8000/v1", true),
        preset("custom", "openai-chat", "", true),
        preset("anthropic", "anthropic-messages", "https://api.anthropic.com", true),
        preset("azure", "openai-chat", "", true),
        preset(
            "gemini",
            "gemini-generate-content",
            "https://generativelanguage.googleapis.com",
            true,
        ),
        preset("bedrock", "unavailable", "", false),
        preset("huggingface", "unavailable", "https://api-inference.huggingface.co", false),
    ]
}

fn preset(
    name: &'static str,
    protocol: &'static str,
    url: &'static str,
    implemented: bool,
) -> ProviderPreset {
    ProviderPreset { name, protocol, default_base_url: url, implemented }
}

#[must_use]
pub fn builtin_registry() -> Vec<ModelCard> {
    vec![
        card(CardSeed {
            id: "mock-fast",
            provider: "mock",
            window: 8_192,
            input: 0,
            output: 0,
            tier: "fast",
            local: true,
            verified: true,
        }),
        card(CardSeed {
            id: "mock-standard",
            provider: "mock",
            window: 32_000,
            input: 100_000,
            output: 200_000,
            tier: "standard",
            local: true,
            verified: true,
        }),
        card(CardSeed {
            id: "mock-premium",
            provider: "mock",
            window: 128_000,
            input: 5_000_000,
            output: 15_000_000,
            tier: "premium",
            local: true,
            verified: true,
        }),
        card(CardSeed {
            id: "openai-small",
            provider: "openai",
            window: 128_000,
            input: 150_000,
            output: 600_000,
            tier: "standard",
            local: false,
            verified: false,
        }),
        card(CardSeed {
            id: "openai-premium",
            provider: "openai",
            window: 128_000,
            input: 5_000_000,
            output: 15_000_000,
            tier: "premium",
            local: false,
            verified: false,
        }),
        card(CardSeed {
            id: "anthropic-messages",
            provider: "anthropic",
            window: 200_000,
            input: 3_000_000,
            output: 15_000_000,
            tier: "premium",
            local: false,
            verified: false,
        }),
        card(CardSeed {
            id: "ollama-local",
            provider: "ollama",
            window: 8_192,
            input: 0,
            output: 0,
            tier: "fast",
            local: true,
            verified: false,
        }),
    ]
}

struct CardSeed<'a> {
    id: &'a str,
    provider: &'a str,
    window: u32,
    input: u64,
    output: u64,
    tier: &'a str,
    local: bool,
    verified: bool,
}

fn card(seed: CardSeed<'_>) -> ModelCard {
    ModelCard {
        id: seed.id.into(),
        provider: seed.provider.into(),
        context_window: seed.window,
        input_cost_per_mtok_micros: seed.input,
        output_cost_per_mtok_micros: seed.output,
        supports_tools: true,
        supports_streaming: true,
        local: seed.local,
        tier: seed.tier.into(),
        verified_limits: seed.verified,
        max_output_tokens: None,
        // No source states these for the placeholder cards, so none is declared.
        adapter: None,
        supports_vision: None,
        supports_structured_output: None,
    }
}

/// Return a clone of `card` and ignore a context-window snapshot.
///
/// `window` is never written onto the card. `verified_limits` stays the value
/// already on `card` when `live` is false and when `live` is true. This
/// function cannot mark a card verified.
#[must_use]
pub fn card_ignoring_unverified_snapshot(card: &ModelCard, window: u32, live: bool) -> ModelCard {
    let _ = (window, live);
    card.clone()
}

#[derive(Deserialize)]
struct RegistryFile {
    #[serde(default)]
    models: Vec<ModelCard>,
}

pub fn load_registry(overlay: Option<&str>) -> Result<Vec<ModelCard>, String> {
    let mut cards = builtin_registry();
    let Some(text) = overlay else {
        return Ok(cards);
    };
    let file: RegistryFile = toml::from_str(text).map_err(|error| error.to_string())?;
    for card in file.models {
        if let Some(existing) = cards.iter_mut().find(|item| item.id == card.id) {
            *existing = card;
        } else {
            cards.push(card);
        }
    }
    Ok(cards)
}

#[must_use]
pub fn estimate_cost_micros(card: &ModelCard, input_tokens: u64, output_tokens: u64) -> u64 {
    input_tokens.saturating_mul(card.input_cost_per_mtok_micros) / 1_000_000
        + output_tokens.saturating_mul(card.output_cost_per_mtok_micros) / 1_000_000
}

pub fn route_under_ceiling(
    registry: &[ModelCard],
    request: &RouteRequest,
    max_input_micros_per_mtok: u64,
) -> Result<RouteDecision, String> {
    let under_ceiling: Vec<ModelCard> = registry
        .iter()
        .filter(|card| card.input_cost_per_mtok_micros <= max_input_micros_per_mtok)
        .cloned()
        .collect();
    if under_ceiling.is_empty() {
        return Err(format!(
            "no model remains under the input cost ceiling of {max_input_micros_per_mtok} micros per million tokens"
        ));
    }
    route(&under_ceiling, request)
}

pub fn route_nonzero_window(
    registry: &[ModelCard],
    request: &RouteRequest,
) -> Result<RouteDecision, String> {
    let nonzero: Vec<ModelCard> =
        registry.iter().filter(|card| card.context_window != 0).cloned().collect();
    if nonzero.is_empty() {
        return Err("no model remains with a nonzero context window".into());
    }
    route(&nonzero, request)
}

/// Return a clone of the registry card whose id is `id`.
///
/// An empty id, or an id that is not in `registry`, is an error. The clone
/// keeps the card's `context_window` and `verified_limits`.
pub fn route_named(registry: &[ModelCard], id: &str) -> Result<ModelCard, String> {
    if id.is_empty() {
        return Err("unknown model id".into());
    }
    registry
        .iter()
        .find(|card| card.id == id)
        .cloned()
        .ok_or_else(|| format!("unknown model id {id}"))
}

/// Return a clone of `card` when `provider` is non-blank.
///
/// An empty provider, or a provider that is only whitespace, is an error. The
/// error names `provider` and does not substitute a provider name. The clone
/// keeps the card's `context_window` and `verified_limits`.
pub fn require_provider(card: &ModelCard) -> Result<ModelCard, String> {
    if card.provider.trim().is_empty() {
        return Err("provider is empty".into());
    }
    Ok(card.clone())
}

/// Return a clone of `card` when `context_window` is nonzero.
///
/// A context window of 0 is an error. The error names `window`. The clone
/// keeps the card's `context_window` and `verified_limits`.
pub fn require_window(card: &ModelCard) -> Result<ModelCard, String> {
    if card.context_window == 0 {
        return Err("window is zero".into());
    }
    Ok(card.clone())
}

pub fn route(registry: &[ModelCard], request: &RouteRequest) -> Result<RouteDecision, String> {
    let mut eligible: Vec<&ModelCard> = Vec::new();
    let mut excluded: Vec<Exclusion> = Vec::new();
    for card in registry {
        match exclusion_reason(card, request) {
            Some(reason) => excluded.push(Exclusion { model_id: card.id.clone(), reason }),
            None => eligible.push(card),
        }
    }
    if eligible.is_empty() {
        let why: Vec<String> =
            excluded.iter().map(|item| format!("{}: {}", item.model_id, item.reason)).collect();
        return Err(if why.is_empty() {
            "no model satisfies the context and tool requirements: the registry is empty".into()
        } else {
            format!(
                "no model satisfies the context, tool and capability requirements ({})",
                why.join("; ")
            )
        });
    }
    eligible.sort_by_key(|card| card.input_cost_per_mtok_micros);
    let chosen = match request.profile {
        ExecutionProfile::Lightweight => pick_lightweight(&eligible, &request.stats),
        ExecutionProfile::Standard | ExecutionProfile::Deep => pick_standard(&eligible),
        ExecutionProfile::Critical => pick_critical(&eligible, &request.stats),
    };
    let fallbacks =
        eligible.iter().filter(|card| card.id != chosen.id).map(|card| card.id.clone()).collect();
    Ok(RouteDecision {
        model_id: chosen.id.clone(),
        provider: chosen.provider.clone(),
        fallbacks,
        parallel_premium: false,
        reasons: vec![format!(
            "profile {:?} selected {} ({}) at {} micros per million input tokens; limits verified={}; parallel premium requested={} and not used",
            request.profile,
            chosen.id,
            chosen.tier,
            chosen.input_cost_per_mtok_micros,
            chosen.verified_limits,
            request.allow_parallel_premium
        )],
        excluded,
    })
}

/// Where a card sits from cheapest to strongest: its tier, then its prices.
/// A tier this registry does not know ranks as `standard`.
fn strength(card: &ModelCard) -> (u8, u64, u64) {
    let tier = match card.tier.as_str() {
        "fast" => 0,
        "premium" => 2,
        _ => 1,
    };
    (tier, card.input_cost_per_mtok_micros, card.output_cost_per_mtok_micros)
}

/// The next card up from `current_id`: the weakest one that is stronger than
/// it, among those that can call tools and have a context window. Stronger is
/// a higher tier, or the same tier at a higher price. `None` when `current_id`
/// is not in the registry or nothing is above it.
///
/// This is the choice of a model after a run's work was rejected. It never
/// goes down and never picks a card the caller did not pass in, so the caller
/// decides which provider's cards are candidates.
#[must_use]
pub fn next_stronger(registry: &[ModelCard], current_id: &str) -> Option<ModelCard> {
    let current = strength(registry.iter().find(|card| card.id == current_id)?);
    registry
        .iter()
        .filter(|card| card.supports_tools && card.context_window != 0)
        .filter(|card| strength(card) > current)
        .min_by_key(|card| strength(card))
        .cloned()
}

fn pick_lightweight<'a>(
    eligible: &[&'a ModelCard],
    stats: &HashMap<String, ModelStat>,
) -> &'a ModelCard {
    let cheapest = eligible[0];
    if let Some(stat) = stats.get(&cheapest.id) {
        if stat.attempts >= 3 && stat.successes == 0 {
            return eligible.get(1).copied().unwrap_or(cheapest);
        }
    }
    cheapest
}

fn pick_standard<'a>(eligible: &[&'a ModelCard]) -> &'a ModelCard {
    let non_premium: Vec<&&ModelCard> =
        eligible.iter().filter(|card| card.tier != "premium").collect();
    let pool: Vec<&&ModelCard> =
        if non_premium.is_empty() { eligible.iter().collect() } else { non_premium };
    pool.iter()
        .copied()
        .find(|card| card.tier == "standard")
        .or_else(|| pool.first().copied())
        .copied()
        .unwrap_or(eligible[0])
}

fn pick_critical<'a>(
    eligible: &[&'a ModelCard],
    stats: &HashMap<String, ModelStat>,
) -> &'a ModelCard {
    eligible
        .iter()
        .copied()
        .max_by(|left, right| score(left, stats).total_cmp(&score(right, stats)))
        .unwrap_or(eligible[0])
}

fn score(card: &ModelCard, stats: &HashMap<String, ModelStat>) -> f64 {
    let stat = stats.get(&card.id);
    let success = match stat {
        Some(stat) if stat.attempts > 0 => f64::from(stat.successes) / f64::from(stat.attempts),
        _ => 0.5,
    };
    // A $5 per million card costs 50 points against the 1000 a perfect record
    // earns. The divisor stays tied to the card unit (micros per million).
    let cost =
        f64::from(u32::try_from(card.input_cost_per_mtok_micros / 100_000).unwrap_or(u32::MAX));
    success * 1000.0 - cost
}

#[cfg(test)]
mod tests {
    use super::{
        builtin_registry, card_ignoring_unverified_snapshot, estimate_cost_micros, load_registry,
        next_stronger, require_provider, require_window, route, route_named, route_nonzero_window,
        route_under_ceiling, ModelCard, ModelStat, RequiredCapabilities, RouteRequest,
    };
    use beast_kernel::ExecutionProfile;
    use std::collections::HashMap;

    fn request(profile: ExecutionProfile, stats: HashMap<String, ModelStat>) -> RouteRequest {
        RouteRequest {
            profile,
            needs_tools: true,
            estimated_tokens: 100,
            stats,
            allow_parallel_premium: true,
            required: RequiredCapabilities::default(),
        }
    }

    #[test]
    fn next_stronger_goes_up_one_step_and_never_down() {
        let registry: Vec<ModelCard> =
            builtin_registry().into_iter().filter(|card| card.provider == "mock").collect();
        assert_eq!(next_stronger(&registry, "mock-fast").unwrap().id, "mock-standard");
        assert_eq!(next_stronger(&registry, "mock-standard").unwrap().id, "mock-premium");
        // Nothing is above the strongest, and an unknown id has no place.
        assert!(next_stronger(&registry, "mock-premium").is_none());
        assert!(next_stronger(&registry, "no-such-model").is_none());
    }

    #[test]
    fn next_stronger_skips_cards_that_cannot_call_tools_and_breaks_ties_by_price() {
        let mut registry: Vec<ModelCard> =
            builtin_registry().into_iter().filter(|card| card.provider == "mock").collect();
        for card in &mut registry {
            if card.id == "mock-standard" {
                card.supports_tools = false;
            }
        }
        // The standard card cannot be used, so fast goes straight to premium.
        assert_eq!(next_stronger(&registry, "mock-fast").unwrap().id, "mock-premium");
        // Two cards of one tier: the cheaper one above the current is chosen.
        let mut same = registry.iter().find(|card| card.id == "mock-premium").unwrap().clone();
        same.id = "mock-premium-plus".into();
        same.input_cost_per_mtok_micros += 1;
        registry.push(same);
        assert_eq!(next_stronger(&registry, "mock-fast").unwrap().id, "mock-premium");
        assert_eq!(next_stronger(&registry, "mock-premium").unwrap().id, "mock-premium-plus");
    }

    #[test]
    fn lightweight_stays_on_the_cheap_model() {
        let decision =
            route(&builtin_registry(), &request(ExecutionProfile::Lightweight, HashMap::new()))
                .unwrap();
        assert_eq!(decision.model_id, "mock-fast");
        assert!(!decision.parallel_premium);
    }

    #[test]
    fn lightweight_escalates_after_repeated_failure() {
        let mut stats = HashMap::new();
        stats.insert(
            "mock-fast".into(),
            ModelStat { attempts: 3, successes: 0, avg_latency_ms: 10 },
        );
        let decision =
            route(&builtin_registry(), &request(ExecutionProfile::Lightweight, stats)).unwrap();
        assert_eq!(decision.model_id, "ollama-local");
    }

    #[test]
    fn standard_does_not_pick_premium_when_a_standard_model_fits() {
        let decision =
            route(&builtin_registry(), &request(ExecutionProfile::Standard, HashMap::new()))
                .unwrap();
        assert_eq!(decision.model_id, "mock-standard");
        assert!(!decision.parallel_premium);
    }

    #[test]
    fn critical_uses_one_model_with_the_better_record() {
        let mut stats = HashMap::new();
        stats.insert(
            "mock-premium".into(),
            ModelStat { attempts: 10, successes: 10, avg_latency_ms: 20 },
        );
        stats.insert(
            "mock-fast".into(),
            ModelStat { attempts: 10, successes: 1, avg_latency_ms: 5 },
        );
        let decision =
            route(&builtin_registry(), &request(ExecutionProfile::Critical, stats)).unwrap();
        assert_eq!(decision.model_id, "mock-premium");
        assert!(!decision.parallel_premium);
        assert!(!decision.fallbacks.is_empty());
    }

    #[test]
    fn overlay_replaces_a_registry_card() {
        let cards = load_registry(Some(
            r#"
[[models]]
id = "mock-fast"
provider = "mock"
context_window = 100
input_cost_per_mtok_micros = 0
output_cost_per_mtok_micros = 0
supports_tools = true
supports_streaming = true
local = true
tier = "fast"
verified_limits = true
"#,
        ))
        .unwrap();
        let fast = cards.iter().find(|card| card.id == "mock-fast").unwrap();
        assert_eq!(fast.context_window, 100);
    }

    #[test]
    fn zero_ceiling_selects_a_free_builtin_card_without_premium_fanout() {
        let registry = builtin_registry();
        let mut saw_remote = false;
        for card in &registry {
            if card.provider == "mock" {
                continue;
            }
            assert!(!card.verified_limits, "{}", card.id);
            saw_remote = true;
        }
        assert!(saw_remote);
        let priced_at_zero = registry.iter().any(|card| card.input_cost_per_mtok_micros == 0);
        let outcome = route_under_ceiling(
            &registry,
            &request(ExecutionProfile::Lightweight, HashMap::new()),
            0,
        );
        if priced_at_zero {
            let decision = outcome.expect("a zero-cost card is at the ceiling");
            assert!(!decision.parallel_premium);
            let chosen = registry.iter().find(|card| card.id == decision.model_id).unwrap();
            assert_eq!(chosen.input_cost_per_mtok_micros, 0);
            for id in &decision.fallbacks {
                let card = registry.iter().find(|card| card.id == *id).unwrap();
                assert_eq!(card.input_cost_per_mtok_micros, 0, "{id}");
            }
        } else {
            let error = outcome.expect_err("no card is priced at zero");
            assert!(error.contains("ceiling"), "{error}");
        }
    }

    #[test]
    fn ceiling_error_names_ceiling_when_every_card_is_above_it() {
        let registry: Vec<_> = builtin_registry()
            .into_iter()
            .filter(|card| card.input_cost_per_mtok_micros > 0)
            .collect();
        assert!(!registry.is_empty());
        let error =
            route_under_ceiling(&registry, &request(ExecutionProfile::Standard, HashMap::new()), 0)
                .unwrap_err();
        assert!(error.contains("ceiling"), "{error}");
    }

    #[test]
    fn ceiling_keeps_cards_priced_exactly_at_the_limit() {
        let decision = route_under_ceiling(
            &builtin_registry(),
            &request(ExecutionProfile::Standard, HashMap::new()),
            100_000,
        )
        .unwrap();
        assert_eq!(decision.model_id, "mock-standard");
        assert!(!decision.parallel_premium);
        assert!(!decision.fallbacks.iter().any(|id| id == "openai-small"));
    }

    #[test]
    fn unverified_snapshot_keeps_seed_window_and_unverified_limits() {
        let card = ModelCard {
            id: "seed".into(),
            provider: "openai".into(),
            context_window: 1_000,
            input_cost_per_mtok_micros: 150,
            output_cost_per_mtok_micros: 600,
            supports_tools: true,
            supports_streaming: true,
            local: false,
            tier: "standard".into(),
            verified_limits: false,
            max_output_tokens: None,
            adapter: None,
            supports_vision: None,
            supports_structured_output: None,
        };
        for live in [false, true] {
            let next = card_ignoring_unverified_snapshot(&card, 999_999, live);
            assert_eq!(next.context_window, 1_000);
            assert!(!next.verified_limits);
        }

        let mut saw_remote = false;
        for card in builtin_registry() {
            if card.provider == "mock" {
                continue;
            }
            saw_remote = true;
            assert!(!card.verified_limits, "{}", card.id);
            for live in [false, true] {
                let next = card_ignoring_unverified_snapshot(&card, 999_999, live);
                assert_eq!(next.context_window, card.context_window, "{}", card.id);
                assert!(!next.verified_limits, "{}", card.id);
            }
        }
        assert!(saw_remote);
    }

    #[test]
    fn the_readme_card_for_a_claude_model_loads_with_its_output_limit() {
        // The same card as the README example.
        let text = "[[models]]\nid = \"claude-sonnet-5-5\"\nprovider = \"anthropic\"\n\
            context_window = 1000000\nmax_output_tokens = 128000\n\
            input_cost_per_mtok_micros = 2000000\noutput_cost_per_mtok_micros = 10000000\n\
            supports_tools = true\nsupports_streaming = true\nlocal = false\n\
            tier = \"standard\"\nverified_limits = false\n";
        let registry = load_registry(Some(text)).unwrap();
        let card = registry.iter().find(|card| card.id == "claude-sonnet-5-5").unwrap();
        assert_eq!((card.context_window, card.max_output_tokens), (1_000_000, Some(128_000)));
        assert!(!card.verified_limits);
        // 1M input tokens cost $2, which is 2,000,000 micros.
        assert_eq!(estimate_cost_micros(card, 1_000_000, 0), 2_000_000);
    }

    fn card_with_window(id: &str, window: u32) -> ModelCard {
        ModelCard {
            id: id.into(),
            provider: "openai".into(),
            context_window: window,
            input_cost_per_mtok_micros: 150,
            output_cost_per_mtok_micros: 600,
            supports_tools: true,
            supports_streaming: true,
            local: false,
            tier: "standard".into(),
            verified_limits: false,
            max_output_tokens: None,
            adapter: None,
            supports_vision: None,
            supports_structured_output: None,
        }
    }

    #[test]
    fn zero_window_registry_returns_window_error() {
        let registry = vec![card_with_window("empty-window", 0)];
        let mut ask = request(ExecutionProfile::Lightweight, HashMap::new());
        ask.estimated_tokens = 0;
        let error = route_nonzero_window(&registry, &ask).unwrap_err();
        assert!(error.contains("window"), "{error}");
        assert!(!registry[0].verified_limits);
    }

    #[test]
    fn window_1000_returns_that_card_id() {
        let registry = vec![card_with_window("window-1000", 1_000)];
        let decision = route_nonzero_window(
            &registry,
            &request(ExecutionProfile::Lightweight, HashMap::new()),
        )
        .unwrap();
        assert_eq!(decision.model_id, "window-1000");
        assert!(!registry[0].verified_limits);
    }

    #[test]
    fn zero_window_card_is_dropped_before_routing() {
        let mut empty = card_with_window("empty-window", 0);
        empty.input_cost_per_mtok_micros = 0;
        let fits = card_with_window("window-1000", 1_000);
        let registry = vec![empty, fits];
        let mut ask = request(ExecutionProfile::Lightweight, HashMap::new());
        ask.estimated_tokens = 0;
        let decision = route_nonzero_window(&registry, &ask).unwrap();
        assert_eq!(decision.model_id, "window-1000");
        assert!(!decision.fallbacks.iter().any(|id| id == "empty-window"));
        assert!(!registry.iter().any(|card| card.verified_limits));
    }

    #[test]
    fn builtin_remote_cards_stay_unverified() {
        let mut saw_remote = false;
        for card in builtin_registry() {
            if card.local {
                continue;
            }
            saw_remote = true;
            assert!(!card.verified_limits, "{}", card.id);
        }
        assert!(saw_remote);
    }

    #[test]
    fn route_named_rejects_empty_and_missing_ids() {
        let registry = vec![card_with_window("local", 1_000)];
        let empty = route_named(&registry, "").unwrap_err();
        assert!(empty.contains("unknown"), "{empty}");
        let missing = route_named(&registry, "missing-model").unwrap_err();
        assert!(missing.contains("unknown"), "{missing}");
    }

    #[test]
    fn route_named_returns_local_card_with_window_1000() {
        let registry = vec![card_with_window("local", 1_000)];
        let card = route_named(&registry, "local").unwrap();
        assert_eq!(card.id, "local");
        assert_eq!(card.context_window, 1_000);
        assert!(!card.verified_limits);
        assert!(!registry[0].verified_limits);
    }

    #[test]
    fn require_provider_rejects_empty_and_whitespace() {
        for provider in ["", "   "] {
            let mut card = card_with_window("blank", 1_000);
            card.provider = provider.into();
            card.verified_limits = false;
            let error = require_provider(&card).unwrap_err();
            assert!(error.contains("provider"), "{error}");
            assert_eq!(card.provider, provider);
            assert_eq!(card.context_window, 1_000);
            assert!(!card.verified_limits);
        }
    }

    #[test]
    fn require_provider_returns_local_card_unchanged() {
        let mut card = card_with_window("named", 1_000);
        card.provider = "local".into();
        card.verified_limits = false;
        let returned = require_provider(&card).unwrap();
        assert_eq!(format!("{returned:?}"), format!("{card:?}"));
        assert_eq!(returned.provider, "local");
        assert_eq!(returned.context_window, 1_000);
        assert!(!returned.verified_limits);
        assert_eq!(card.provider, "local");
        assert_eq!(card.context_window, 1_000);
        assert!(!card.verified_limits);
    }

    #[test]
    fn require_provider_keeps_builtin_remote_cards_unverified() {
        let mut saw_remote = false;
        for seed in builtin_registry() {
            if seed.local {
                continue;
            }
            saw_remote = true;
            let card = require_provider(&seed).unwrap();
            assert_eq!(card.id, seed.id);
            assert_eq!(card.provider, seed.provider);
            assert_eq!(card.context_window, seed.context_window);
            assert!(!card.verified_limits, "{}", seed.id);
            assert!(!seed.verified_limits, "{}", seed.id);
        }
        assert!(saw_remote);
    }

    #[test]
    fn require_window_rejects_zero() {
        let card = card_with_window("empty-window", 0);
        let error = require_window(&card).unwrap_err();
        assert!(error.contains("window"), "{error}");
        assert_eq!(card.context_window, 0);
        assert!(!card.verified_limits);
    }

    #[test]
    fn require_window_returns_window_1000_unchanged() {
        let mut card = card_with_window("window-1000", 1_000);
        card.verified_limits = false;
        let returned = require_window(&card).unwrap();
        assert_eq!(format!("{returned:?}"), format!("{card:?}"));
        assert_eq!(returned.context_window, 1_000);
        assert!(!returned.verified_limits);
        assert_eq!(card.context_window, 1_000);
        assert!(!card.verified_limits);
    }

    #[test]
    fn require_window_keeps_builtin_remote_cards_unverified() {
        let mut saw_remote = false;
        for seed in builtin_registry() {
            if seed.local {
                continue;
            }
            saw_remote = true;
            let card = require_window(&seed).unwrap();
            assert_eq!(card.id, seed.id);
            assert_eq!(card.context_window, seed.context_window);
            assert!(!card.verified_limits, "{}", seed.id);
            assert!(!seed.verified_limits, "{}", seed.id);
        }
        assert!(saw_remote);
    }

    #[test]
    fn route_named_keeps_builtin_remote_cards_unverified() {
        let registry = builtin_registry();
        let mut saw_remote = false;
        for seed in &registry {
            if seed.local {
                continue;
            }
            saw_remote = true;
            let card = route_named(&registry, &seed.id).unwrap();
            assert_eq!(card.id, seed.id);
            assert_eq!(card.context_window, seed.context_window);
            assert!(!card.verified_limits, "{}", seed.id);
            assert!(!seed.verified_limits, "{}", seed.id);
        }
        assert!(saw_remote);
    }

    #[test]
    fn seed_prices_are_micros_of_a_dollar_per_million_tokens() {
        let find = |id: &str| builtin_registry().into_iter().find(|card| card.id == id).unwrap();
        // $0.15 in and $0.60 out per million tokens.
        assert_eq!(estimate_cost_micros(&find("openai-small"), 1_000_000, 1_000_000), 750_000);
        // $3 in and $15 out per million tokens.
        assert_eq!(
            estimate_cost_micros(&find("anthropic-messages"), 1_000_000, 1_000_000),
            18_000_000
        );
    }

    #[test]
    fn a_card_priced_in_real_units_does_not_lose_a_critical_choice_on_price_alone() {
        // The README's example card: $2 per million in. A perfect record must
        // beat a free card that failed nine times in ten.
        let card = |id: &str, input: u64| ModelCard {
            id: id.into(),
            provider: "mock".into(),
            context_window: 128_000,
            input_cost_per_mtok_micros: input,
            output_cost_per_mtok_micros: input,
            supports_tools: true,
            supports_streaming: true,
            local: false,
            tier: "premium".into(),
            verified_limits: false,
            max_output_tokens: None,
            adapter: None,
            supports_vision: None,
            supports_structured_output: None,
        };
        let cards = vec![card("paid-reliable", 2_000_000), card("free-flaky", 0)];
        let mut stats = HashMap::new();
        stats.insert(
            "paid-reliable".into(),
            ModelStat { attempts: 10, successes: 10, avg_latency_ms: 20 },
        );
        stats.insert(
            "free-flaky".into(),
            ModelStat { attempts: 10, successes: 1, avg_latency_ms: 5 },
        );
        let decision = route(&cards, &request(ExecutionProfile::Critical, stats)).unwrap();
        assert_eq!(decision.model_id, "paid-reliable");
    }

    #[test]
    fn a_missing_required_capability_excludes_a_card_with_a_reason_and_an_empty_field_errors() {
        let mut registry: Vec<ModelCard> =
            builtin_registry().into_iter().filter(|card| card.provider == "mock").collect();
        let mut asked = request(ExecutionProfile::Standard, HashMap::new());
        asked.required.vision = true;
        // No built-in card declares vision, so none is eligible, and the error says why for each.
        let error = route(&registry, &asked).unwrap_err();
        assert!(error.contains("mock-fast: the card does not declare vision input"), "{error}");
        assert!(error.contains("mock-premium"), "{error}");

        // Declaring it on one card makes that card the only choice, and the others are listed out.
        for card in &mut registry {
            if card.id == "mock-premium" {
                card.supports_vision = Some(true);
            }
            if card.id == "mock-fast" {
                card.supports_vision = Some(false);
            }
        }
        let decision = route(&registry, &asked).unwrap();
        assert_eq!(decision.model_id, "mock-premium");
        assert!(decision.fallbacks.is_empty());
        let reasons: HashMap<&str, &str> = decision
            .excluded
            .iter()
            .map(|item| (item.model_id.as_str(), item.reason.as_str()))
            .collect();
        assert!(reasons["mock-fast"].contains("takes no image input"));
        assert!(reasons["mock-standard"].contains("undeclared is not assumed"));

        // Native structured output and streaming are exclusions in the same way.
        let mut structured = request(ExecutionProfile::Standard, HashMap::new());
        structured.required.native_structured_output = true;
        assert!(route(&registry, &structured).is_err());
        registry[1].supports_structured_output = Some(true);
        assert_eq!(route(&registry, &structured).unwrap().model_id, "mock-standard");
        registry[1].supports_streaming = false;
        structured.required.streaming = true;
        let error = route(&registry, &structured).unwrap_err();
        assert!(error.contains("cannot stream"), "{error}");

        // With nothing required, nothing is excluded for capability.
        let plain = route(&registry, &request(ExecutionProfile::Standard, HashMap::new())).unwrap();
        assert!(plain.excluded.is_empty());
    }

    #[test]
    fn cost_uses_the_card_not_a_hardcoded_model_name() {
        let card = builtin_registry().into_iter().find(|card| card.id == "mock-standard").unwrap();
        assert_eq!(estimate_cost_micros(&card, 1_000_000, 0), 100_000);
        assert_eq!(estimate_cost_micros(&card, 2_000_000, 1_000_000), 400_000);
    }
}
