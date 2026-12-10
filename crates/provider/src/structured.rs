//! Structured output: a reply that must match a JSON Schema.
//!
//! A request carries a [`ResponseSchema`]. The adapter reaches for the
//! provider's own mechanism when the card declares it works, and otherwise asks
//! for the JSON in the system text (see `capability::negotiate`).
//! [`generate_structured`] then reads the JSON out of the reply, checks it
//! against the schema, and, when it does not match, makes exactly one repair
//! attempt through the same provider before it returns an error.

use beast_kernel::{BeastError, Message, Role};
use serde_json::Value;

use crate::schema::{check_schema, validate};
use crate::{GenerateRequest, GenerateResponse, ModelProvider, TokenUsage};

/// The name of the one tool Anthropic is forced to call for a structured reply.
pub const STRUCTURED_TOOL: &str = "structured_output";

/// The event an adapter records for the mode it used: `structured:native`,
/// `structured:tool_call` or `structured:text_instruction`.
pub const STRUCTURED_EVENT_PREFIX: &str = "structured:";

/// The event an adapter records for each adaptation it made.
pub const NEGOTIATION_EVENT_PREFIX: &str = "negotiation: ";

/// A JSON Schema the reply must match, with the name the provider is told.
#[derive(Clone, Debug, PartialEq)]
pub struct ResponseSchema {
    /// Letters, digits, `_` and `-`, at most 64: what OpenAI accepts as a name.
    pub name: String,
    pub schema: Value,
    /// Ask the provider for its strict mode where it has one (OpenAI's
    /// `strict`). Strict mode accepts only a subset of JSON Schema, and a
    /// schema outside it is the provider's error to report.
    pub strict: bool,
}

impl ResponseSchema {
    #[must_use]
    pub fn new(name: &str, schema: Value) -> Self {
        Self { name: name.to_string(), schema, strict: false }
    }

    /// Whether the name is usable and every keyword in the schema is one the
    /// checker enforces.
    pub fn check(&self) -> Result<(), String> {
        let valid = !self.name.is_empty()
            && self.name.len() <= 64
            && self.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid {
            return Err(format!(
                "the schema name {:?} must be 1 to 64 letters, digits, underscores or dashes",
                self.name
            ));
        }
        check_schema(&self.schema)
    }

    /// The system text that asks for the schema's JSON, for a model or a card
    /// with no native mechanism.
    #[must_use]
    pub fn instruction(&self) -> String {
        format!(
            "Reply with one JSON value that satisfies the JSON Schema below and nothing else: no prose before or after it, and no code fence.\nSchema name: {}\nSchema:\n{}",
            self.name,
            serde_json::to_string_pretty(&self.schema).unwrap_or_else(|_| self.schema.to_string())
        )
    }
}

/// A reply that matched the schema.
#[derive(Clone, Debug)]
pub struct StructuredReply {
    pub value: Value,
    /// The response the value was read from: the repaired one when there was a repair.
    pub response: GenerateResponse,
    /// `native`, `tool_call` or `text_instruction`, as the adapter reported it.
    /// `None` when the provider reports none (the scripted provider).
    pub mode: Option<String>,
    pub repaired: bool,
    /// What the check changed to fit the request to the card.
    pub notes: Vec<String>,
    /// Usage of every request made, the repair included.
    pub usage: TokenUsage,
}

/// Send `request` (which must carry a schema), check the reply against it, and
/// try once more through the same `provider` if it does not match.
pub async fn generate_structured(
    provider: &dyn ModelProvider,
    request: GenerateRequest,
) -> Result<StructuredReply, BeastError> {
    let schema = request
        .response_schema
        .clone()
        .ok_or_else(|| BeastError::Invalid("generate_structured needs a response schema".into()))?;
    schema.check().map_err(BeastError::Invalid)?;

    let first = provider.generate(request.clone()).await?;
    let problems = match judge(&schema, &first) {
        Ok((value, _)) => return Ok(reply(value, first.clone(), false, &first)),
        Err(problems) => problems,
    };

    // One repair: the same request, the reply that failed, and what was wrong.
    let shown = first.message.plain_text();
    let shown = if shown.trim().is_empty() {
        first
            .message
            .tool_calls()
            .first()
            .map_or_else(|| "(no reply)".to_string(), |call| call.arguments.to_string())
    } else {
        shown
    };
    let mut again = request.clone();
    again.image_message = request.image_target();
    again.messages.push(Message::text(Role::Assistant, shown));
    again.messages.push(Message::text(
        Role::User,
        format!(
            "That reply did not match the required JSON schema.\nProblems:\n- {}\nReply again with only the corrected JSON value.",
            problems.join("\n- ")
        ),
    ));
    let second = provider.generate(again).await?;
    match judge(&schema, &second) {
        Ok((value, _)) => Ok(reply(value, second, true, &first)),
        Err(second_problems) => Err(BeastError::Provider(format!(
            "structured output did not match the schema {:?} after one repair. First reply: {}. Repaired reply: {}",
            schema.name,
            problems.join("; "),
            second_problems.join("; ")
        ))),
    }
}

fn reply(
    value: Value,
    response: GenerateResponse,
    repaired: bool,
    first: &GenerateResponse,
) -> StructuredReply {
    let add = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0) + b.unwrap_or(0)),
    };
    let usage = if repaired {
        TokenUsage {
            input_tokens: add(first.usage.input_tokens, response.usage.input_tokens),
            output_tokens: add(first.usage.output_tokens, response.usage.output_tokens),
            cached_tokens: add(first.usage.cached_tokens, response.usage.cached_tokens),
        }
    } else {
        response.usage.clone()
    };
    let mode = first
        .events
        .iter()
        .find_map(|event| event.strip_prefix(STRUCTURED_EVENT_PREFIX))
        .map(str::to_string);
    let notes = first
        .events
        .iter()
        .filter_map(|event| event.strip_prefix(NEGOTIATION_EVENT_PREFIX))
        .map(str::to_string)
        .collect();
    StructuredReply { value, response, mode, repaired, notes, usage }
}

/// The JSON value in `response` when it matches `schema`; otherwise the
/// problems in plain words. For a caller that runs its own loop and repairs
/// the reply itself, as the agent loop does.
pub fn check_structured(
    schema: &ResponseSchema,
    response: &GenerateResponse,
) -> Result<Value, Vec<String>> {
    judge(schema, response).map(|(value, _)| value)
}

/// The JSON in a response and whether it matches. The error is a list of
/// problems in plain words.
fn judge(
    schema: &ResponseSchema,
    response: &GenerateResponse,
) -> Result<(Value, String), Vec<String>> {
    if response.truncated() {
        return Err(vec!["the reply was cut off at the output limit".into()]);
    }
    let (value, raw) = extract(response).map_err(|problem| vec![problem])?;
    let problems = validate(&schema.schema, &value);
    if problems.is_empty() {
        Ok((value, raw))
    } else {
        Err(problems)
    }
}

fn extract(response: &GenerateResponse) -> Result<(Value, String), String> {
    if let Some(call) =
        response.message.tool_calls().into_iter().find(|call| call.name == STRUCTURED_TOOL)
    {
        let value = match call.arguments {
            // Arguments that did not parse stay a string; try them as JSON text.
            Value::String(text) => parse_json_text(text)?,
            other => other.clone(),
        };
        return Ok((value, call.arguments.to_string()));
    }
    let text = response.message.plain_text();
    if text.trim().is_empty() {
        return Err("the reply holds no text".into());
    }
    let value = parse_json_text(&text)?;
    Ok((value, text))
}

/// JSON from a reply's text: the whole text, the text inside one code fence, or
/// the span from the first `{` or `[` to the last `}` or `]`. What it finds is
/// checked against the schema afterwards, so the looser reading is safe.
fn parse_json_text(text: &str) -> Result<Value, String> {
    let trimmed = text.trim();
    let unfenced = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```JSON"))
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|rest| rest.trim_end().strip_suffix("```"))
        .map_or(trimmed, str::trim);
    match serde_json::from_str::<Value>(unfenced) {
        Ok(value) => Ok(value),
        Err(error) => {
            let open = unfenced.find(['{', '[']);
            let close = unfenced.rfind(['}', ']']);
            if let (Some(open), Some(close)) = (open, close) {
                if open < close {
                    if let Ok(value) = serde_json::from_str::<Value>(&unfenced[open..=close]) {
                        return Ok(value);
                    }
                }
            }
            Err(format!("the reply is not valid JSON: {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{generate_structured, parse_json_text, ResponseSchema};
    use crate::{GenerateRequest, ScriptStep, ScriptedProvider};
    use beast_kernel::{Message, Role};
    use serde_json::json;

    fn schema() -> ResponseSchema {
        ResponseSchema::new(
            "answer",
            json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"], "additionalProperties": false}),
        )
    }

    fn asked() -> GenerateRequest {
        GenerateRequest {
            model: "m".into(),
            messages: vec![Message::text(Role::User, "give n")],
            response_schema: Some(schema()),
            ..GenerateRequest::default()
        }
    }

    #[test]
    fn json_is_found_in_plain_fenced_and_chatty_text() {
        assert_eq!(parse_json_text(" {\"n\": 1} ").unwrap(), json!({"n": 1}));
        assert_eq!(parse_json_text("```json\n{\"n\": 2}\n```").unwrap(), json!({"n": 2}));
        assert_eq!(parse_json_text("```\n[1, 2]\n```").unwrap(), json!([1, 2]));
        assert_eq!(
            parse_json_text("Sure! Here you go: {\"n\": 3} Hope it helps").unwrap(),
            json!({"n": 3})
        );
        assert!(parse_json_text("no json here").is_err());
        assert!(parse_json_text("{\"n\": ").is_err());
    }

    #[test]
    fn the_schema_name_and_keywords_are_checked() {
        assert!(ResponseSchema::new("ok_name-1", json!({"type": "object"})).check().is_ok());
        assert!(ResponseSchema::new("has space", json!({"type": "object"})).check().is_err());
        assert!(ResponseSchema::new("", json!({"type": "object"})).check().is_err());
        assert!(ResponseSchema::new(&"x".repeat(65), json!({})).check().is_err());
        assert!(schema().instruction().contains("\"additionalProperties\": false"));
    }

    #[tokio::test]
    async fn a_matching_reply_is_returned_without_a_repair() {
        let provider = ScriptedProvider::new(vec![ScriptStep::Text { text: "{\"n\": 7}".into() }]);
        let reply = generate_structured(&provider, asked()).await.unwrap();
        assert_eq!(reply.value, json!({"n": 7}));
        assert!(!reply.repaired);
        assert_eq!(provider.calls(), 1);
    }

    #[tokio::test]
    async fn one_repair_is_made_and_it_carries_the_problem() {
        let provider = ScriptedProvider::new(vec![
            ScriptStep::Text { text: "{\"n\": \"seven\"}".into() },
            ScriptStep::Text { text: "{\"n\": 7}".into() },
        ]);
        let reply = generate_structured(&provider, asked()).await.unwrap();
        assert_eq!(reply.value, json!({"n": 7}));
        assert!(reply.repaired);
        assert_eq!(provider.calls(), 2);
    }

    #[tokio::test]
    async fn a_second_bad_reply_is_an_error_naming_both_and_no_third_request_is_made() {
        let provider = ScriptedProvider::new(vec![
            ScriptStep::Text { text: "not json".into() },
            ScriptStep::Text { text: "{\"n\": 1, \"extra\": true}".into() },
            ScriptStep::Text { text: "{\"n\": 1}".into() },
        ]);
        let error = generate_structured(&provider, asked()).await.unwrap_err().to_string();
        assert!(error.contains("after one repair"), "{error}");
        assert!(
            error.contains("not valid JSON") && error.contains("\"extra\" is not allowed"),
            "{error}"
        );
        assert_eq!(provider.calls(), 2);
    }

    #[tokio::test]
    async fn a_request_without_a_schema_or_with_an_unenforceable_one_fails_before_sending() {
        let provider = ScriptedProvider::new(vec![]);
        let mut none = asked();
        none.response_schema = None;
        assert!(generate_structured(&provider, none).await.is_err());
        let mut odd = asked();
        odd.response_schema = Some(ResponseSchema::new("a", json!({"pattern": "^x$"})));
        let error = generate_structured(&provider, odd).await.unwrap_err().to_string();
        assert!(error.contains("pattern"), "{error}");
        assert_eq!(provider.calls(), 0);
    }
}
