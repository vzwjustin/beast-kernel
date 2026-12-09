//! What a model card declares it can do, and the check of a request against it.
//!
//! The check runs inside the adapter, before any socket is opened. A request
//! that needs something the card does not declare either takes a documented
//! fallback (the plan says so in `notes`) or fails with an error that names the
//! missing capability. Nothing is dropped without a trace. A capability a card
//! does not mention is not assumed: `None` means "not declared", which is
//! treated as "no" for vision and for the provider's native structured output.

use beast_kernel::{estimate_tokens, BeastError, ContentBlock, Message};
use serde::{Deserialize, Serialize};

use crate::{GenerateRequest, ModelCard};

/// The wire protocol a card is spoken to in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    #[serde(rename = "openai_chat")]
    OpenAiChat,
    AnthropicMessages,
    GeminiGenerateContent,
}

impl AdapterKind {
    /// The adapter a provider name implies when the card names none. Every
    /// provider that is not Anthropic or Gemini is spoken to as OpenAI chat
    /// completions, as it always was.
    #[must_use]
    pub fn for_provider(provider: &str) -> Self {
        match provider {
            "anthropic" => Self::AnthropicMessages,
            "gemini" => Self::GeminiGenerateContent,
            _ => Self::OpenAiChat,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GeminiGenerateContent => "gemini_generate_content",
        }
    }
}

/// What a card says about a model. `tools` and `streaming` come from the
/// card's two older flags. `structured_output` and `vision` are `None` when the
/// card does not mention them, and `None` is not "yes".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub tools: bool,
    pub streaming: bool,
    /// The provider's own structured-output mechanism works on this model.
    pub structured_output: Option<bool>,
    pub vision: Option<bool>,
    /// The context window in tokens; 0 states nothing.
    pub max_context: u32,
}

impl ModelCard {
    /// The adapter this card is spoken to through.
    #[must_use]
    pub fn adapter_kind(&self) -> AdapterKind {
        self.adapter.unwrap_or_else(|| AdapterKind::for_provider(&self.provider))
    }

    /// The capabilities this card declares.
    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            tools: self.supports_tools,
            streaming: self.supports_streaming,
            structured_output: self.supports_structured_output,
            vision: self.supports_vision,
            max_context: self.context_window,
        }
    }
}

/// How a structured-output request reaches the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructuredMode {
    /// The provider's schema-constrained output field.
    Native,
    /// Anthropic's way: one tool whose input schema is the schema, forced.
    ToolCall,
    /// An instruction in the system text. Works on any model that writes text.
    TextInstruction,
}

impl StructuredMode {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::ToolCall => "tool_call",
            Self::TextInstruction => "text_instruction",
        }
    }
}

/// What the check decided for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// Whether the reply is streamed. False when the card says it cannot.
    pub stream: bool,
    pub structured: Option<StructuredMode>,
    /// Every adaptation made, in words, so a caller can show them.
    pub notes: Vec<String>,
}

impl Default for Negotiated {
    fn default() -> Self {
        Self { stream: true, structured: None, notes: Vec::new() }
    }
}

/// A flat figure per image when estimating the size of a request. Providers
/// bill an image by its pixels, which this crate does not decode.
pub const IMAGE_TOKEN_ESTIMATE: u32 = 1_600;

fn refusal(model: &str, reason: String) -> BeastError {
    BeastError::Provider(format!("model {model} cannot take this request: {reason}"))
}

/// The estimated input tokens of a request: every message, the tool
/// definitions, the response schema, and a flat figure per image.
#[must_use]
pub fn estimate_request_tokens(request: &GenerateRequest) -> u32 {
    let message = |message: &Message| -> u32 {
        message
            .blocks
            .iter()
            .map(|block| match block {
                ContentBlock::Text { text } | ContentBlock::ToolResult { output: text, .. } => {
                    estimate_tokens(text)
                }
                ContentBlock::ToolCall { name, arguments, .. } => {
                    estimate_tokens(name).saturating_add(estimate_tokens(&arguments.to_string()))
                }
                ContentBlock::Thinking { thinking, signature } => {
                    estimate_tokens(thinking).saturating_add(estimate_tokens(signature))
                }
                ContentBlock::RedactedThinking { data } => estimate_tokens(data),
            })
            .fold(0, u32::saturating_add)
    };
    let messages = request.messages.iter().map(message).fold(0, u32::saturating_add);
    let tools = request
        .tools
        .iter()
        .map(|tool| {
            estimate_tokens(&tool.name)
                .saturating_add(estimate_tokens(&tool.description))
                .saturating_add(estimate_tokens(&tool.parameters.to_string()))
        })
        .fold(0, u32::saturating_add);
    let schema = request
        .response_schema
        .as_ref()
        .map_or(0, |schema| estimate_tokens(&schema.schema.to_string()));
    let images = IMAGE_TOKEN_ESTIMATE
        .saturating_mul(u32::try_from(request.images.len()).unwrap_or(u32::MAX));
    messages.saturating_add(tools).saturating_add(schema).saturating_add(images)
}

/// Check `request` against the capabilities it carries and decide how each
/// feature it uses reaches `adapter`.
///
/// With no capabilities on the request (no card is known for the model) the
/// older features keep working as before: tools and streaming are not checked.
/// A feature that is new here is not assumed: images are refused, and
/// structured output is asked for in the system text.
pub fn negotiate(
    request: &GenerateRequest,
    adapter: AdapterKind,
) -> Result<Negotiated, BeastError> {
    let caps = request.capabilities.as_ref();
    let model = request.model.as_str();
    let mut plan = Negotiated::default();

    if !request.tools.is_empty() && caps.is_some_and(|caps| !caps.tools) {
        return Err(refusal(
            model,
            format!(
                "the request carries {} tool definition(s) and the model card says the model cannot call tools",
                request.tools.len()
            ),
        ));
    }

    if !request.images.is_empty() {
        match caps.and_then(|caps| caps.vision) {
            Some(true) => {}
            Some(false) => {
                return Err(refusal(
                    model,
                    format!(
                        "the request carries {} image(s) and the model card says the model takes no image input",
                        request.images.len()
                    ),
                ))
            }
            None => {
                return Err(refusal(
                    model,
                    format!(
                        "the request carries {} image(s) and the model card does not declare vision input (an undeclared capability is not assumed; set supports_vision = true on the card once the model is known to take images)",
                        request.images.len()
                    ),
                ))
            }
        }
        if request.image_target().is_none() {
            return Err(refusal(model, "an image needs a user message to go with".into()));
        }
    }

    if let Some(caps) = caps {
        let needed = estimate_request_tokens(request);
        if caps.max_context > 0 && needed > caps.max_context {
            return Err(refusal(
                model,
                format!(
                    "the request is about {needed} tokens (an estimate of one token per four characters, {IMAGE_TOKEN_ESTIMATE} per image) and the card's context window is {}",
                    caps.max_context
                ),
            ));
        }
        if !caps.streaming {
            plan.stream = false;
            plan.notes.push("the card says the model cannot stream: sent as one reply".into());
        }
    }

    if let Some(schema) = &request.response_schema {
        schema.check().map_err(|reason| refusal(model, reason))?;
        let declared = caps.and_then(|caps| caps.structured_output);
        let mode = if declared != Some(true) {
            plan.notes.push(if declared == Some(false) {
                "the card says native structured output does not work on this model: the schema is asked for in the system text".into()
            } else {
                "the card does not declare native structured output (not assumed): the schema is asked for in the system text".into()
            });
            StructuredMode::TextInstruction
        } else {
            match adapter {
                AdapterKind::OpenAiChat => StructuredMode::Native,
                AdapterKind::GeminiGenerateContent if request.tools.is_empty() => {
                    StructuredMode::Native
                }
                AdapterKind::GeminiGenerateContent => {
                    plan.notes.push(
                        "a Gemini request with a response schema and function declarations is not sent as one: the schema is asked for in the system text so the tools stay available".into(),
                    );
                    StructuredMode::TextInstruction
                }
                AdapterKind::AnthropicMessages => {
                    if !request.tools.is_empty() {
                        plan.notes.push(
                            "forcing the structured-output tool would stop the request's own tools from being called: the schema is asked for in the system text".into(),
                        );
                        StructuredMode::TextInstruction
                    } else if schema.schema.get("type").and_then(|kind| kind.as_str())
                        != Some("object")
                    {
                        plan.notes.push(
                            "a tool input schema must be an object schema and this one is not: the schema is asked for in the system text".into(),
                        );
                        StructuredMode::TextInstruction
                    } else if !caps.is_some_and(|caps| caps.tools) {
                        plan.notes.push(
                            "the card does not allow tool calls, so the structured-output tool cannot be forced: the schema is asked for in the system text".into(),
                        );
                        StructuredMode::TextInstruction
                    } else {
                        StructuredMode::ToolCall
                    }
                }
            }
        };
        plan.structured = Some(mode);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::{negotiate, AdapterKind, Capabilities, StructuredMode};
    use crate::{GenerateRequest, ImagePart, ResponseSchema, ToolSpec};
    use beast_kernel::{Message, Role};

    fn caps() -> Capabilities {
        Capabilities {
            tools: true,
            streaming: true,
            structured_output: None,
            vision: None,
            max_context: 0,
        }
    }

    fn request(capabilities: Option<Capabilities>) -> GenerateRequest {
        GenerateRequest {
            model: "m".into(),
            messages: vec![Message::text(Role::User, "hi")],
            capabilities,
            ..GenerateRequest::default()
        }
    }

    fn png() -> ImagePart {
        ImagePart::from_base64("image/png", "iVBORw0KGgo=").unwrap()
    }

    fn schema() -> ResponseSchema {
        ResponseSchema::new(
            "answer",
            serde_json::json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}),
        )
    }

    fn tool() -> ToolSpec {
        ToolSpec {
            name: "t".into(),
            description: "d".into(),
            parameters: serde_json::json!({"type": "object"}),
        }
    }

    #[test]
    fn an_image_needs_a_declared_vision_capability() {
        let mut asked = request(Some(caps()));
        asked.images = vec![png()];
        let error = negotiate(&asked, AdapterKind::OpenAiChat).unwrap_err().to_string();
        assert!(error.contains("does not declare vision"), "{error}");
        asked.capabilities = Some(Capabilities { vision: Some(false), ..caps() });
        let error = negotiate(&asked, AdapterKind::OpenAiChat).unwrap_err().to_string();
        assert!(error.contains("takes no image input"), "{error}");
        // No card at all is not a declaration either.
        asked.capabilities = None;
        assert!(negotiate(&asked, AdapterKind::OpenAiChat).is_err());
        asked.capabilities = Some(Capabilities { vision: Some(true), ..caps() });
        assert!(negotiate(&asked, AdapterKind::OpenAiChat).is_ok());
    }

    #[test]
    fn tools_streaming_and_window_are_checked_against_the_card() {
        let mut asked = request(Some(Capabilities { tools: false, ..caps() }));
        asked.tools = vec![tool()];
        let error = negotiate(&asked, AdapterKind::OpenAiChat).unwrap_err().to_string();
        assert!(error.contains("cannot call tools"), "{error}");

        asked.capabilities = Some(Capabilities { streaming: false, ..caps() });
        let plan = negotiate(&asked, AdapterKind::OpenAiChat).unwrap();
        assert!(!plan.stream && plan.notes[0].contains("cannot stream"));

        asked.capabilities = Some(Capabilities { max_context: 10, ..caps() });
        asked.messages = vec![Message::text(Role::User, "x".repeat(400))];
        let error = negotiate(&asked, AdapterKind::OpenAiChat).unwrap_err().to_string();
        assert!(error.contains("context window is 10"), "{error}");

        // With no card the older features are not checked, as before.
        asked.capabilities = None;
        assert!(negotiate(&asked, AdapterKind::OpenAiChat).is_ok());
    }

    #[test]
    fn structured_output_is_native_only_when_the_card_declares_it() {
        let mut asked = request(Some(caps()));
        asked.response_schema = Some(schema());
        let plan = negotiate(&asked, AdapterKind::OpenAiChat).unwrap();
        assert_eq!(plan.structured, Some(StructuredMode::TextInstruction));
        assert!(plan.notes[0].contains("does not declare"), "{:?}", plan.notes);

        let declared = Capabilities { structured_output: Some(true), ..caps() };
        asked.capabilities = Some(declared.clone());
        for (adapter, mode) in [
            (AdapterKind::OpenAiChat, StructuredMode::Native),
            (AdapterKind::GeminiGenerateContent, StructuredMode::Native),
            (AdapterKind::AnthropicMessages, StructuredMode::ToolCall),
        ] {
            assert_eq!(negotiate(&asked, adapter).unwrap().structured, Some(mode), "{adapter:?}");
        }

        // Tools in the request keep the schema out of a forced tool, with a note.
        asked.tools = vec![tool()];
        let plan = negotiate(&asked, AdapterKind::AnthropicMessages).unwrap();
        assert_eq!(plan.structured, Some(StructuredMode::TextInstruction));
        assert!(plan.notes.iter().any(|note| note.contains("stop the request's own tools")));
        let plan = negotiate(&asked, AdapterKind::GeminiGenerateContent).unwrap();
        assert_eq!(plan.structured, Some(StructuredMode::TextInstruction));

        // A schema this crate cannot check is refused, not skipped.
        asked.tools.clear();
        asked.response_schema = Some(ResponseSchema::new(
            "answer",
            serde_json::json!({"type": "string", "format": "uri", "unevaluatedProperties": false}),
        ));
        let error = negotiate(&asked, AdapterKind::OpenAiChat).unwrap_err().to_string();
        assert!(error.contains("unevaluatedProperties"), "{error}");
    }

    #[test]
    fn the_adapter_follows_the_provider_name_unless_the_card_names_one() {
        assert_eq!(AdapterKind::for_provider("gemini"), AdapterKind::GeminiGenerateContent);
        assert_eq!(AdapterKind::for_provider("anthropic"), AdapterKind::AnthropicMessages);
        assert_eq!(AdapterKind::for_provider("groq"), AdapterKind::OpenAiChat);
    }
}
