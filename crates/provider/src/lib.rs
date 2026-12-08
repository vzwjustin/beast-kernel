//! Provider engine.
//!
//! Models are interchangeable. OpenAI-compatible and Anthropic Messages are
//! implemented against their public HTTP protocols. Other vendors are presets
//! on those protocols, or explicitly unavailable.

mod fixtures;
mod native;
mod parse;
mod route;
mod subscription;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use beast_kernel::{BeastError, ContentBlock, Message, Role};
use futures::StreamExt;
use serde::{Deserialize, Serialize};

pub use fixtures::{ANTHROPIC_MESSAGES_TEXT_DELTA, OPENAI_CHAT_COMPLETION_CHUNK};
pub use native::{
    fetch_native_text, parse_bedrock_converse, parse_gemini_generate_content,
    parse_huggingface_token, BEDROCK_CONVERSE, GEMINI_GENERATE_CONTENT,
    GEMINI_GENERATE_CONTENT_SSE, HUGGINGFACE_TOKEN,
};
pub use parse::{parse_anthropic_sse, parse_openai_sse};
pub use route::{
    builtin_registry, card_ignoring_unverified_snapshot, estimate_cost_micros, load_registry,
    next_stronger, provider_presets, require_provider, require_window, route, route_named,
    route_nonzero_window, route_under_ceiling, ModelCard, ModelStat, ProviderPreset, RouteDecision,
    RouteRequest,
};
pub use subscription::{
    parse_subscription_output, probe_subscriptions, subscription_spec, SubscriptionProvider,
    SubscriptionReport, SubscriptionSpec,
};

#[derive(Clone, Debug)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

pub type DeltaHandler = Arc<dyn Fn(&str) + Send + Sync>;

/// Something a provider reports besides its reply: a complete text message,
/// or its account of the finished turn. Text deltas go to
/// [`GenerateRequest::on_delta`] instead. It is shown live and never recorded;
/// the reply the provider returns is what the run records.
#[derive(Clone, Debug, PartialEq)]
pub enum Activity {
    Text(String),
    /// The CLI's own account of the finished turn. A subscription reports an
    /// API-equivalent cost; nothing is billed by BEAST.
    Done {
        cost_usd: Option<f64>,
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
    },
}

pub type ActivityHandler = Arc<dyn Fn(Activity) + Send + Sync>;

/// How a stopped request reads in the event log: the display text of
/// [`BeastError::Interrupted`], which a provider returns when the user stops
/// it through [`GenerateRequest::cancel`].
pub const INTERRUPTED: &str = "interrupted by the user";

fn cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// `future`'s output, or an [`INTERRUPTED`] error once the cancel flag is set.
/// The flag is checked every 50 ms, so a stalled connection still stops.
async fn unless_cancelled<T>(
    cancel: Option<&Arc<AtomicBool>>,
    future: impl std::future::Future<Output = T>,
) -> Result<T, BeastError> {
    let Some(flag) = cancel else { return Ok(future.await) };
    let stopped = async {
        while !flag.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        value = future => Ok(value),
        () = stopped => Err(BeastError::Interrupted),
    }
}

#[derive(Clone)]
pub struct GenerateRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub api_key: String,
    pub timeout: Duration,
    pub on_delta: Option<DeltaHandler>,
    /// Live reports from a provider that has them, such as the Claude Code
    /// CLI's cost for a turn.
    pub on_activity: Option<ActivityHandler>,
    /// Set to stop the request. A provider checks it while it waits and then
    /// fails with [`BeastError::Interrupted`].
    pub cancel: Option<Arc<AtomicBool>>,
    /// The BEAST session this request belongs to. A subscription CLI that
    /// keeps its own conversation keeps it under this id.
    pub session_id: Option<String>,
    /// An earlier turn of this session already got a reply, so a CLI that
    /// keeps a conversation continues it instead of starting one.
    pub continues: bool,
    /// The subscription CLI permission mode the user chose: `acceptEdits` or
    /// `plan`. Any other value is not passed on.
    pub permission_mode: Option<String>,
    /// The most tokens the model may write in one reply. Sent as `max_tokens`
    /// on the Messages API. The OpenAI-compatible request does not carry it.
    pub max_output_tokens: u32,
}

impl std::fmt::Debug for GenerateRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GenerateRequest")
            .field("model", &self.model)
            .field("messages", &self.messages.len())
            .field("tools", &self.tools.len())
            .field("api_key", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct GenerateResponse {
    pub message: Message,
    pub usage: TokenUsage,
    pub events: Vec<String>,
}

/// The event a parser records when the provider stopped a reply at its
/// output limit. A tool call in such a reply may be incomplete.
pub const TRUNCATED: &str = "truncated";

impl GenerateResponse {
    /// Whether the provider cut this reply at the output limit.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.events.iter().any(|event| event == TRUNCATED)
    }
}

/// One tool call of a [`ScriptStep::Tools`] reply.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScriptCall {
    pub name: String,
    pub arguments: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScriptStep {
    Text {
        text: String,
    },
    Tool {
        name: String,
        arguments: serde_json::Value,
    },
    /// One reply that holds several tool calls, in this order.
    Tools {
        calls: Vec<ScriptCall>,
    },
    Fail {
        message: String,
    },
    /// A reply the provider cut at the output limit. An empty `name` means
    /// the reply had text only.
    Cut {
        text: String,
        name: String,
        arguments: serde_json::Value,
    },
}

pub struct ScriptedProvider {
    steps: Mutex<VecDeque<ScriptStep>>,
    calls: AtomicU32,
}

#[async_trait]
pub trait ModelProvider: Send + Sync {
    fn name(&self) -> &str;
    async fn generate(&self, request: GenerateRequest) -> Result<GenerateResponse, BeastError>;
}

impl ScriptedProvider {
    #[must_use]
    pub fn new(steps: Vec<ScriptStep>) -> Self {
        Self { steps: Mutex::new(VecDeque::from(steps)), calls: AtomicU32::new(0) }
    }

    #[must_use]
    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ModelProvider for ScriptedProvider {
    fn name(&self) -> &str {
        "mock"
    }

    async fn generate(&self, request: GenerateRequest) -> Result<GenerateResponse, BeastError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let step = self
            .steps
            .lock()
            .map_err(|_| BeastError::Provider("script lock poisoned".into()))?
            .pop_front();
        let step = step.unwrap_or(ScriptStep::Text { text: "script complete".into() });
        match step {
            ScriptStep::Fail { message } => Err(BeastError::Provider(message)),
            ScriptStep::Text { text } => {
                if let Some(callback) = &request.on_delta {
                    callback(&text);
                }
                Ok(GenerateResponse {
                    message: Message::text(Role::Assistant, text),
                    usage: TokenUsage {
                        input_tokens: Some(1),
                        output_tokens: Some(1),
                        cached_tokens: Some(0),
                    },
                    events: vec!["text_delta".into(), "message_stop".into()],
                })
            }
            ScriptStep::Cut { text, name, arguments } => {
                let id = format!("call-{}", self.calls());
                Ok(GenerateResponse {
                    message: Message {
                        role: Role::Assistant,
                        blocks: std::iter::once(ContentBlock::Text { text })
                            .chain((!name.is_empty()).then_some(ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                            }))
                            .collect(),
                    },
                    usage: TokenUsage::default(),
                    events: vec!["tool_call".into(), TRUNCATED.into()],
                })
            }
            ScriptStep::Tools { calls } => {
                let turn = self.calls();
                Ok(GenerateResponse {
                    message: Message {
                        role: Role::Assistant,
                        blocks: calls
                            .into_iter()
                            .enumerate()
                            .map(|(at, call)| ContentBlock::ToolCall {
                                id: format!("call-{turn}-{at}"),
                                name: call.name,
                                arguments: call.arguments,
                            })
                            .collect(),
                    },
                    usage: TokenUsage::default(),
                    events: vec!["tool_call".into()],
                })
            }
            ScriptStep::Tool { name, arguments } => {
                let id = format!("call-{}", self.calls());
                Ok(GenerateResponse {
                    message: Message {
                        role: Role::Assistant,
                        blocks: vec![ContentBlock::ToolCall { id, name, arguments }],
                    },
                    usage: TokenUsage::default(),
                    events: vec!["tool_call".into()],
                })
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    OpenAiChat,
    AnthropicMessages,
}

pub struct HttpProvider {
    pub name: String,
    pub protocol: Protocol,
    pub base_url: String,
}

impl HttpProvider {
    #[must_use]
    pub fn openai(base_url: impl Into<String>) -> Self {
        Self {
            name: "openai".into(),
            protocol: Protocol::OpenAiChat,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    #[must_use]
    pub fn anthropic(base_url: impl Into<String>) -> Self {
        Self {
            name: "anthropic".into(),
            protocol: Protocol::AnthropicMessages,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }
}

#[async_trait]
impl ModelProvider for HttpProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn generate(&self, request: GenerateRequest) -> Result<GenerateResponse, BeastError> {
        let client = reqwest::Client::builder()
            .timeout(request.timeout)
            .build()
            .map_err(|error| BeastError::Provider(scrub(&error.to_string(), &request.api_key)))?;
        let (url, body, anthropic) = match self.protocol {
            Protocol::OpenAiChat => {
                (format!("{}/chat/completions", self.base_url), openai_body(&request), false)
            }
            Protocol::AnthropicMessages => {
                (format!("{}/v1/messages", self.base_url), anthropic_body(&request), true)
            }
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut builder =
                client.post(&url).header("content-type", "application/json").json(&body);
            builder = if anthropic {
                builder
                    .header("x-api-key", &request.api_key)
                    .header("anthropic-version", "2023-06-01")
            } else {
                builder.bearer_auth(&request.api_key)
            };
            let response =
                unless_cancelled(request.cancel.as_ref(), builder.send()).await?.map_err(
                    |error| BeastError::Provider(scrub(&error.to_string(), &request.api_key)),
                )?;
            if response.status().as_u16() == 429 && attempt == 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
                continue;
            }
            if !response.status().is_success() {
                let status = response.status();
                let text = response.text().await.unwrap_or_default();
                return Err(BeastError::Provider(scrub(
                    &format!("status {status}: {text}"),
                    &request.api_key,
                )));
            }
            // Bytes are joined before they are decoded: a chunk can end in the
            // middle of a character. A watcher gets each complete line's text
            // delta as it arrives; the reply is parsed from the whole body.
            let mut bytes = Vec::new();
            let mut line = Vec::new();
            let mut streamed = false;
            let mut stream = response.bytes_stream();
            while let Some(chunk) = unless_cancelled(request.cancel.as_ref(), stream.next()).await?
            {
                let chunk = chunk.map_err(|error| {
                    BeastError::Provider(scrub(&error.to_string(), &request.api_key))
                })?;
                bytes.extend_from_slice(&chunk);
                let Some(callback) = &request.on_delta else { continue };
                line.extend_from_slice(&chunk);
                while let Some(end) = line.iter().position(|byte| *byte == b'\n') {
                    let complete: Vec<u8> = line.drain(..=end).collect();
                    if let Some(text) = sse_text_delta(&String::from_utf8_lossy(&complete)) {
                        streamed = true;
                        callback(&text);
                    }
                }
            }
            let collected = String::from_utf8_lossy(&bytes);
            let parsed = match self.protocol {
                Protocol::OpenAiChat => parse_openai_sse(&collected),
                Protocol::AnthropicMessages => parse_anthropic_sse(&collected),
            }
            .map_err(BeastError::Provider)?;
            // A server that ignored `stream: true`, or a last line with no
            // newline, streamed nothing: the watcher gets the reply at once.
            if let Some(callback) = request.on_delta.as_ref().filter(|_| !streamed) {
                let text = parsed.message.plain_text();
                if !text.is_empty() {
                    callback(&text);
                }
            }
            return Ok(parsed);
        }
    }
}

/// The reply text one SSE `data:` line adds: an Anthropic `text_delta` or an
/// OpenAI chat `delta.content`.
fn sse_text_delta(line: &str) -> Option<String> {
    let data = line.trim().strip_prefix("data:")?.trim();
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    let anthropic = value.pointer("/delta/text").filter(|_| {
        value.pointer("/delta/type").and_then(|kind| kind.as_str()) == Some("text_delta")
    });
    let text = anthropic.or_else(|| value.pointer("/choices/0/delta/content"))?.as_str()?;
    (!text.is_empty()).then(|| text.to_string())
}

fn scrub(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

fn openai_body(request: &GenerateRequest) -> serde_json::Value {
    serde_json::json!({
        "model": request.model,
        "stream": true,
        "stream_options": {"include_usage": true},
        "messages": request.messages.iter().map(openai_message).collect::<Vec<_>>(),
        "tools": request.tools.iter().map(|tool| serde_json::json!({
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.parameters,
            }
        })).collect::<Vec<_>>(),
    })
}

fn openai_message(message: &Message) -> serde_json::Value {
    let text = message.plain_text();
    let tool_calls: Vec<_> = message
        .tool_calls()
        .into_iter()
        .map(|call| {
            serde_json::json!({
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": call.arguments.to_string()}
            })
        })
        .collect();
    let role = match message.role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    };
    if message.role == Role::Tool {
        let id = message.blocks.iter().find_map(|block| match block {
            ContentBlock::ToolResult { id, .. } => Some(id.clone()),
            _ => None,
        });
        return serde_json::json!({"role": "tool", "tool_call_id": id, "content": text});
    }
    let mut value = serde_json::json!({"role": role, "content": text});
    if !tool_calls.is_empty() {
        value["tool_calls"] = serde_json::Value::Array(tool_calls);
    }
    value
}

/// Messages API turns for a transcript.
///
/// A tool call is a `tool_use` block and a tool result is a `tool_result`
/// block in a user turn. Consecutive turns of one role are merged, so every
/// result of one assistant turn lands in the single user turn that follows it.
/// Empty text is left out, because the API rejects an empty text block.
/// Thinking blocks go back unchanged and in their recorded order.
fn anthropic_messages(messages: &[Message]) -> Vec<serde_json::Value> {
    let mut turns: Vec<(&'static str, Vec<serde_json::Value>)> = Vec::new();
    for message in messages.iter().filter(|message| message.role != Role::System) {
        let role = if message.role == Role::Assistant { "assistant" } else { "user" };
        let blocks = message.blocks.iter().filter_map(|block| match block {
            ContentBlock::Text { text } if text.is_empty() => None,
            ContentBlock::Text { text } => Some(serde_json::json!({"type": "text", "text": text})),
            // The API rejects an input that is not an object. Arguments that
            // did not parse, as in a reply cut mid-call, are sent as empty.
            ContentBlock::ToolCall { id, name, arguments } => Some(serde_json::json!({
                "type": "tool_use", "id": id, "name": name,
                "input": if arguments.is_object() { arguments.clone() } else { serde_json::json!({}) },
            })),
            ContentBlock::ToolResult { id, output, is_error, .. } => Some(serde_json::json!({
                "type": "tool_result", "tool_use_id": id, "content": output, "is_error": is_error,
            })),
            // Sent back exactly as received: the API rejects a changed block.
            // One whose signature never arrived, as in a reply cut mid-stream,
            // cannot be verified and is left out.
            ContentBlock::Thinking { signature, .. } if signature.is_empty() => None,
            ContentBlock::Thinking { thinking, signature } => Some(serde_json::json!({
                "type": "thinking", "thinking": thinking, "signature": signature,
            })),
            ContentBlock::RedactedThinking { data } => {
                Some(serde_json::json!({"type": "redacted_thinking", "data": data}))
            }
        });
        match turns.last_mut() {
            Some((last, content)) if *last == role => content.extend(blocks),
            _ => turns.push((role, blocks.collect())),
        }
    }
    turns
        .into_iter()
        .filter(|(_, content)| !content.is_empty())
        .map(|(role, content)| serde_json::json!({"role": role, "content": content}))
        .collect()
}

fn anthropic_body(request: &GenerateRequest) -> serde_json::Value {
    let system = request
        .messages
        .iter()
        .filter(|message| message.role == Role::System)
        .map(Message::plain_text)
        .collect::<Vec<_>>()
        .join("\n\n");
    let messages = anthropic_messages(&request.messages);
    serde_json::json!({
        "model": request.model,
        "max_tokens": request.max_output_tokens,
        "stream": true,
        "system": system,
        "messages": messages,
        "tools": request.tools.iter().map(|tool| serde_json::json!({
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.parameters,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        sse_text_delta, GenerateRequest, HttpProvider, ModelProvider, ScriptCall, ScriptStep,
        ScriptedProvider, ToolSpec,
    };
    use beast_kernel::{ContentBlock, Message, Role};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn anthropic_history_carries_tool_use_and_groups_results_in_one_user_turn() {
        let call = |id: &str| ContentBlock::ToolCall {
            id: id.into(),
            name: "read_file".into(),
            arguments: serde_json::json!({"path": "a.txt"}),
        };
        let result = |id: &str, is_error: bool| Message {
            role: Role::Tool,
            blocks: vec![ContentBlock::ToolResult {
                id: id.into(),
                name: "read_file".into(),
                output: format!("out-{id}"),
                is_error,
            }],
        };
        let messages = super::anthropic_messages(&[
            Message::text(Role::System, "policy"),
            Message::text(Role::User, "read both"),
            Message { role: Role::Assistant, blocks: vec![call("t1"), call("t2")] },
            result("t1", false),
            result("t2", true),
            Message::text(Role::User, "Continue the task."),
            Message::text(Role::Assistant, ""),
        ]);
        assert_eq!(
            serde_json::Value::Array(messages),
            serde_json::json!([
                {"role": "user", "content": [{"type": "text", "text": "read both"}]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a.txt"}},
                    {"type": "tool_use", "id": "t2", "name": "read_file", "input": {"path": "a.txt"}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "out-t1", "is_error": false},
                    {"type": "tool_result", "tool_use_id": "t2", "content": "out-t2", "is_error": true},
                    {"type": "text", "text": "Continue the task."},
                ]},
            ])
        );
    }

    #[test]
    fn anthropic_history_sends_thinking_back_unchanged_and_first_where_it_was() {
        let signature = "EosnCkYICxIMMb3LzNrMu+/=sk-ant-looks-like-a-key-0000000000";
        let reasoning = ContentBlock::Thinking {
            thinking: "check a.txt first".into(),
            signature: signature.into(),
        };
        let messages = super::anthropic_messages(&[
            Message::text(Role::User, "read it"),
            Message {
                role: Role::Assistant,
                blocks: vec![
                    reasoning.clone(),
                    ContentBlock::RedactedThinking { data: "OPAQUE".into() },
                    ContentBlock::Text { text: "Reading.".into() },
                    ContentBlock::ToolCall {
                        id: "t1".into(),
                        name: "read_file".into(),
                        arguments: serde_json::json!({"path": "a.txt"}),
                    },
                    // A reply cut before its signature arrived cannot be checked
                    // by the API, so it is not sent.
                    ContentBlock::Thinking { thinking: "cut".into(), signature: String::new() },
                ],
            },
            Message {
                role: Role::Tool,
                blocks: vec![ContentBlock::ToolResult {
                    id: "t1".into(),
                    name: "read_file".into(),
                    output: "text".into(),
                    is_error: false,
                }],
            },
        ]);
        assert_eq!(
            messages[1],
            serde_json::json!({"role": "assistant", "content": [
                {"type": "thinking", "thinking": "check a.txt first", "signature": signature},
                {"type": "redacted_thinking", "data": "OPAQUE"},
                {"type": "text", "text": "Reading."},
                {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a.txt"}},
            ]})
        );
        // Another API's turn carries none of it.
        let openai = super::openai_message(&Message {
            role: Role::Assistant,
            blocks: vec![reasoning, ContentBlock::Text { text: "Reading.".into() }],
        });
        assert_eq!(openai, serde_json::json!({"role": "assistant", "content": "Reading."}));
    }

    fn request(api_key: &str) -> GenerateRequest {
        GenerateRequest {
            model: "test-model".into(),
            messages: vec![Message::text(Role::User, "read the file")],
            tools: vec![ToolSpec {
                name: "read_file".into(),
                description: "read".into(),
                parameters: serde_json::json!({"type": "object"}),
            }],
            api_key: api_key.into(),
            timeout: Duration::from_secs(2),
            on_delta: None,
            on_activity: None,
            cancel: None,
            session_id: None,
            continues: false,
            permission_mode: None,
            max_output_tokens: 4096,
        }
    }

    #[test]
    fn sse_lines_give_their_text_delta_for_both_protocols() {
        let anthropic = r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}"#;
        assert_eq!(sse_text_delta(anthropic).as_deref(), Some("Hel"));
        let json = r#"data: {"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{"}}"#;
        assert_eq!(sse_text_delta(json), None);
        let openai = r#"data: {"choices":[{"delta":{"content":"lo"}}]}"#;
        assert_eq!(sse_text_delta(openai).as_deref(), Some("lo"));
        assert_eq!(sse_text_delta("data: [DONE]"), None);
        assert_eq!(sse_text_delta("event: ping"), None);
    }

    #[tokio::test]
    async fn a_tools_step_is_one_reply_with_each_call_under_its_own_id() {
        let provider = ScriptedProvider::new(vec![ScriptStep::Tools {
            calls: vec![
                ScriptCall { name: "a".into(), arguments: serde_json::json!({"n": 1}) },
                ScriptCall { name: "b".into(), arguments: serde_json::json!({"n": 2}) },
            ],
        }]);
        let reply = provider.generate(request("")).await.unwrap();
        let calls = reply.message.tool_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!((calls[0].name, calls[1].name), ("a", "b"));
        assert_ne!(calls[0].id, calls[1].id);
        let step: ScriptStep =
            serde_json::from_str(r#"{"type":"tools","calls":[{"name":"a","arguments":{}}]}"#)
                .unwrap();
        assert!(matches!(step, ScriptStep::Tools { calls } if calls.len() == 1));
    }

    #[tokio::test]
    async fn scripted_provider_is_deterministic() {
        let provider = ScriptedProvider::new(vec![
            ScriptStep::Tool {
                name: "read_file".into(),
                arguments: serde_json::json!({"path": "a.rs"}),
            },
            ScriptStep::Text { text: "done".into() },
        ]);
        let first = provider.generate(request("")).await.unwrap();
        assert!(matches!(first.message.blocks[0], ContentBlock::ToolCall { .. }));
        let second = provider.generate(request("")).await.unwrap();
        assert_eq!(second.message.plain_text(), "done");
        assert_eq!(provider.calls(), 2);
    }

    #[tokio::test]
    async fn openai_streaming_tool_call_roundtrip() {
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"prompt_tokens_details\":{\"cached_tokens\":1}}}\n\n",
            "data: [DONE]\n\n",
        );
        let url = serve(body, 200).await;
        let provider = HttpProvider::openai(url);
        let response = provider.generate(request("sk-test-secret")).await.unwrap();
        assert!(response.message.plain_text().contains("Hello"));
        let calls = response.message.tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(response.usage.input_tokens, Some(3));
        assert_eq!(response.usage.cached_tokens, Some(1));
        assert!(!format!("{response:?}").contains("sk-test-secret"));
    }

    #[tokio::test]
    async fn retries_a_single_429() {
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
        let url = serve_sequence(vec![(429, "slow"), (200, body)]).await;
        let provider = HttpProvider::openai(url);
        let response = provider.generate(request("secret-key")).await.unwrap();
        assert!(response.message.plain_text().contains("ok"));
    }

    #[tokio::test]
    async fn a_character_split_across_two_writes_arrives_whole() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"caf\u{e9} na\u{ef}ve\"}}]}\n\ndata: [DONE]\n\n";
        let bytes = body.as_bytes().to_vec();
        // The cut is between the two bytes of the first accented letter.
        let cut = body.find('\u{e9}').unwrap() + 1;
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let header =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            socket.write_all(header.as_bytes()).await.unwrap();
            socket.write_all(&bytes[..cut]).await.unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            socket.write_all(&bytes[cut..]).await.unwrap();
        });
        let provider = HttpProvider::openai(format!("http://{addr}/v1"));
        let response = provider.generate(request("k")).await.unwrap();
        assert_eq!(response.message.plain_text(), "caf\u{e9} na\u{ef}ve");
    }

    #[tokio::test]
    async fn timeout_is_reported_without_the_key() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let provider = HttpProvider::openai(format!("http://{addr}/v1"));
        let mut req = request("super-secret-key");
        req.timeout = Duration::from_millis(200);
        let error = provider.generate(req).await.unwrap_err();
        let text = error.to_string();
        assert!(!text.contains("super-secret-key"));
        assert!(text.contains("provider") || text.contains("timeout") || text.contains("error"));
    }

    #[tokio::test]
    async fn anthropic_sse_roundtrip() {
        let body = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":4,\"cache_read_input_tokens\":1}}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n",
            "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"read_file\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}\n\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n",
        );
        let url = serve(body, 200).await;
        let provider = HttpProvider::anthropic(url);
        let response = provider.generate(request("ant-key")).await.unwrap();
        assert!(response.message.plain_text().contains("Hi"));
        assert_eq!(response.message.tool_calls()[0].name, "read_file");
        assert_eq!(response.usage.cached_tokens, Some(1));
        assert_eq!(response.usage.output_tokens, Some(2));
    }

    async fn serve(body: &'static str, status: u16) -> String {
        serve_sequence(vec![(status, body)]).await
    }

    async fn serve_sequence(responses: Vec<(u16, &'static str)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for (status, body) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                let header = format!("HTTP/1.1 {status} OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(body.as_bytes()).await;
            }
        });
        format!("http://{addr}/v1")
    }

    #[test]
    fn the_messages_request_carries_the_output_cap_and_never_a_non_object_tool_input() {
        let mut req = request("k");
        req.max_output_tokens = 6000;
        req.messages.push(Message {
            role: Role::Assistant,
            blocks: vec![beast_kernel::ContentBlock::ToolCall {
                id: "t1".into(),
                name: "write_file".into(),
                arguments: serde_json::json!("{\"path\": \"a.txt\", \"cont"),
            }],
        });
        let body = super::anthropic_body(&req);
        assert_eq!(body["max_tokens"], 6000);
        assert_eq!(body["messages"][1]["content"][0]["input"], serde_json::json!({}));
    }
}
