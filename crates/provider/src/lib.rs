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
use std::sync::atomic::{AtomicU32, Ordering};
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
    provider_presets, require_provider, require_window, route, route_named, route_nonzero_window,
    route_under_ceiling, ModelCard, ModelStat, ProviderPreset, RouteDecision, RouteRequest,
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

#[derive(Clone)]
pub struct GenerateRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub api_key: String,
    pub timeout: Duration,
    pub on_delta: Option<DeltaHandler>,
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScriptStep {
    Text { text: String },
    Tool { name: String, arguments: serde_json::Value },
    Fail { message: String },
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
            let response = builder.send().await.map_err(|error| {
                BeastError::Provider(scrub(&error.to_string(), &request.api_key))
            })?;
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
            let mut collected = String::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|error| {
                    BeastError::Provider(scrub(&error.to_string(), &request.api_key))
                })?;
                collected.push_str(&String::from_utf8_lossy(&chunk));
            }
            let parsed = match self.protocol {
                Protocol::OpenAiChat => parse_openai_sse(&collected),
                Protocol::AnthropicMessages => parse_anthropic_sse(&collected),
            }
            .map_err(BeastError::Provider)?;
            if let Some(callback) = &request.on_delta {
                if let Some(text) = parsed.message.blocks.iter().find_map(|block| match block {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                }) {
                    callback(text);
                }
            }
            return Ok(parsed);
        }
    }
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

fn anthropic_body(request: &GenerateRequest) -> serde_json::Value {
    let system = request
        .messages
        .iter()
        .filter(|message| message.role == Role::System)
        .map(Message::plain_text)
        .collect::<Vec<_>>()
        .join("\n\n");
    let messages: Vec<_> = request
        .messages
        .iter()
        .filter(|message| message.role != Role::System)
        .map(|message| {
            let role = if message.role == Role::Assistant { "assistant" } else { "user" };
            serde_json::json!({"role": role, "content": message.plain_text()})
        })
        .collect();
    serde_json::json!({
        "model": request.model,
        "max_tokens": 1024,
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
        GenerateRequest, HttpProvider, ModelProvider, ScriptStep, ScriptedProvider, ToolSpec,
    };
    use beast_kernel::{ContentBlock, Message, Role};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
        }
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
}
