//! The adapters against a local mock HTTP server.
//!
//! Each test starts a listener on 127.0.0.1:0, sends a request through a real
//! `HttpProvider`, and checks the exact request the server received and how the
//! recorded-shape reply was read. The reply shapes are written from the
//! providers' documentation. Nothing here has touched a live endpoint.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use beast_kernel::{ContentBlock, Message, Role};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{
    generate_structured, Capabilities, GenerateRequest, HttpProvider, ImagePart, ModelProvider,
    ResponseSchema, ToolSpec,
};

#[derive(Clone, Debug)]
struct Captured {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

type Log = Arc<Mutex<Vec<Captured>>>;

/// Serve one canned reply per request, in order, and log what arrived.
async fn mock(replies: Vec<(u16, &'static str, String)>) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Log = Arc::default();
    let seen = log.clone();
    tokio::spawn(async move {
        for (status, content_type, body) in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let (head, mut rest) = loop {
                let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut chunk))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0, "the client closed before sending a whole request");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(at) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                    break (String::from_utf8_lossy(&buf[..at]).to_string(), buf.split_off(at + 4));
                }
            };
            let mut lines = head.lines();
            let path = lines.next().unwrap().split(' ').nth(1).unwrap().to_string();
            let headers: HashMap<String, String> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
                .collect();
            let length: usize =
                headers.get("content-length").map_or(0, |value| value.parse().unwrap());
            while rest.len() < length {
                let n = socket.read(&mut chunk).await.unwrap();
                rest.extend_from_slice(&chunk[..n]);
            }
            seen.lock().unwrap().push(Captured {
                path,
                headers,
                body: serde_json::from_slice(&rest).unwrap(),
            });
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), log)
}

fn sse(lines: &[&str]) -> (u16, &'static str, String) {
    (200, "text/event-stream", lines.iter().map(|line| format!("data: {line}\n\n")).collect())
}

fn json_reply(body: &str) -> (u16, &'static str, String) {
    (200, "application/json", body.to_string())
}

fn caps(vision: Option<bool>, structured: Option<bool>) -> Capabilities {
    Capabilities {
        tools: true,
        streaming: true,
        structured_output: structured,
        vision,
        max_context: 100_000,
    }
}

fn png() -> ImagePart {
    ImagePart::from_base64("image/png", "iVBORw0KGgo=").unwrap()
}

fn answer_schema() -> ResponseSchema {
    ResponseSchema::new(
        "answer",
        json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"], "additionalProperties": false}),
    )
}

fn request(model: &str, capabilities: Capabilities) -> GenerateRequest {
    GenerateRequest {
        model: model.into(),
        messages: vec![
            Message::text(Role::System, "You are exact."),
            Message::text(Role::User, "what number is in the picture?"),
        ],
        api_key: "key-123".into(),
        timeout: Duration::from_secs(5),
        max_output_tokens: 256,
        capabilities: Some(capabilities),
        ..GenerateRequest::default()
    }
}

fn read_tool() -> ToolSpec {
    ToolSpec {
        name: "read_file".into(),
        description: "read a file".into(),
        parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}),
    }
}

// ---- OpenAI-compatible -------------------------------------------------------

#[tokio::test]
async fn openai_sends_response_format_and_a_data_url_image_and_reads_the_json() {
    let (base, log) = mock(vec![sse(&[
        r#"{"choices":[{"delta":{"content":"{\"n\":"}}]}"#,
        r#"{"choices":[{"delta":{"content":" 42}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":30,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":8}}}"#,
        "[DONE]",
    ])])
    .await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("gpt-test", caps(Some(true), Some(true)));
    asked.response_schema = Some(ResponseSchema { strict: true, ..answer_schema() });
    asked.images = vec![png()];
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert_eq!(reply.value, json!({"n": 42}));
    assert_eq!(reply.mode.as_deref(), Some("native"));
    assert!(!reply.repaired);
    assert_eq!(reply.usage.input_tokens, Some(30));
    assert_eq!(reply.usage.cached_tokens, Some(8));

    let seen = log.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/chat/completions");
    assert_eq!(seen[0].headers["authorization"], "Bearer key-123");
    assert_eq!(
        seen[0].body,
        json!({
            "model": "gpt-test",
            "stream": true,
            "stream_options": {"include_usage": true},
            "messages": [
                {"role": "system", "content": "You are exact."},
                {"role": "user", "content": [
                    {"type": "text", "text": "what number is in the picture?"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}},
                ]},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "answer", "strict": true, "schema": answer_schema().schema},
            },
        })
    );
}

#[tokio::test]
async fn openai_without_a_declared_capability_asks_in_the_system_text_and_says_so() {
    let (base, log) = mock(vec![json_reply(
        r#"{"choices":[{"message":{"content":"```json\n{\"n\": 3}\n```"},"finish_reason":"stop"}]}"#,
    )])
    .await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("gpt-test", caps(None, None));
    asked.response_schema = Some(answer_schema());
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert_eq!(reply.value, json!({"n": 3}));
    assert_eq!(reply.mode.as_deref(), Some("text_instruction"));
    assert!(reply
        .notes
        .iter()
        .any(|note| note.contains("does not declare native structured output")));

    let body = log.lock().unwrap()[0].body.clone();
    assert!(body.get("response_format").is_none(), "{body}");
    let system = body["messages"][1]["content"].as_str().unwrap();
    assert!(system.contains("JSON Schema") && system.contains("\"additionalProperties\": false"));
    // The original system text and user text are untouched, and no `tools` key
    // is sent when there are no tools.
    assert_eq!(body["messages"][0]["content"], "You are exact.");
    assert_eq!(body["messages"][2]["content"], "what number is in the picture?");
    assert!(body.get("tools").is_none());
}

#[tokio::test]
async fn a_bad_reply_gets_one_repair_through_the_same_adapter_and_the_repair_carries_the_problem() {
    let (base, log) = mock(vec![
        sse(&[r#"{"choices":[{"delta":{"content":"{\"n\": \"forty-two\"}"}}]}"#, "[DONE]"]),
        sse(&[r#"{"choices":[{"delta":{"content":"{\"n\": 42}"}}]}"#, "[DONE]"]),
    ])
    .await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("gpt-test", caps(None, Some(true)));
    asked.response_schema = Some(answer_schema());
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert!(reply.repaired);
    assert_eq!(reply.value, json!({"n": 42}));

    let seen = log.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let repair = seen[1].body["messages"].as_array().unwrap().clone();
    assert_eq!(repair.len(), 4);
    assert_eq!(repair[2], json!({"role": "assistant", "content": "{\"n\": \"forty-two\"}"}));
    let said = repair[3]["content"].as_str().unwrap();
    assert!(said.contains("$/n: expected integer, found string"), "{said}");
    // The repair goes out in the same shape: native format again.
    assert_eq!(seen[1].body["response_format"], seen[0].body["response_format"]);
}

#[tokio::test]
async fn two_bad_replies_are_an_error_after_exactly_two_requests() {
    let (base, log) = mock(vec![
        sse(&[r#"{"choices":[{"delta":{"content":"nope"}}]}"#]),
        sse(&[r#"{"choices":[{"delta":{"content":"{\"n\": 1.5}"}}]}"#]),
    ])
    .await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("gpt-test", caps(None, None));
    asked.response_schema = Some(answer_schema());
    let error = generate_structured(&provider, asked).await.unwrap_err().to_string();
    assert!(error.contains("after one repair"), "{error}");
    assert_eq!(log.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_card_that_cannot_stream_gets_a_non_streamed_request() {
    let (base, log) = mock(vec![json_reply(r#"{"choices":[{"message":{"content":"hi"}}]}"#)]).await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("gpt-test", Capabilities { streaming: false, ..caps(None, None) });
    asked.tools = vec![read_tool()];
    let reply = provider.generate(asked).await.unwrap();
    assert_eq!(reply.message.plain_text(), "hi");
    assert!(reply.events.iter().any(|event| event.contains("cannot stream")));
    let body = log.lock().unwrap()[0].body.clone();
    assert_eq!(body["stream"], false);
    assert!(body.get("stream_options").is_none());
    assert_eq!(body["tools"][0]["function"]["name"], "read_file");
}

// ---- refusals before sending ------------------------------------------------

#[tokio::test]
async fn a_request_the_card_cannot_take_is_refused_before_any_connection_is_made() {
    let (base, log) = mock(vec![json_reply("{}"), json_reply("{}"), json_reply("{}")]).await;
    for provider in [
        HttpProvider::openai(format!("{base}/v1")),
        HttpProvider::anthropic(base.clone()),
        HttpProvider::gemini(base.clone()),
    ] {
        // An image to a card that does not declare vision.
        let mut asked = request("m", caps(None, None));
        asked.images = vec![png()];
        let error = provider.generate(asked).await.unwrap_err().to_string();
        assert!(error.contains("does not declare vision input"), "{error}");
        // An image to a card that says no.
        let mut asked = request("m", caps(Some(false), None));
        asked.images = vec![png()];
        assert!(provider.generate(asked).await.unwrap_err().to_string().contains("no image input"));
        // Tools to a card that cannot call them.
        let mut asked = request("m", Capabilities { tools: false, ..caps(None, None) });
        asked.tools = vec![read_tool()];
        assert!(provider
            .generate(asked)
            .await
            .unwrap_err()
            .to_string()
            .contains("cannot call tools"));
        // More than the window.
        let mut asked = request("m", Capabilities { max_context: 20, ..caps(None, None) });
        asked.messages.push(Message::text(Role::User, "x".repeat(2_000)));
        assert!(provider
            .generate(asked)
            .await
            .unwrap_err()
            .to_string()
            .contains("context window is 20"));
    }
    assert!(log.lock().unwrap().is_empty(), "something was sent: {:?}", log.lock().unwrap());
}

#[tokio::test]
async fn an_image_with_no_card_at_all_is_refused_too() {
    let (base, log) = mock(vec![json_reply("{}")]).await;
    let provider = HttpProvider::openai(format!("{base}/v1"));
    let mut asked = request("m", caps(Some(true), None));
    asked.capabilities = None;
    asked.images = vec![png()];
    assert!(provider.generate(asked).await.is_err());
    assert!(log.lock().unwrap().is_empty());
}

// ---- Anthropic ---------------------------------------------------------------

#[tokio::test]
async fn anthropic_forces_one_tool_for_a_structured_reply_and_sends_the_image_block() {
    let (base, log) = mock(vec![sse(&[
        r#"{"type":"message_start","message":{"usage":{"input_tokens":50,"cache_read_input_tokens":20}}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"structured_output"}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"n\":"}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":" 9}"}}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}"#,
    ])])
    .await;
    let provider = HttpProvider::anthropic(base);
    let mut asked = request("claude-test", caps(Some(true), Some(true)));
    asked.response_schema = Some(answer_schema());
    asked.images = vec![png()];
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert_eq!(reply.value, json!({"n": 9}));
    assert_eq!(reply.mode.as_deref(), Some("tool_call"));
    assert_eq!(reply.usage.cached_tokens, Some(20));
    assert_eq!(reply.usage.output_tokens, Some(7));

    let seen = log.lock().unwrap();
    assert_eq!(seen[0].path, "/v1/messages");
    assert_eq!(seen[0].headers["x-api-key"], "key-123");
    assert_eq!(seen[0].headers["anthropic-version"], "2023-06-01");
    assert_eq!(
        seen[0].body,
        json!({
            "model": "claude-test",
            "max_tokens": 256,
            "stream": true,
            "system": "You are exact.",
            "messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
                {"type": "text", "text": "what number is in the picture?"},
            ]}],
            "tools": [{
                "name": "structured_output",
                "description": "Return the final answer as this input. Schema name: answer",
                "input_schema": answer_schema().schema,
            }],
            "tool_choice": {"type": "tool", "name": "structured_output"},
        })
    );
}

#[tokio::test]
async fn anthropic_with_its_own_tools_keeps_them_callable_and_asks_for_the_schema_in_text() {
    let (base, log) = mock(vec![json_reply(
        r#"{"type":"message","content":[{"type":"text","text":"{\"n\": 5}"}],"stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":4}}"#,
    )])
    .await;
    let provider = HttpProvider::anthropic(base);
    let mut asked =
        request("claude-test", Capabilities { streaming: false, ..caps(None, Some(true)) });
    asked.response_schema = Some(answer_schema());
    asked.tools = vec![read_tool()];
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert_eq!(reply.value, json!({"n": 5}));
    assert_eq!(reply.mode.as_deref(), Some("text_instruction"));
    assert!(reply.notes.iter().any(|note| note.contains("stop the request's own tools")));
    assert_eq!(reply.usage.input_tokens, Some(9));

    let body = log.lock().unwrap()[0].body.clone();
    assert!(body.get("tool_choice").is_none());
    assert_eq!(body["stream"], false);
    assert_eq!(body["tools"].as_array().unwrap().len(), 1);
    assert_eq!(body["tools"][0]["name"], "read_file");
    assert!(body["system"].as_str().unwrap().contains("JSON Schema"));
}

// ---- Gemini ------------------------------------------------------------------

#[tokio::test]
async fn gemini_sends_the_documented_request_and_maps_usage_into_the_existing_fields() {
    let (base, log) = mock(vec![sse(&[
        r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"{\"n\":"}]}}]}"#,
        r#"{"candidates":[{"content":{"role":"model","parts":[{"text":" 11}"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":40,"cachedContentTokenCount":16,"candidatesTokenCount":6,"thoughtsTokenCount":4,"totalTokenCount":50}}"#,
    ])])
    .await;
    let provider = HttpProvider::gemini(base);
    let mut asked = request("gemini-test", caps(Some(true), Some(true)));
    asked.response_schema = Some(answer_schema());
    asked.images = vec![png()];
    let reply = generate_structured(&provider, asked).await.unwrap();
    assert_eq!(reply.value, json!({"n": 11}));
    assert_eq!(reply.mode.as_deref(), Some("native"));
    assert_eq!(reply.usage.input_tokens, Some(40));
    assert_eq!(reply.usage.cached_tokens, Some(16));
    assert_eq!(reply.usage.output_tokens, Some(10));

    let seen = log.lock().unwrap();
    assert_eq!(seen[0].path, "/v1beta/models/gemini-test:streamGenerateContent?alt=sse");
    assert_eq!(seen[0].headers["x-goog-api-key"], "key-123");
    assert!(!seen[0].headers.contains_key("authorization"));
    assert_eq!(
        seen[0].body,
        json!({
            "contents": [{"role": "user", "parts": [
                {"inlineData": {"mimeType": "image/png", "data": "iVBORw0KGgo="}},
                {"text": "what number is in the picture?"},
            ]}],
            "systemInstruction": {"parts": [{"text": "You are exact."}]},
            "generationConfig": {
                "maxOutputTokens": 256,
                "responseMimeType": "application/json",
                "responseJsonSchema": answer_schema().schema,
            },
        })
    );
}

#[tokio::test]
async fn gemini_function_calling_round_trips_with_the_thought_signature() {
    let (base, log) = mock(vec![
        json_reply(
            r#"{"candidates":[{"content":{"role":"model","parts":[
                {"functionCall":{"name":"read_file","args":{"path":"a.rs"}},"thoughtSignature":"SIG-A"}
            ]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":3}}"#,
        ),
        json_reply(r#"{"candidates":[{"content":{"parts":[{"text":"done"}]},"finishReason":"STOP"}]}"#),
    ])
    .await;
    let provider = HttpProvider::gemini(base);
    let mut first = request("gemini-test", Capabilities { streaming: false, ..caps(None, None) });
    first.tools = vec![read_tool()];
    let reply = provider.generate(first.clone()).await.unwrap();
    let calls = reply.message.tool_calls();
    assert_eq!((calls.len(), calls[0].name), (1, "read_file"));
    assert_eq!(*calls[0].arguments, json!({"path": "a.rs"}));
    let id = calls[0].id.to_string();

    // The next request carries the call (with its signature) and the result.
    let mut second = first;
    second.messages.push(reply.message.clone());
    second.messages.push(Message {
        role: Role::Tool,
        blocks: vec![ContentBlock::ToolResult {
            id,
            name: "read_file".into(),
            output: "fn a() {}".into(),
            is_error: false,
        }],
    });
    let done = provider.generate(second).await.unwrap();
    assert_eq!(done.message.plain_text(), "done");

    let seen = log.lock().unwrap();
    assert_eq!(seen[0].path, "/v1beta/models/gemini-test:generateContent");
    assert_eq!(seen[0].body["tools"][0]["functionDeclarations"][0]["name"], "read_file");
    assert_eq!(
        seen[1].body["contents"][1],
        json!({"role": "model", "parts": [{
            "functionCall": {"name": "read_file", "args": {"path": "a.rs"}},
            "thoughtSignature": "SIG-A",
        }]})
    );
    assert_eq!(
        seen[1].body["contents"][2],
        json!({"role": "user", "parts": [{"functionResponse": {
            "name": "read_file", "response": {"result": "fn a() {}"},
        }}]})
    );
}

#[tokio::test]
async fn gemini_errors_and_a_bad_model_name_are_clear_and_the_key_is_not_in_them() {
    let (base, log) = mock(vec![(
        400,
        "application/json",
        r#"{"error":{"code":400,"message":"key-123 is not valid","status":"INVALID_ARGUMENT"}}"#
            .into(),
    )])
    .await;
    let provider = HttpProvider::gemini(base);
    let error =
        provider.generate(request("gemini-test", caps(None, None))).await.unwrap_err().to_string();
    assert!(error.contains("400") && error.contains("is not valid"), "{error}");
    assert!(!error.contains("key-123"), "{error}");
    let before = log.lock().unwrap().len();
    let error = provider.generate(request("../evil?x=1", caps(None, None))).await.unwrap_err();
    assert!(error.to_string().contains("not a Gemini model name"), "{error}");
    assert_eq!(log.lock().unwrap().len(), before);
}

#[tokio::test]
async fn a_card_selects_the_adapter() {
    use crate::{builtin_registry, AdapterKind};
    let mut card = builtin_registry().remove(0);
    card.provider = "someone".into();
    assert_eq!(card.adapter_kind(), AdapterKind::OpenAiChat);
    card.adapter = Some(AdapterKind::GeminiGenerateContent);
    let (base, log) =
        mock(vec![json_reply(r#"{"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}"#)]).await;
    let provider = HttpProvider::for_adapter(card.adapter_kind(), &card.provider, Some(&base));
    let mut asked = request("gem-x", card.capabilities());
    asked.capabilities = Some(Capabilities { streaming: false, ..card.capabilities() });
    assert_eq!(provider.generate(asked).await.unwrap().message.plain_text(), "ok");
    assert!(log.lock().unwrap()[0].path.contains(":generateContent"));
    // Cards parse the adapter from a registry overlay.
    let cards = crate::load_registry(Some(
        "[[models]]\nid = \"g\"\nprovider = \"gemini\"\nadapter = \"gemini_generate_content\"\ncontext_window = 1000\ninput_cost_per_mtok_micros = 0\noutput_cost_per_mtok_micros = 0\nsupports_tools = true\nsupports_streaming = true\nlocal = false\ntier = \"fast\"\nverified_limits = false\nsupports_vision = true\n",
    ))
    .unwrap();
    let parsed = cards.iter().find(|card| card.id == "g").unwrap();
    assert_eq!(parsed.adapter, Some(AdapterKind::GeminiGenerateContent));
    assert_eq!(parsed.capabilities().vision, Some(true));
    assert_eq!(parsed.capabilities().structured_output, None);
}
