use beast_kernel::{ContentBlock, Message, Role};
use std::collections::BTreeMap;

use crate::{GenerateResponse, TokenUsage, TRUNCATED};

/// The message of an error a provider sent in place of, or in the middle
/// of, a reply: `{"error": ...}` or `{"type": "error", "error": ...}`.
/// `None` for any other event.
fn provider_error(value: &serde_json::Value) -> Option<String> {
    let error = value.get("error").filter(|error| !error.is_null())?;
    let message = error
        .get("message")
        .and_then(|item| item.as_str())
        .or_else(|| error.as_str())
        .map_or_else(|| error.to_string(), str::to_string);
    let kind = error.get("type").and_then(|item| item.as_str()).unwrap_or("error");
    Some(format!("provider sent an error: {kind}: {message}"))
}

/// The error in a body that is one JSON object and not a stream.
fn body_error(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    provider_error(&serde_json::from_str(trimmed).ok()?)
}

pub fn parse_openai_sse(body: &str) -> Result<GenerateResponse, String> {
    if let Some(error) = body_error(body) {
        return Err(error);
    }
    if let Some(response) = parse_openai_json_body(body) {
        return response;
    }
    let mut text = String::new();
    let mut tools: BTreeMap<u64, (String, String, String)> = BTreeMap::new();
    let mut usage = TokenUsage::default();
    let mut events = Vec::new();
    for block in body.split("\n\n") {
        for line in block.lines() {
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data.is_empty() || data == "[DONE]" {
                events.push("done".into());
                continue;
            }
            let value: serde_json::Value =
                serde_json::from_str(data).map_err(|error| error.to_string())?;
            // An error after part of a reply: the part is not the reply.
            if let Some(error) = provider_error(&value) {
                return Err(error);
            }
            capture_openai_usage(&value, &mut usage);
            let Some(choice) = value.pointer("/choices/0") else {
                continue;
            };
            if choice.get("finish_reason").and_then(|item| item.as_str()) == Some("length") {
                events.push(TRUNCATED.into());
            }
            let delta = choice.get("delta").or_else(|| choice.get("message"));
            if let Some(delta) = delta {
                if let Some(chunk) = delta.get("content").and_then(|item| item.as_str()) {
                    text.push_str(chunk);
                    events.push("text_delta".into());
                }
                if let Some(calls) = delta.get("tool_calls").and_then(|item| item.as_array()) {
                    for call in calls {
                        let id = call.get("id").and_then(|item| item.as_str());
                        // Without an index, a new id starts a new call and a
                        // fragment with no id continues the last one.
                        let index = call
                            .get("index")
                            .and_then(|item| item.as_u64())
                            .unwrap_or_else(|| match (tools.last_key_value(), id) {
                                (Some((last, entry)), Some(id)) if entry.0 != id => last + 1,
                                (Some((last, _)), _) => *last,
                                (None, _) => 0,
                            });
                        let entry = tools.entry(index).or_default();
                        if let Some(id) = call.get("id").and_then(|item| item.as_str()) {
                            entry.0 = id.to_string();
                        }
                        if let Some(name) =
                            call.pointer("/function/name").and_then(|item| item.as_str())
                        {
                            entry.1 = name.to_string();
                        }
                        if let Some(args) =
                            call.pointer("/function/arguments").and_then(|item| item.as_str())
                        {
                            entry.2.push_str(args);
                        }
                        events.push("tool_call_delta".into());
                    }
                }
            }
        }
    }
    Ok(finish(text, tools, usage, events))
}

fn parse_openai_json_body(body: &str) -> Option<Result<GenerateResponse, String>> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    value.get("choices")?;
    let mut usage = TokenUsage::default();
    capture_openai_usage(&value, &mut usage);
    let message = value.pointer("/choices/0/message").cloned()?;
    let text = message.get("content").and_then(|item| item.as_str()).unwrap_or("").to_string();
    let mut tools = BTreeMap::new();
    if let Some(calls) = message.get("tool_calls").and_then(|item| item.as_array()) {
        for (index, call) in calls.iter().enumerate() {
            tools.insert(
                index as u64,
                (
                    call.get("id").and_then(|item| item.as_str()).unwrap_or("").to_string(),
                    call.pointer("/function/name")
                        .and_then(|item| item.as_str())
                        .unwrap_or("")
                        .to_string(),
                    call.pointer("/function/arguments")
                        .and_then(|item| item.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
            );
        }
    }
    let mut events = vec!["json_body".to_string()];
    if value.pointer("/choices/0/finish_reason").and_then(|item| item.as_str()) == Some("length") {
        events.push(TRUNCATED.into());
    }
    Some(Ok(finish(text, tools, usage, events)))
}

fn capture_openai_usage(value: &serde_json::Value, usage: &mut TokenUsage) {
    if let Some(prompt) = value.pointer("/usage/prompt_tokens").and_then(|item| item.as_u64()) {
        usage.input_tokens = Some(prompt);
    }
    if let Some(completion) =
        value.pointer("/usage/completion_tokens").and_then(|item| item.as_u64())
    {
        usage.output_tokens = Some(completion);
    }
    if let Some(cached) =
        value.pointer("/usage/prompt_tokens_details/cached_tokens").and_then(|item| item.as_u64())
    {
        usage.cached_tokens = Some(cached);
    }
}

/// One block of an Anthropic reply, in the order the stream sent it.
enum Segment {
    Text(String),
    Tool { id: String, name: String, arguments: String },
    Thinking { thinking: String, signature: String },
    Redacted(String),
}

/// A non-streamed Messages reply: one JSON object with a `content` array.
fn parse_anthropic_json_body(body: &str) -> Option<GenerateResponse> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let content = value.get("content")?.as_array()?;
    let text = |item: &serde_json::Value, key: &str| {
        item.get(key).and_then(|part| part.as_str()).unwrap_or("").to_string()
    };
    let mut segments = Vec::new();
    for item in content {
        match item.get("type").and_then(|kind| kind.as_str()) {
            Some("text") => segments.push(Segment::Text(text(item, "text"))),
            Some("tool_use") => segments.push(Segment::Tool {
                id: text(item, "id"),
                name: text(item, "name"),
                arguments: item.get("input").map(|input| input.to_string()).unwrap_or_default(),
            }),
            Some("thinking") => segments.push(Segment::Thinking {
                thinking: text(item, "thinking"),
                signature: text(item, "signature"),
            }),
            Some("redacted_thinking") => segments.push(Segment::Redacted(text(item, "data"))),
            _ => {}
        }
    }
    let count = |pointer: &str| value.pointer(pointer).and_then(|item| item.as_u64());
    let usage = TokenUsage {
        input_tokens: count("/usage/input_tokens"),
        output_tokens: count("/usage/output_tokens"),
        cached_tokens: count("/usage/cache_read_input_tokens"),
    };
    let mut events = vec!["json_body".to_string()];
    if value.get("stop_reason").and_then(|reason| reason.as_str()) == Some("max_tokens") {
        events.push(TRUNCATED.into());
    }
    Some(finish_segments(segments, usage, events))
}

pub fn parse_anthropic_sse(body: &str) -> Result<GenerateResponse, String> {
    if let Some(error) = body_error(body) {
        return Err(error);
    }
    if let Some(response) = parse_anthropic_json_body(body) {
        return Ok(response);
    }
    let mut segments: Vec<Segment> = Vec::new();
    let mut usage = TokenUsage::default();
    let mut events = Vec::new();
    for block in body.split("\n\n") {
        for line in block.lines() {
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let value: serde_json::Value = match serde_json::from_str(data.trim()) {
                Ok(value) => value,
                Err(_) => continue,
            };
            // `event: error` in the stream, for example `overloaded_error`.
            if let Some(error) = provider_error(&value) {
                return Err(error);
            }
            if let Some(input) =
                value.pointer("/message/usage/input_tokens").and_then(|item| item.as_u64())
            {
                usage.input_tokens = Some(input);
            }
            if let Some(cached) = value
                .pointer("/message/usage/cache_read_input_tokens")
                .and_then(|item| item.as_u64())
            {
                usage.cached_tokens = Some(cached);
            }
            if let Some(output) =
                value.pointer("/usage/output_tokens").and_then(|item| item.as_u64())
            {
                usage.output_tokens = Some(output);
            }
            if value.pointer("/delta/stop_reason").and_then(|item| item.as_str())
                == Some("max_tokens")
            {
                events.push(TRUNCATED.into());
            }
            let field = |pointer: &str| value.pointer(pointer).and_then(|item| item.as_str());
            match value.get("type").and_then(|item| item.as_str()) {
                Some("content_block_delta") => {
                    if let Some(chunk) = field("/delta/text") {
                        match segments.last_mut() {
                            Some(Segment::Text(text)) => text.push_str(chunk),
                            _ => segments.push(Segment::Text(chunk.to_string())),
                        }
                        events.push("text_delta".into());
                    }
                    if let Some(partial) = field("/delta/partial_json") {
                        if let Some(Segment::Tool { arguments, .. }) = segments.last_mut() {
                            arguments.push_str(partial);
                            events.push("tool_call_delta".into());
                        }
                    }
                    if let Some(chunk) = field("/delta/thinking") {
                        match segments.last_mut() {
                            Some(Segment::Thinking { thinking, .. }) => thinking.push_str(chunk),
                            _ => segments.push(Segment::Thinking {
                                thinking: chunk.to_string(),
                                signature: String::new(),
                            }),
                        }
                    }
                    if let Some(chunk) = field("/delta/signature") {
                        match segments.last_mut() {
                            Some(Segment::Thinking { signature, .. }) => signature.push_str(chunk),
                            _ => segments.push(Segment::Thinking {
                                thinking: String::new(),
                                signature: chunk.to_string(),
                            }),
                        }
                    }
                }
                Some("content_block_start") => match field("/content_block/type") {
                    Some("tool_use") => {
                        segments.push(Segment::Tool {
                            id: field("/content_block/id").unwrap_or("").to_string(),
                            name: field("/content_block/name").unwrap_or("").to_string(),
                            arguments: String::new(),
                        });
                        events.push("tool_use".into());
                    }
                    Some("thinking") => segments.push(Segment::Thinking {
                        thinking: field("/content_block/thinking").unwrap_or("").to_string(),
                        signature: field("/content_block/signature").unwrap_or("").to_string(),
                    }),
                    Some("redacted_thinking") => segments.push(Segment::Redacted(
                        field("/content_block/data").unwrap_or("").to_string(),
                    )),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    Ok(finish_segments(segments, usage, events))
}

/// The blocks of an Anthropic reply, in the order sent. Thinking blocks stay
/// where they were: the API wants them back in their original order.
fn finish_segments(
    segments: Vec<Segment>,
    usage: TokenUsage,
    events: Vec<String>,
) -> GenerateResponse {
    let mut blocks = Vec::new();
    for segment in segments {
        match segment {
            Segment::Text(text) if text.is_empty() => {}
            Segment::Text(text) => blocks.push(ContentBlock::Text { text }),
            Segment::Tool { id, name, arguments } => {
                // A tool that takes no input sends no argument text; that is `{}`.
                let parsed = if arguments.trim().is_empty() {
                    serde_json::json!({})
                } else {
                    serde_json::from_str(&arguments).unwrap_or(serde_json::Value::String(arguments))
                };
                blocks.push(ContentBlock::ToolCall { id, name, arguments: parsed });
            }
            Segment::Thinking { thinking, signature } => {
                blocks.push(ContentBlock::Thinking { thinking, signature });
            }
            Segment::Redacted(data) => blocks.push(ContentBlock::RedactedThinking { data }),
        }
    }
    if blocks.is_empty() {
        blocks.push(ContentBlock::Text { text: String::new() });
    }
    GenerateResponse { message: Message { role: Role::Assistant, blocks }, usage, events }
}

fn finish(
    text: String,
    tools: BTreeMap<u64, (String, String, String)>,
    usage: TokenUsage,
    events: Vec<String>,
) -> GenerateResponse {
    let mut blocks = Vec::new();
    if !text.is_empty() {
        blocks.push(ContentBlock::Text { text });
    }
    for (_index, (id, name, arguments)) in tools {
        // A tool that takes no input sends no argument text; that is `{}`.
        let parsed = if arguments.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&arguments).unwrap_or(serde_json::Value::String(arguments))
        };
        blocks.push(ContentBlock::ToolCall { id, name, arguments: parsed });
    }
    if blocks.is_empty() {
        blocks.push(ContentBlock::Text { text: String::new() });
    }
    GenerateResponse { message: Message { role: Role::Assistant, blocks }, usage, events }
}

#[cfg(test)]
mod tests {
    use super::parse_openai_sse;
    use beast_kernel::ContentBlock;

    #[test]
    fn an_error_from_the_provider_is_an_error_and_not_a_short_reply() {
        let anthropic = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"I will now\"}}\n\n\
event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n";
        let error = super::parse_anthropic_sse(anthropic).unwrap_err();
        assert!(error.contains("overloaded_error") && error.contains("Overloaded"), "{error}");

        let openai = "data: {\"choices\":[{\"delta\":{\"content\":\"par\"}}]}\n\n\
data: {\"error\":{\"message\":\"upstream overloaded\",\"code\":502}}\n\n";
        assert!(parse_openai_sse(openai).unwrap_err().contains("upstream overloaded"));

        let body = r#"{"error":{"message":"bad"}}"#;
        assert!(parse_openai_sse(body).unwrap_err().contains("bad"));
        assert!(super::parse_anthropic_sse(body).unwrap_err().contains("bad"));
        // A reply that only talks about an error is still a reply.
        let fine = "data: {\"choices\":[{\"delta\":{\"content\":\"the error was fixed\"}}]}\n\ndata: [DONE]\n\n";
        assert_eq!(parse_openai_sse(fine).unwrap().message.plain_text(), "the error was fixed");
    }

    #[test]
    fn two_calls_without_an_index_stay_two_and_no_input_is_an_empty_object() {
        let body = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[\
{\"id\":\"a\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a\\\"}\"}},\
{\"id\":\"b\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\"}}]}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"\\\"ls\\\"}\"}}]}}]}\n\n";
        let message = parse_openai_sse(body).unwrap().message;
        let calls = message.tool_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(*calls[0].arguments, serde_json::json!({"path": "a"}));
        assert_eq!(calls[1].name, "shell");
        assert_eq!(*calls[1].arguments, serde_json::json!({"command": "ls"}));

        let anthropic = "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"status\"}}\n\n\
data: {\"type\":\"content_block_delta\",\"delta\":{\"partial_json\":\"\"}}\n\n";
        let message = super::parse_anthropic_sse(anthropic).unwrap().message;
        let calls = message.tool_calls();
        assert_eq!(*calls[0].arguments, serde_json::json!({}));
    }

    #[test]
    fn non_stream_json_body_is_accepted() {
        let body = r#"{"choices":[{"message":{"content":"plain","tool_calls":[{"id":"1","function":{"name":"search","arguments":"{\"query\":\"x\"}"}}]}}],"usage":{"prompt_tokens":8,"completion_tokens":1}}"#;
        let parsed = parse_openai_sse(body).unwrap();
        assert!(parsed.message.plain_text().contains("plain"));
        assert_eq!(parsed.message.tool_calls()[0].name, "search");
        assert_eq!(parsed.usage.input_tokens, Some(8));
    }

    #[test]
    fn a_reply_stopped_at_the_output_limit_is_marked_truncated_by_each_parser() {
        let anthropic = "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"half\"}}\n\n\
                         data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":9}}\n\n";
        assert!(super::parse_anthropic_sse(anthropic).unwrap().truncated());
        let ended = anthropic.replace("max_tokens", "end_turn");
        assert!(!super::parse_anthropic_sse(&ended).unwrap().truncated());

        let stream = "data: {\"choices\":[{\"delta\":{\"content\":\"half\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n";
        assert!(parse_openai_sse(stream).unwrap().truncated());
        let body = r#"{"choices":[{"message":{"content":"half"},"finish_reason":"length"}]}"#;
        assert!(parse_openai_sse(body).unwrap().truncated());
        let whole = r#"{"choices":[{"message":{"content":"all"},"finish_reason":"stop"}]}"#;
        assert!(!parse_openai_sse(whole).unwrap().truncated());
    }

    #[test]
    fn a_non_streamed_messages_reply_is_read_with_its_tool_use_and_usage() {
        let body = r#"{"id":"msg_1","type":"message","role":"assistant","content":[
            {"type":"text","text":"Reading."},
            {"type":"tool_use","id":"t1","name":"structured_output","input":{"n":7}}],
            "stop_reason":"tool_use",
            "usage":{"input_tokens":12,"cache_read_input_tokens":5,"output_tokens":3}}"#;
        let reply = super::parse_anthropic_sse(body).unwrap();
        assert_eq!(reply.message.plain_text(), "Reading.");
        assert_eq!(*reply.message.tool_calls()[0].arguments, serde_json::json!({"n": 7}));
        assert_eq!(reply.usage.input_tokens, Some(12));
        assert_eq!(reply.usage.cached_tokens, Some(5));
        assert_eq!(reply.usage.output_tokens, Some(3));
        assert!(!reply.truncated());
        let cut = body.replace("\"stop_reason\":\"tool_use\"", "\"stop_reason\":\"max_tokens\"");
        assert!(super::parse_anthropic_sse(&cut).unwrap().truncated());
    }

    fn sse(events: &[&str]) -> String {
        events.iter().map(|data| format!("data: {data}\n\n")).collect()
    }

    #[test]
    fn anthropic_thinking_blocks_are_kept_whole_and_in_stream_order() {
        let body = sse(&[
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Let me "}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"look."}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EosnCkYICxIM"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Reading it."}}"#,
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"read_file"}}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"a.rs\"}"}}"#,
            r#"{"type":"content_block_start","index":3,"content_block":{"type":"redacted_thinking","data":"ENCRYPTED"}}"#,
            r#"{"type":"content_block_start","index":4,"content_block":{"type":"tool_use","id":"t2","name":"status"}}"#,
        ]);
        let reply = super::parse_anthropic_sse(&body).unwrap();
        assert_eq!(
            reply.message.blocks,
            vec![
                ContentBlock::Thinking {
                    thinking: "Let me look.".into(),
                    signature: "EosnCkYICxIM".into()
                },
                ContentBlock::Text { text: "Reading it.".into() },
                ContentBlock::ToolCall {
                    id: "t1".into(),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a.rs"}),
                },
                ContentBlock::RedactedThinking { data: "ENCRYPTED".into() },
                ContentBlock::ToolCall {
                    id: "t2".into(),
                    name: "status".into(),
                    arguments: serde_json::json!({}),
                },
            ]
        );
        // The reply's own text is still only the text.
        assert_eq!(reply.message.plain_text(), "Reading it.");
    }

    #[test]
    fn anthropic_thinking_with_the_text_omitted_still_carries_its_signature() {
        let body = sse(&[
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"SIG"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Done."}}"#,
        ]);
        let reply = super::parse_anthropic_sse(&body).unwrap();
        assert_eq!(
            reply.message.blocks[0],
            ContentBlock::Thinking { thinking: String::new(), signature: "SIG".into() }
        );
        assert_eq!(reply.message.blocks.len(), 2);
    }
}
