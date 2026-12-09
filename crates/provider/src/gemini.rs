//! The Gemini `generateContent` adapter: request body, endpoint, and reply.
//!
//! Shapes follow Google's documented REST API (camelCase JSON): a
//! `systemInstruction`, `contents` of `parts` (`text`, `inlineData`,
//! `functionCall`, `functionResponse`), `tools[].functionDeclarations`, and a
//! `generationConfig`. The reply is `candidates[].content.parts[]` and
//! `usageMetadata`. None of this has been sent to the live service.

use beast_kernel::{ContentBlock, Message, Role};
use serde_json::{json, Value};

use crate::capability::{Negotiated, StructuredMode};
use crate::{GenerateRequest, GenerateResponse, TokenUsage, TRUNCATED};

/// The id given to a function call that came back with none. A reply to such a
/// call is sent without an id.
const MADE_UP_ID: &str = "gemini-call-";

/// The documented endpoint for `model`. Only the model name is put in the
/// path, and only characters a model name has are allowed, so a configured
/// value cannot reach another path.
pub(crate) fn endpoint(base_url: &str, model: &str, stream: bool) -> Result<String, String> {
    let name = model.strip_prefix("models/").unwrap_or(model);
    let valid = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Err(format!(
            "{model:?} is not a Gemini model name (letters, digits, '.', '-' and '_' only)"
        ));
    }
    let base = base_url.trim_end_matches('/');
    Ok(if stream {
        format!("{base}/v1beta/models/{name}:streamGenerateContent?alt=sse")
    } else {
        format!("{base}/v1beta/models/{name}:generateContent")
    })
}

/// The JSON request body, and what was changed to fit it to Gemini.
pub(crate) fn body(request: &GenerateRequest, plan: &Negotiated) -> (Value, Vec<String>) {
    let mut notes = Vec::new();
    let system = request
        .messages
        .iter()
        .filter(|message| message.role == Role::System)
        .map(Message::plain_text)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    let mut out = json!({ "contents": contents(request) });
    if !system.is_empty() {
        out["systemInstruction"] = json!({"parts": [{"text": system}]});
    }
    if !request.tools.is_empty() {
        let mut dropped = Vec::new();
        let declarations: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": openapi_subset(&tool.parameters, &mut dropped),
                })
            })
            .collect();
        out["tools"] = json!([{ "functionDeclarations": declarations }]);
        if !dropped.is_empty() {
            dropped.sort();
            dropped.dedup();
            notes.push(format!(
                "Gemini function parameters take only a subset of the OpenAPI schema: dropped the keyword(s) {} from the tool definitions (BEAST still checks each call against its own schema)",
                dropped.join(", ")
            ));
        }
    }
    let mut config = serde_json::Map::new();
    if request.max_output_tokens > 0 {
        config.insert("maxOutputTokens".into(), json!(request.max_output_tokens));
    }
    if let (Some(StructuredMode::Native), Some(schema)) =
        (plan.structured, &request.response_schema)
    {
        config.insert("responseMimeType".into(), json!("application/json"));
        config.insert("responseJsonSchema".into(), schema.schema.clone());
    }
    if !config.is_empty() {
        out["generationConfig"] = Value::Object(config);
    }
    (out, notes)
}

/// `contents`: user and model turns. A tool result is a user turn, and
/// consecutive turns of one role are merged so the results of one model turn
/// travel together.
fn contents(request: &GenerateRequest) -> Vec<Value> {
    let target = request.image_target();
    let mut turns: Vec<(&'static str, Vec<Value>)> = Vec::new();
    for (index, message) in request.messages.iter().enumerate() {
        if message.role == Role::System {
            continue;
        }
        let role = if message.role == Role::Assistant { "model" } else { "user" };
        let mut parts: Vec<Value> = Vec::new();
        if target == Some(index) {
            for image in &request.images {
                parts.push(json!({"inlineData": {
                    "mimeType": image.media_type(),
                    "data": image.base64(),
                }}));
            }
        }
        // A thought signature belongs to the function call that follows it.
        let mut signature: Option<&str> = None;
        for block in &message.blocks {
            match block {
                ContentBlock::Text { text } if text.is_empty() => {}
                ContentBlock::Text { text } => parts.push(json!({"text": text})),
                ContentBlock::Thinking { signature: sig, .. } if !sig.is_empty() => {
                    signature = Some(sig);
                }
                ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. } => {}
                ContentBlock::ToolCall { id, name, arguments } => {
                    let mut call = json!({
                        "name": name,
                        "args": if arguments.is_object() { arguments.clone() } else { json!({}) },
                    });
                    if !id.starts_with(MADE_UP_ID) && !id.is_empty() {
                        call["id"] = json!(id);
                    }
                    let mut part = json!({"functionCall": call});
                    if let Some(sig) = signature.take() {
                        part["thoughtSignature"] = json!(sig);
                    }
                    parts.push(part);
                }
                ContentBlock::ToolResult { id, name, output, is_error } => {
                    let key = if *is_error { "error" } else { "result" };
                    let mut response = json!({"name": name, "response": {key: output}});
                    if !id.starts_with(MADE_UP_ID) && !id.is_empty() {
                        response["id"] = json!(id);
                    }
                    parts.push(json!({"functionResponse": response}));
                }
            }
        }
        match turns.last_mut() {
            Some((last, content)) if *last == role => content.extend(parts),
            _ => turns.push((role, parts)),
        }
    }
    turns
        .into_iter()
        .filter(|(_, parts)| !parts.is_empty())
        .map(|(role, parts)| json!({"role": role, "parts": parts}))
        .collect()
}

/// The part of JSON Schema Gemini's function declarations take. A keyword
/// outside it is dropped and its name added to `dropped`.
fn openapi_subset(schema: &Value, dropped: &mut Vec<String>) -> Value {
    const KEEP: [&str; 12] = [
        "type",
        "format",
        "description",
        "nullable",
        "enum",
        "properties",
        "required",
        "items",
        "minItems",
        "maxItems",
        "minimum",
        "maximum",
    ];
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, value) in map {
                if !KEEP.contains(&key.as_str()) {
                    dropped.push(key.clone());
                    continue;
                }
                let kept = match key.as_str() {
                    "properties" => match value {
                        Value::Object(properties) => Value::Object(
                            properties
                                .iter()
                                .map(|(name, sub)| (name.clone(), openapi_subset(sub, dropped)))
                                .collect(),
                        ),
                        other => other.clone(),
                    },
                    "items" => openapi_subset(value, dropped),
                    _ => value.clone(),
                };
                out.insert(key.clone(), kept);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// One block of a Gemini reply, in the order sent.
enum Segment {
    Text(String),
    Signature(String),
    Call { id: String, name: String, args: Value },
}

/// Read a reply: one JSON object, a JSON array of chunks, or the `data:` lines
/// of an SSE stream. Text of every chunk is joined; function calls are kept in
/// order; usage is the last the stream reported.
pub(crate) fn parse_response(body: &str) -> Result<GenerateResponse, String> {
    let values = chunks(body)?;
    let mut segments: Vec<Segment> = Vec::new();
    let mut usage = TokenUsage::default();
    let mut finish: Option<String> = None;
    let mut blocked: Option<String> = None;
    let mut seen_candidate = false;
    let mut events = Vec::new();
    let mut made_ids = 0usize;
    for value in &values {
        if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
            let message = error.get("message").and_then(Value::as_str).unwrap_or("no message");
            let status = error
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| error.get("code").map(Value::to_string))
                .unwrap_or_else(|| "error".into());
            return Err(format!("provider sent an error: {status}: {message}"));
        }
        if let Some(reason) = value.pointer("/promptFeedback/blockReason").and_then(Value::as_str) {
            blocked = Some(reason.to_string());
        }
        if let Some(meta) = value.get("usageMetadata") {
            let count = |key: &str| meta.get(key).and_then(Value::as_u64);
            usage.input_tokens = count("promptTokenCount").or(usage.input_tokens);
            usage.cached_tokens = count("cachedContentTokenCount").or(usage.cached_tokens);
            // Thinking tokens are billed as output, and are reported apart.
            let output = count("candidatesTokenCount");
            let thoughts = count("thoughtsTokenCount");
            if output.is_some() || thoughts.is_some() {
                usage.output_tokens = Some(output.unwrap_or(0) + thoughts.unwrap_or(0));
            }
        }
        let Some(candidate) = value.pointer("/candidates/0") else { continue };
        seen_candidate = true;
        if let Some(reason) = candidate.get("finishReason").and_then(Value::as_str) {
            finish = Some(reason.to_string());
        }
        let parts = candidate.pointer("/content/parts").and_then(Value::as_array);
        for part in parts.into_iter().flatten() {
            // A thought summary is the model reasoning aloud, not the reply.
            if part.get("thought").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            if let Some(call) = part.get("functionCall") {
                if let Some(signature) = part.get("thoughtSignature").and_then(Value::as_str) {
                    segments.push(Segment::Signature(signature.to_string()));
                }
                made_ids += 1;
                let id = call
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map_or_else(|| format!("{MADE_UP_ID}{made_ids}"), str::to_string);
                let args =
                    call.get("args").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
                segments.push(Segment::Call {
                    id,
                    name: call.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                    args,
                });
                events.push("tool_use".to_string());
            } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                match segments.last_mut() {
                    Some(Segment::Text(joined)) => joined.push_str(text),
                    _ => segments.push(Segment::Text(text.to_string())),
                }
                events.push("text_delta".to_string());
            }
        }
    }
    let has_content = segments.iter().any(|segment| {
        matches!(segment, Segment::Call { .. })
            || matches!(segment, Segment::Text(text) if !text.is_empty())
    });
    if !has_content {
        if let (false, Some(reason)) = (seen_candidate, blocked) {
            return Err(format!("the prompt was blocked: {reason}"));
        }
        return match finish {
            Some(reason) if reason != "STOP" => {
                Err(format!("the model stopped with no content: finishReason {reason}"))
            }
            Some(_) => Ok(response(Vec::new(), usage, events)),
            None => Err("gemini body has no candidates".into()),
        };
    }
    match finish.as_deref() {
        Some("MAX_TOKENS") => events.push(TRUNCATED.to_string()),
        Some("STOP") | None => {}
        Some(other) => events.push(format!("finish_reason:{other}")),
    }
    Ok(response(segments, usage, events))
}

fn response(segments: Vec<Segment>, usage: TokenUsage, events: Vec<String>) -> GenerateResponse {
    let mut blocks = Vec::new();
    for segment in segments {
        match segment {
            Segment::Text(text) if text.is_empty() => {}
            Segment::Text(text) => blocks.push(ContentBlock::Text { text }),
            // Kept so the next request can send it back with its call.
            Segment::Signature(signature) => {
                blocks.push(ContentBlock::Thinking { thinking: String::new(), signature });
            }
            Segment::Call { id, name, args } => {
                blocks.push(ContentBlock::ToolCall { id, name, arguments: args });
            }
        }
    }
    if blocks.is_empty() {
        blocks.push(ContentBlock::Text { text: String::new() });
    }
    GenerateResponse { message: Message { role: Role::Assistant, blocks }, usage, events }
}

fn chunks(body: &str) -> Result<Vec<Value>, String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).map(|value| vec![value]).map_err(|e| e.to_string());
    }
    if trimmed.starts_with('[') {
        let value: Value = serde_json::from_str(trimmed).map_err(|error| error.to_string())?;
        return value.as_array().cloned().ok_or_else(|| "body is not a JSON array".to_string());
    }
    let mut values = Vec::new();
    for line in body.lines() {
        let Some(data) = line.trim().strip_prefix("data:") else { continue };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        values.push(serde_json::from_str(data).map_err(|error| error.to_string())?);
    }
    if values.is_empty() {
        return Err("body has no SSE data line".into());
    }
    Ok(values)
}

/// The text one SSE `data:` line adds, thought summaries left out.
pub(crate) fn sse_text_delta(line: &str) -> Option<String> {
    let data = line.trim().strip_prefix("data:")?.trim();
    let value: Value = serde_json::from_str(data).ok()?;
    let parts = value.pointer("/candidates/0/content/parts")?.as_array()?;
    let text: String = parts
        .iter()
        .filter(|part| part.get("thought").and_then(Value::as_bool) != Some(true))
        .filter_map(|part| part.get("text").and_then(Value::as_str))
        .collect();
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::{body, endpoint, parse_response, sse_text_delta};
    use crate::capability::{Negotiated, StructuredMode};
    use crate::{GenerateRequest, ImagePart, ResponseSchema, ToolSpec, TRUNCATED};
    use beast_kernel::{ContentBlock, Message, Role};
    use serde_json::json;

    #[test]
    fn the_endpoint_names_the_model_and_the_stream_form_and_refuses_a_path_in_the_name() {
        assert_eq!(
            endpoint("https://h/", "gemini-x", true).unwrap(),
            "https://h/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            endpoint("https://h", "models/gemini-x", false).unwrap(),
            "https://h/v1beta/models/gemini-x:generateContent"
        );
        for bad in ["", "a/b", "a?b", "a:b", "../x", "a b"] {
            assert!(endpoint("https://h", bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_body_has_system_instruction_function_declarations_and_generation_config() {
        let request = GenerateRequest {
            model: "m".into(),
            messages: vec![
                Message::text(Role::System, "be brief"),
                Message::text(Role::User, "read it"),
                Message {
                    role: Role::Assistant,
                    blocks: vec![
                        ContentBlock::Thinking { thinking: String::new(), signature: "SIG".into() },
                        ContentBlock::ToolCall {
                            id: "gemini-call-1".into(),
                            name: "read_file".into(),
                            arguments: json!({"path": "a.rs"}),
                        },
                    ],
                },
                Message {
                    role: Role::Tool,
                    blocks: vec![ContentBlock::ToolResult {
                        id: "gemini-call-1".into(),
                        name: "read_file".into(),
                        output: "fn a() {}".into(),
                        is_error: false,
                    }],
                },
            ],
            tools: vec![ToolSpec {
                name: "read_file".into(),
                description: "read".into(),
                parameters: json!({"type": "object", "additionalProperties": false, "properties": {"path": {"type": "string", "default": "x"}}, "required": ["path"]}),
            }],
            max_output_tokens: 512,
            ..GenerateRequest::default()
        };
        let (sent, notes) = body(&request, &Negotiated::default());
        assert_eq!(
            sent,
            json!({
                "contents": [
                    {"role": "user", "parts": [{"text": "read it"}]},
                    {"role": "model", "parts": [{
                        "functionCall": {"name": "read_file", "args": {"path": "a.rs"}},
                        "thoughtSignature": "SIG"
                    }]},
                    {"role": "user", "parts": [{"functionResponse": {
                        "name": "read_file", "response": {"result": "fn a() {}"}
                    }}]},
                ],
                "systemInstruction": {"parts": [{"text": "be brief"}]},
                "tools": [{"functionDeclarations": [{
                    "name": "read_file",
                    "description": "read",
                    "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
                }]}],
                "generationConfig": {"maxOutputTokens": 512},
            })
        );
        assert!(
            notes[0].contains("additionalProperties") && notes[0].contains("default"),
            "{notes:?}"
        );
    }

    #[test]
    fn a_native_schema_and_an_image_land_in_the_documented_fields() {
        let mut request = GenerateRequest {
            model: "m".into(),
            messages: vec![Message::text(Role::User, "what is this")],
            images: vec![ImagePart::from_base64("image/png", "iVBORw0KGgo=").unwrap()],
            response_schema: Some(ResponseSchema::new("shape", json!({"type": "object"}))),
            ..GenerateRequest::default()
        };
        let plan = Negotiated { structured: Some(StructuredMode::Native), ..Negotiated::default() };
        let (sent, notes) = body(&request, &plan);
        assert!(notes.is_empty());
        assert_eq!(
            sent["contents"],
            json!([{"role": "user", "parts": [
                {"inlineData": {"mimeType": "image/png", "data": "iVBORw0KGgo="}},
                {"text": "what is this"},
            ]}])
        );
        assert_eq!(
            sent["generationConfig"],
            json!({"maxOutputTokens": 8192, "responseMimeType": "application/json", "responseJsonSchema": {"type": "object"}})
        );
        // Text mode sends no schema field.
        request.response_schema = None;
        let (sent, _) = body(&request, &Negotiated::default());
        assert!(sent["generationConfig"].get("responseJsonSchema").is_none());
    }

    #[test]
    fn a_reply_gives_text_a_function_call_with_its_signature_and_usage() {
        let reply = r#"{"candidates":[{"content":{"role":"model","parts":[
            {"text":"thinking out loud","thought":true},
            {"text":"Reading "},{"text":"now."},
            {"functionCall":{"name":"read_file","args":{"path":"a.rs"}},"thoughtSignature":"SIG1"}
        ]},"finishReason":"STOP"}],
        "usageMetadata":{"promptTokenCount":120,"cachedContentTokenCount":100,"candidatesTokenCount":9,"thoughtsTokenCount":30,"totalTokenCount":159}}"#;
        let parsed = parse_response(reply).unwrap();
        assert_eq!(
            parsed.message.blocks,
            vec![
                ContentBlock::Text { text: "Reading now.".into() },
                ContentBlock::Thinking { thinking: String::new(), signature: "SIG1".into() },
                ContentBlock::ToolCall {
                    id: "gemini-call-1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path": "a.rs"}),
                },
            ]
        );
        assert_eq!(parsed.usage.input_tokens, Some(120));
        assert_eq!(parsed.usage.cached_tokens, Some(100));
        assert_eq!(parsed.usage.output_tokens, Some(39));
        assert!(!parsed.truncated());
    }

    #[test]
    fn a_stream_joins_chunks_and_keeps_the_last_usage() {
        let stream = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}]}\r\n\r\n\
                      data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"}]},\"finishReason\":\"MAX_TOKENS\"}],\"usageMetadata\":{\"promptTokenCount\":4,\"candidatesTokenCount\":2}}\r\n\r\n";
        let parsed = parse_response(stream).unwrap();
        assert_eq!(parsed.message.plain_text(), "Hello");
        assert_eq!(parsed.usage.input_tokens, Some(4));
        assert_eq!(parsed.usage.output_tokens, Some(2));
        assert!(parsed.events.iter().any(|event| event == TRUNCATED));
        assert_eq!(
            sse_text_delta(
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}]}"
            )
            .as_deref(),
            Some("Hel")
        );
        assert_eq!(sse_text_delta("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"x\",\"thought\":true}]}}]}"), None);
    }

    #[test]
    fn errors_blocks_and_empty_stops_are_errors_not_empty_replies() {
        let error = parse_response(
            r#"{"error":{"code":400,"message":"API key not valid","status":"INVALID_ARGUMENT"}}"#,
        )
        .unwrap_err();
        assert!(
            error.contains("INVALID_ARGUMENT") && error.contains("API key not valid"),
            "{error}"
        );
        let blocked = parse_response(r#"{"promptFeedback":{"blockReason":"SAFETY"}}"#).unwrap_err();
        assert!(blocked.contains("blocked: SAFETY"), "{blocked}");
        let stopped = parse_response(r#"{"candidates":[{"finishReason":"SAFETY"}]}"#).unwrap_err();
        assert!(stopped.contains("SAFETY"), "{stopped}");
        assert!(parse_response("{}").is_err());
        assert!(parse_response("").is_err());
        // A stream that carries an error after some text is an error.
        let midway = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"par\"}]}}]}\n\ndata: {\"error\":{\"message\":\"overloaded\",\"status\":\"UNAVAILABLE\"}}\n\n";
        assert!(parse_response(midway).unwrap_err().contains("UNAVAILABLE"));
        // A normal stop with no content is an empty reply, as other adapters give.
        assert_eq!(
            parse_response(r#"{"candidates":[{"finishReason":"STOP"}]}"#)
                .unwrap()
                .message
                .plain_text(),
            ""
        );
    }
}
